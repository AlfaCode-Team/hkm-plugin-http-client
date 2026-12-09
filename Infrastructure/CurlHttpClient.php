<?php

declare(strict_types=1);

namespace Plugins\HttpClient\Infrastructure;

use AlfacodeTeam\PhpServicePlatform\Kernel\Exceptions\GatewayException;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\PendingRequestContract;

/**
 * cURL-based HttpClientPort adapter (GDA rewrite of the 0.3 Guzzle client).
 *
 * Zero vendor dependency — uses the ext-curl functions directly. Supports the
 * options the kernel port documents: headers, query, json, form, body, timeout,
 * connect_timeout, retry. Transport-level failures are translated to
 * GatewayException so they never escape the gateway layer as raw cURL errors.
 *
 * For ergonomic call sites use pending() to get an immutable fluent builder.
 */
final class CurlHttpClient implements HttpClientPort
{
    /** Hard ceiling on a buffered response body (bytes) — guards against OOM. */
    private const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

    /** Methods safe to auto-retry (idempotent per RFC 7231). */
    private const IDEMPOTENT_METHODS = ['GET', 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'TRACE'];

    public function __construct(
        private readonly int $defaultTimeout = 30,
        private readonly int $defaultConnectTimeout = 10,
        private readonly int $defaultRetry = 0,
        private readonly int $maxResponseBytes = self::MAX_RESPONSE_BYTES,
    ) {}

    /** Start a fluent, immutable request builder. */
    public function pending(): PendingRequestContract
    {
        return PendingRequest::for($this)
            ->timeout($this->defaultTimeout)
            ->connectTimeout($this->defaultConnectTimeout)
            ->retry($this->defaultRetry);
    }

    public function request(string $method, string $url, array $options = []): HttpClientResponse
    {
        if (!\function_exists('curl_init')) {
            throw new GatewayException(
                'Outbound HTTP requires the cURL extension.',
                layer: 'gateway.http_client',
            );
        }

        $method  = strtoupper($method);
        $url     = $this->applyQuery($url, $options['query'] ?? []);
        $headers = $this->buildHeaders($options);
        $body    = $this->buildBody($options, $headers);

        $timeout        = (int) ($options['timeout'] ?? $this->defaultTimeout);
        $connectTimeout = (int) ($options['connect_timeout'] ?? $this->defaultConnectTimeout);
        $retry          = max(0, (int) ($options['retry'] ?? $this->defaultRetry));
        $httpVersion    = self::resolveHttpVersion($options['http_version'] ?? null);

        // 'block_private' => true says "this URL is not ours". HTTP_CLIENT_BLOCK_PRIVATE
        // is off by default on purpose — a first-party gateway legitimately calls an
        // internal service — but that default is wrong the moment the URL came from a
        // USER. A webhook endpoint, an avatar to fetch, an OIDC issuer someone typed:
        // for those, `http://169.254.169.254/latest/meta-data/` and
        // `http://127.0.0.1:6379/` are the whole attack, and the global setting is not
        // the caller's to change. So the CALLER declares the destination untrusted,
        // per request, and null keeps reading the env for everyone else.
        $blockPrivate = isset($options['block_private']) ? (bool) $options['block_private'] : null;

        $maxResponseBytes = self::resolveResponseCeiling(
            $options['max_response_bytes'] ?? null,
            $this->maxResponseBytes,
        );

        // Only idempotent verbs are auto-retried so a POST/PATCH is never
        // silently re-executed. An explicit retry_methods override can widen it.
        $retryMethods = $options['retry_methods'] ?? self::IDEMPOTENT_METHODS;
        $maxRetries   = \in_array($method, $retryMethods, true) ? $retry : 0;

        $attempt   = 0;
        $lastError = '';
        while (true) {
            $result = $this->execute($method, $url, $headers, $body, $timeout, $connectTimeout, $httpVersion, $blockPrivate, $maxResponseBytes);

            if ($result instanceof HttpClientResponse) {
                // Retry transient upstream failures (5xx / 429); return anything else.
                $transient = $result->status() >= 500 || $result->status() === 429;
                if (!$transient || $attempt >= $maxRetries) {
                    return $result;
                }
                $lastError = "HTTP {$result->status()}";
            } else {
                $lastError = $result;
                if ($attempt >= $maxRetries) {
                    break;
                }
            }

            $attempt++;
            $this->backoff($attempt);
        }

        throw new GatewayException(
            "Outbound HTTP request to [{$url}] failed: {$lastError}",
            layer:   'gateway.http_client',
            context: ['method' => $method, 'url' => $url, 'attempts' => $attempt + 1],
        );
    }

    public function get(string $url, array $query = []): HttpClientResponse
    {
        return $this->request('GET', $url, $query === [] ? [] : ['query' => $query]);
    }

    public function post(string $url, array $data = []): HttpClientResponse
    {
        return $this->request('POST', $url, $data === [] ? [] : ['json' => $data]);
    }

    public function put(string $url, array $data = []): HttpClientResponse
    {
        return $this->request('PUT', $url, $data === [] ? [] : ['json' => $data]);
    }

    public function patch(string $url, array $data = []): HttpClientResponse
    {
        return $this->request('PATCH', $url, $data === [] ? [] : ['json' => $data]);
    }

    public function delete(string $url, array $data = []): HttpClientResponse
    {
        return $this->request('DELETE', $url, $data === [] ? [] : ['json' => $data]);
    }

    // ── Internals ──────────────────────────────────────────────────────────────

    /**
     * The response ceiling for one request: LOWER than the app-wide one, or
     * null to use it.
     *
     * A per-request value can only lower it. The app-wide limit is an OOM guard
     * for this process, and a caller is not entitled to spend more of its
     * memory than the operator allowed — so a request asking for 1 GB against a
     * 32 MB limit gets 32 MB, not 1 GB. Non-positive and non-numeric values
     * fall back to the app-wide limit rather than to zero, because a ceiling of
     * zero would abort every response including an empty one.
     */
    private static function resolveResponseCeiling(mixed $requested, int $appWide): ?int
    {
        if ($requested === null || !is_numeric($requested)) {
            return null;
        }

        $requested = (int) $requested;

        if ($requested < 1) {
            return null;
        }

        return min($appWide, $requested);
    }

    /**
     * Reject a URL that must never be fetched. Returns an error string (the
     * transport-failure channel this class already uses) or null to proceed.
     *
     * The policy itself — and, just as importantly, the ADDRESS PINNING that
     * makes it hold — now lives in OutboundTarget, because a check that does not
     * constrain the eventual connection is only half a guard. See that class.
     *
     * Kept as a named shim because it is the documented seam the guard's own
     * regression test drives, and because a one-line delegation is a cheaper
     * thing to keep than a test rewritten to reach past it.
     */
    private static function assertUrlIsAllowed(string $url): ?string
    {
        return OutboundTarget::evaluate($url)->rejection;
    }

    /**
     * Map an `http_version` option onto a cURL constant.
     *
     * WHY THIS IS OPT-IN AND WHY IT EXISTS AT ALL
     * -------------------------------------------
     * Nothing here used to set `CURLOPT_HTTP_VERSION`, so every request took
     * libcurl's default — HTTP/2 over TLS since 7.62. That is the right default
     * and it stays: passing no option changes nothing.
     *
     * But some APIs REQUIRE a version rather than preferring one. Apple's
     * push service is the clear case: "Use HTTP/2 and TLS 1.2 or later to
     * establish a connection." On a cURL built without nghttp2, the default
     * silently falls back to HTTP/1.1, APNs refuses the connection, and the
     * failure looks like a network fault rather than a missing library. A
     * caller that can say `'http_version' => '2'` gets to find that out at the
     * point of the call instead.
     *
     * An unrecognised value is IGNORED rather than rejected: this is a
     * transport hint, and failing an outbound request over a typo in an
     * optional option would be a worse outcome than sending it on the default.
     *
     * @return int|null a CURL_HTTP_VERSION_* constant, or null to leave the default
     */
    private static function resolveHttpVersion(mixed $value): ?int
    {
        if ($value === null || $value === '') {
            return null;
        }

        // An INTEGER IS A VERSION NUMBER, NOT A CURL CONSTANT.
        //
        // This read raw integers as cURL constants, which is a trap rather than
        // a convenience: `CURL_HTTP_VERSION_1_1` happens to be 2, so a caller
        // writing the obvious `'http_version' => 2` meaning HTTP/2 got HTTP/1.1
        // — the opposite of what they asked for, with no error. Against a
        // service that requires HTTP/2 that is a broken connection blamed on
        // the network. Numbers now go through the same table as their strings,
        // so 2 means 2.
        if (\is_int($value) || \is_float($value)) {
            $value = (string) $value;
        }

        if (!\is_string($value)) {
            return null;
        }

        return match (strtolower(trim($value))) {
            '1.0', 'http/1.0'       => \CURL_HTTP_VERSION_1_0,
            '1.1', 'http/1.1'       => \CURL_HTTP_VERSION_1_1,
            // 2TLS asks for HTTP/2 over TLS and HTTP/1.1 over cleartext, which
            // is what a caller means by "2" in practice — an h2c upgrade on
            // plain HTTP is not something any of these APIs offer.
            '2', '2.0', 'http/2'    => \defined('CURL_HTTP_VERSION_2TLS')
                ? \CURL_HTTP_VERSION_2TLS
                : (\defined('CURL_HTTP_VERSION_2_0') ? \CURL_HTTP_VERSION_2_0 : null),
            '2-prior-knowledge'     => \defined('CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE')
                ? \CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE
                : null,
            '3'                     => \defined('CURL_HTTP_VERSION_3') ? \CURL_HTTP_VERSION_3 : null,
            default                 => null,
        };
    }

    /**
     * @param string[] $headers
     * @return HttpClientResponse|string  response on success, error message on transport failure
     */
    private function execute(string $method, string $url, array $headers, ?string $body, int $timeout, int $connectTimeout, ?int $httpVersion = null, ?bool $blockPrivate = null, ?int $maxResponseBytes = null): HttpClientResponse|string
    {
        // SSRF guard — see OutboundTarget. Runs BEFORE curl is touched, and
        // hands back the exact addresses curl is then pinned to below, so the
        // check and the connection cannot disagree about where this is going.
        //
        // $blockPrivate is null for an ordinary call, which reads
        // HTTP_CLIENT_BLOCK_PRIVATE, and true when the caller has declared the
        // destination untrusted ('block_private' => true). It is re-evaluated on
        // every retry rather than once per request() — deliberately, because a
        // name that resolved publicly on the first attempt and privately on the
        // second IS the rebinding attack, and caching the verdict across
        // attempts would hand it the exact window it needs.
        $target = OutboundTarget::evaluate($url, $blockPrivate);
        if ($target->isRefused()) {
            return (string) $target->rejection;
        }

        // An empty method or URL is a caller bug, and refusing it here is what
        // makes both provably non-empty for curl_setopt_array() — which types
        // CURLOPT_URL and CURLOPT_CUSTOMREQUEST as non-empty-string. Reaching
        // curl with either one empty produces a request to the current
        // directory or with a blank verb, neither of which is what any caller
        // meant.
        if ($url === '' || $method === '') {
            return 'a request needs both a method and a URL; this one was missing '
                . ($url === '' ? 'the URL' : 'the method');
        }

        $ch = curl_init();

        // ── NEVER build this array with `...` UNPACKING ─────────────────────
        //
        // cURL option constants are INTEGERS, and PHP's array unpacking
        // RENUMBERS integer keys. So a conditional option written as
        //
        //     ...(defined('CURLOPT_PROTOCOLS_STR')
        //         ? [CURLOPT_PROTOCOLS_STR => 'http,https'] : [...]),
        //
        // did not set option 10318. It landed on the array's next free integer
        // key — 19914 — which is `CURLOPT_BINARYTRANSFER`, a no-op PHP has
        // ignored since 5.1.3. No error, no warning, and the protocol
        // restriction below was therefore NEVER APPLIED: the guard whose whole
        // purpose is to stop `file:///etc/passwd` being fetched through a
        // caller-influenced URL was silently inert on every build.
        //
        // It surfaced only when a SECOND conditional option was added, because
        // the next free key after that (19915) matches no cURL option at all,
        // so curl_setopt_array() rejected the whole array and every outbound
        // request failed at once. A loud failure uncovering a silent one.
        //
        // Conditional options are therefore assigned EXPLICITLY, below.
        $options = [
            CURLOPT_URL            => $url,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER         => true,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_TIMEOUT        => $timeout,
            CURLOPT_CONNECTTIMEOUT => $connectTimeout,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_ACCEPT_ENCODING => '',   // negotiate + transparently decode gzip/deflate
            CURLOPT_NOSIGNAL        => true, // no SIGALRM DNS timeout in threaded/Swoole SAPIs
        ];

        // Restrict the protocol set. Unrestricted, curl happily serves
        // file:///etc/passwd, plus gopher://, dict:// and scp:// — so any
        // caller-influenced URL was a local file read. An HTTP client port has
        // no legitimate use for any of them.
        //
        // CURLOPT_PROTOCOLS is deprecated in favour of the _STR form; set
        // whichever this build understands.
        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = 'http,https';
        } else {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP | CURLPROTO_HTTPS;
        }

        // Only set when the CALLER asked. Left alone, libcurl keeps its own
        // default (HTTP/2 over TLS since 7.62), which is what every request has
        // always got — see resolveHttpVersion().
        if ($httpVersion !== null) {
            $options[CURLOPT_HTTP_VERSION] = $httpVersion;
        }

        // Pin the connection to the addresses the policy just inspected. Without
        // this, curl resolves the host a SECOND time and may connect somewhere
        // the guard never saw — the DNS-rebind window this class used to
        // document as an open limitation. Null for an IP literal (the address in
        // the URL is the one checked) and for a name this process could not
        // resolve (nothing was checked, so there is nothing to pin).
        //
        // Assigned explicitly, never unpacked, for the reason spelled out above.
        if ($target->pin !== null) {
            $options[CURLOPT_RESOLVE] = [$target->pin];
        }

        curl_setopt_array($ch, $options);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }

        // Abort mid-transfer if the response body blows past the ceiling (OOM guard).
        //
        // The app-wide ceiling is generous because a first-party gateway may
        // legitimately pull a large document. A caller posting to a URL someone
        // typed should lower it: the response from an untrusted endpoint is
        // usually read only to log an excerpt of it, so buffering megabytes per
        // call is pure exposure — and a hostile receiver can hold the
        // connection open streaming filler until the ceiling is hit.
        $ceiling = $maxResponseBytes ?? $this->maxResponseBytes;

        curl_setopt($ch, CURLOPT_NOPROGRESS, false);
        curl_setopt($ch, CURLOPT_PROGRESSFUNCTION, static function ($ch, $dlTotal, $dlNow) use ($ceiling): int {
            return ($dlTotal > $ceiling || $dlNow > $ceiling) ? 1 : 0;
        });

        // NO `curl_close()`. Since PHP 8.0 a handle is a `CurlHandle` OBJECT freed by
        // refcount, so the call has had no effect for four major versions — and PHP
        // 8.5 deprecates it, which means every outbound request this plugin makes
        // emits a deprecation notice. On a CLI command that is a line of noise in
        // front of the output; in a test run it is one per request; and anywhere the
        // error handler is configured to promote notices it is an exception on a
        // path that was working. `unset()` is what releases the handle early now,
        // and this method returns immediately afterwards in any case.
        //
        // This plugin requires PHP >= 8.4, so there is no version to branch on: the
        // object handle is the only thing any supported build has.
        $raw = curl_exec($ch);
        if ($raw === false) {
            $error = curl_error($ch);
            $aborted = curl_errno($ch) === CURLE_ABORTED_BY_CALLBACK;
            unset($ch);
            if ($aborted) {
                return "response exceeded {$ceiling} byte limit";
            }
            return $error !== '' ? $error : 'unknown transport error';
        }

        // Read before the handle goes, because `curl_getinfo()` needs it.
        $status     = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $headerSize = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        unset($ch);

        $rawHeaders = substr((string) $raw, 0, $headerSize);
        $responseBody = substr((string) $raw, $headerSize);

        return new HttpClientResponse($status, $responseBody, $this->parseHeaders($rawHeaders));
    }

    /**
     * Linear backoff between retries. Uses OpenSwoole's coroutine-aware sleep
     * when running inside a coroutine so the worker is not blocked; falls back
     * to usleep() under PHP-FPM/CLI.
     */
    private function backoff(int $attempt): void
    {
        $micros = 100_000 * $attempt;
        if (\class_exists('\\OpenSwoole\\Coroutine') && \OpenSwoole\Coroutine::getCid() > 0) {
            \OpenSwoole\Coroutine::usleep($micros);
            return;
        }
        if (\class_exists('\\Swoole\\Coroutine') && \Swoole\Coroutine::getCid() > 0) {
            \Swoole\Coroutine::usleep($micros);
            return;
        }
        usleep($micros);
    }

    /**
     * @param array<string, scalar> $query
     */
    private function applyQuery(string $url, array $query): string
    {
        if ($query === []) {
            return $url;
        }
        $separator = str_contains($url, '?') ? '&' : '?';
        return $url . $separator . http_build_query($query);
    }

    /**
     * @param array<string, mixed> $options
     * @return string[] cURL-formatted "Name: value" header lines
     */
    private function buildHeaders(array $options): array
    {
        /** @var array<string, string> $headers */
        $headers = $options['headers'] ?? [];
        $lines = [];
        foreach ($headers as $name => $value) {
            // Reject header injection — a CR/LF in a name or value could smuggle
            // additional request headers.
            if (preg_match('/[\r\n]/', $name . $value) === 1) {
                throw new GatewayException(
                    "Illegal CR/LF in outbound header [{$name}].",
                    layer: 'gateway.http_client',
                );
            }
            $lines[] = $name . ': ' . $value;
        }
        return $lines;
    }

    /**
     * @param array<string, mixed> $options
     * @param string[] $headers  modified in place to add Content-Type
     */
    private function buildBody(array $options, array &$headers): ?string
    {
        if (isset($options['json'])) {
            $headers[] = 'Content-Type: application/json';
            try {
                return json_encode(
                    $options['json'],
                    JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR,
                );
            } catch (\JsonException $e) {
                throw new GatewayException(
                    'Failed to JSON-encode outbound request body: ' . $e->getMessage(),
                    layer:    'gateway.http_client',
                    previous: $e,
                );
            }
        }
        if (isset($options['form'])) {
            $headers[] = 'Content-Type: application/x-www-form-urlencoded';
            return http_build_query($options['form']);
        }
        if (isset($options['multipart'])) {
            return $this->buildMultipart($options['multipart'], $headers);
        }
        if (isset($options['body'])) {
            return (string) $options['body'];
        }
        return null;
    }

    /**
     * Build a multipart/form-data body manually (so in-memory contents work
     * without temp files) and set the boundary Content-Type header.
     *
     * @param array{fields?: array<string, scalar>, files?: list<array{name: string, contents: string, filename: ?string}>} $multipart
     * @param string[] $headers
     */
    private function buildMultipart(array $multipart, array &$headers): string
    {
        $boundary = '----PSPBoundary' . bin2hex(random_bytes(12));
        $crlf     = "\r\n";
        $body     = '';

        foreach (($multipart['fields'] ?? []) as $name => $value) {
            $name = $this->sanitizeParam((string) $name);
            $body .= '--' . $boundary . $crlf;
            $body .= 'Content-Disposition: form-data; name="' . $name . '"' . $crlf . $crlf;
            $body .= $value . $crlf;
        }

        foreach (($multipart['files'] ?? []) as $file) {
            $fieldName = $this->sanitizeParam($file['name']);
            $filename  = $this->sanitizeParam($file['filename'] ?? $file['name']);
            $body .= '--' . $boundary . $crlf;
            $body .= 'Content-Disposition: form-data; name="' . $fieldName . '"; filename="' . $filename . '"' . $crlf;
            $body .= 'Content-Type: application/octet-stream' . $crlf . $crlf;
            $body .= $file['contents'] . $crlf;
        }

        $body .= '--' . $boundary . '--' . $crlf;

        $headers[] = 'Content-Type: multipart/form-data; boundary=' . $boundary;
        return $body;
    }

    /**
     * Strip CR/LF and double-quotes from a multipart field/file name so it
     * cannot break out of the Content-Disposition header (header injection).
     */
    private function sanitizeParam(string $value): string
    {
        return str_replace(["\r", "\n", '"'], '', $value);
    }

    /**
     * @return array<string, string>
     */
    private function parseHeaders(string $raw): array
    {
        $headers = [];
        // Use the last header block (after redirects/100-continue).
        $blocks = preg_split("/\r?\n\r?\n/", trim($raw)) ?: [];
        $last   = end($blocks) ?: '';
        foreach (preg_split("/\r?\n/", $last) ?: [] as $line) {
            $pos = strpos($line, ':');
            if ($pos !== false) {
                $headers[trim(substr($line, 0, $pos))] = trim(substr($line, $pos + 1));
            }
        }
        return $headers;
    }
}
