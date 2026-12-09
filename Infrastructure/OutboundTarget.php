<?php

declare(strict_types=1);

namespace Plugins\HttpClient\Infrastructure;

/**
 * One outbound request's destination, after the SSRF policy has run on it.
 *
 * This exists as its own class for one reason: the policy has to decide which
 * addresses are acceptable AND hand those exact addresses to curl, and those
 * two halves must not be able to drift apart. When the check lived in one
 * method and curl resolved the host again by itself, they were two independent
 * lookups of the same name — which is precisely the window a DNS-rebind attack
 * needs, and the limitation the old guard documented about itself.
 *
 * So `evaluate()` returns the verdict and the pin together, and the caller
 * cannot apply one without the other.
 *
 * WHAT IS CHECKED
 * ---------------
 *  1. Scheme — only http/https. (CURLOPT_PROTOCOLS* enforces this at the curl
 *     level too; this is the early, legible refusal.)
 *  2. Link-local — 169.254.0.0/16 and fe80::/10. Every major cloud parks its
 *     instance-metadata service on 169.254.169.254 and hands out IAM
 *     credentials to anything that asks. Blocked unconditionally: no
 *     application call has a legitimate reason to go there.
 *  3. Private/reserved ranges — OPT-IN via HTTP_CLIENT_BLOCK_PRIVATE, because
 *     service-to-service calls to internal hosts are a normal, intended use of
 *     this client and defaulting it on would break them silently.
 *
 * WHAT GETS PINNED
 * ----------------
 * For a HOST NAME that resolved, every verified address is pinned with
 * CURLOPT_RESOLVE, so the connection can only go to an address this class
 * actually inspected. A second DNS answer — different, hostile, or simply
 * round-robin — cannot be substituted after the check.
 *
 * For an IP LITERAL there is nothing to pin: curl connects to the address in
 * the URL, which is the one that was checked.
 *
 * THE REMAINING LIMIT, STATED PLAINLY
 * -----------------------------------
 * A host this class cannot resolve is neither checked nor pinned — it is
 * allowed through for curl to resolve and, most likely, fail on. That is
 * deliberate and unchanged: refusing unresolvable names would break every
 * host that is reachable through something this process cannot query, and
 * there is nothing to bypass because nothing was verified in the first place.
 * It is not a hole in the pin; it is the pin not applying.
 */
final readonly class OutboundTarget
{
    /**
     * @param ?string            $rejection why this request must not be made, or null to proceed
     * @param ?string            $pin       a CURLOPT_RESOLVE entry ("host:port:ip,ip"), or null when
     *                                      there is nothing to pin
     * @param list<string>       $addresses the addresses that were inspected (empty when none were found)
     */
    private function __construct(
        public ?string $rejection,
        public ?string $pin,
        public array $addresses,
    ) {}

    public function isRefused(): bool
    {
        return $this->rejection !== null;
    }

    /**
     * Run the policy over a URL.
     *
     * @param ?bool $blockPrivate null reads HTTP_CLIENT_BLOCK_PRIVATE; pass a bool to
     *                            decide explicitly (which is what the tests do, so they
     *                            never depend on ambient environment)
     */
    public static function evaluate(string $url, ?bool $blockPrivate = null): self
    {
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        if (!in_array($scheme, ['http', 'https'], true)) {
            return self::refused("Refusing to request [{$url}]: only http and https are allowed.");
        }

        $rawHost = (string) parse_url($url, PHP_URL_HOST);
        if ($rawHost === '') {
            return self::refused("Refusing to request [{$url}]: no host.");
        }

        $blockPrivate ??= self::blockPrivateFromEnv();

        // IPv6 literals arrive bracketed from parse_url(); curl's resolve cache
        // keys on the bare, lower-cased name.
        $host      = strtolower(trim($rawHost, '[]'));
        $isLiteral = filter_var($host, FILTER_VALIDATE_IP) !== false;
        $addresses = $isLiteral ? [$host] : self::resolve($host);

        foreach ($addresses as $ip) {
            if (self::isLinkLocal($ip)) {
                return self::refused(
                    "Refusing to request [{$url}]: {$ip} is link-local "
                    . '(cloud instance-metadata range).'
                );
            }

            if ($blockPrivate && !filter_var(
                $ip,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE,
            )) {
                return self::refused(
                    "Refusing to request [{$url}]: {$ip} is a private or reserved address "
                    . '(HTTP_CLIENT_BLOCK_PRIVATE is on).'
                );
            }
        }

        // Nothing to pin for a literal, and nothing to pin when the name did not
        // resolve here — see "THE REMAINING LIMIT" above.
        if ($isLiteral || $addresses === []) {
            return new self(null, null, $addresses);
        }

        $port = (int) (parse_url($url, PHP_URL_PORT) ?: ($scheme === 'https' ? 443 : 80));

        // CURLOPT_RESOLVE wants HOST:PORT:ADDRESS[,ADDRESS]; IPv6 members are bracketed.
        $members = array_map(
            static fn (string $ip): string => str_contains($ip, ':') ? "[{$ip}]" : $ip,
            $addresses,
        );

        return new self(null, $host . ':' . $port . ':' . implode(',', $members), $addresses);
    }

    private static function refused(string $why): self
    {
        return new self($why, null, []);
    }

    /**
     * Every address a host name resolves to, as this process resolves it.
     *
     * Prefers getaddrinfo (ext-sockets) because it is the SYSTEM resolver: it
     * honours /etc/hosts, nsswitch and anything else curl itself will honour,
     * for both address families. That matters more than it sounds — the
     * previous implementation used dns_get_record() alone, which queries DNS
     * directly and therefore CANNOT SEE /etc/hosts. A host mapped there to
     * 169.254.169.254 resolved to nothing during the check, passed the guard
     * untouched, and was then resolved correctly by curl. The metadata block
     * was inert for exactly the hosts an operator had pointed somewhere by
     * hand, which is a strange and unhelpful place to have a blind spot.
     *
     * The dns_get_record() path remains as the fallback for a build without
     * ext-sockets, with that limitation intact and no worse than before.
     *
     * @return list<string>
     */
    private static function resolve(string $host): array
    {
        $addresses = \function_exists('socket_addrinfo_lookup')
            ? self::resolveViaGetaddrinfo($host)
            : self::resolveViaDns($host);

        return array_values(array_unique($addresses));
    }

    /** @return list<string> */
    private static function resolveViaGetaddrinfo(string $host): array
    {
        // A socktype is required or getaddrinfo returns one entry per type,
        // tripling the list for no gain.
        $infos = @socket_addrinfo_lookup($host, null, ['ai_socktype' => SOCK_STREAM]);
        if ($infos === false || $infos === null) {
            return [];
        }

        $addresses = [];
        foreach ($infos as $info) {
            // Verified against PHP 8.5: keys are ai_family and ai_addr, and the
            // address sits under sin_addr (AF_INET) or sin6_addr (AF_INET6).
            $explained = @socket_addrinfo_explain($info);
            if (!\is_array($explained)) {
                continue;
            }

            $addr = $explained['ai_addr'] ?? null;
            if (!\is_array($addr)) {
                continue;
            }

            $ip = $addr['sin_addr'] ?? $addr['sin6_addr'] ?? null;
            if (\is_string($ip) && $ip !== '') {
                $addresses[] = $ip;
            }
        }

        return $addresses;
    }

    /**
     * DNS-only fallback. Cannot see /etc/hosts — see resolve().
     *
     * @return list<string>
     */
    private static function resolveViaDns(string $host): array
    {
        $records = @dns_get_record($host, DNS_A | DNS_AAAA) ?: [];

        $addresses = [];
        foreach ($records as $record) {
            if (isset($record['ip']) && \is_string($record['ip'])) {
                $addresses[] = $record['ip'];
            }
            if (isset($record['ipv6']) && \is_string($record['ipv6'])) {
                $addresses[] = $record['ipv6'];
            }
        }

        return $addresses;
    }

    /** 169.254.0.0/16 or fe80::/10 — where cloud metadata services live. */
    private static function isLinkLocal(string $ip): bool
    {
        if (str_starts_with($ip, '169.254.')) {
            return true;
        }

        $packed = @inet_pton($ip);
        if ($packed === false || strlen($packed) !== 16) {
            return false;
        }

        // fe80::/10 — the first 10 bits are 1111111010.
        return (ord($packed[0]) === 0xFE) && ((ord($packed[1]) & 0xC0) === 0x80);
    }

    private static function blockPrivateFromEnv(): bool
    {
        // env() is the kernel helper and $_ENV is its source of truth; getenv()
        // is never consulted because putenv() is never called.
        $value = \function_exists('env') ? (env('HTTP_CLIENT_BLOCK_PRIVATE') ?? false) : false;

        return (bool) filter_var($value, FILTER_VALIDATE_BOOL);
    }
}
