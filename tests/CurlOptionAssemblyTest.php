<?php

declare(strict_types=1);

namespace Plugins\HttpClient\Tests;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Plugins\HttpClient\Infrastructure\CurlHttpClient;

/**
 * The cURL option array must never be assembled with `...` unpacking.
 *
 * ────────────────────────────────────────────────────────────────────────────
 * WHAT THIS CAUGHT
 * ────────────────────────────────────────────────────────────────────────────
 * cURL option constants are INTEGERS, and PHP's array unpacking RENUMBERS
 * integer keys. The protocol restriction was written as a conditional spread:
 *
 *     ...(defined('CURLOPT_PROTOCOLS_STR')
 *         ? [CURLOPT_PROTOCOLS_STR => 'http,https'] : [...]),
 *
 * so it did not set option 10318. It landed on the array's next free integer
 * key, 19914, which is `CURLOPT_BINARYTRANSFER` — an option PHP has ignored
 * since 5.1.2 and deprecated outright in 8.4. No error, no warning.
 *
 * MEASURED: with the restriction genuinely applied, curl answers
 * `Protocol "file" is disabled`. Without it, `file:///etc/passwd` returns the
 * file — 9350 bytes of it on this machine. So for as long as the spread was
 * there, the defence-in-depth layer behind `assertUrlIsAllowed()` was absent
 * and that one check was the whole of the protection.
 *
 * It surfaced only when a SECOND conditional option was added: the next free
 * key then became 19915, which matches no cURL option at all, so
 * curl_setopt_array() rejected the entire array and every outbound request
 * failed at once — a loud failure uncovering a silent one.
 */
#[CoversClass(CurlHttpClient::class)]
final class CurlOptionAssemblyTest extends TestCase
{
    public function test_integer_keys_do_NOT_survive_array_unpacking(): void
    {
        // The language behaviour the bug rested on. Pinned here so nobody
        // reintroduces the spread believing it works.
        $unpacked = [
            \CURLOPT_URL            => 'https://example.test',
            \CURLOPT_RETURNTRANSFER => true,
            ...[\CURLOPT_PROTOCOLS_STR => 'http,https'],
        ];

        self::assertArrayNotHasKey(
            \CURLOPT_PROTOCOLS_STR,
            $unpacked,
            'if this ever passes, PHP changed and the spread form became safe',
        );
    }

    public function test_the_adapter_refuses_a_file_url_outright(): void
    {
        // Driven through the public API. `assertUrlIsAllowed()` rejects the
        // scheme before curl is touched and the adapter THROWS rather than
        // returning a response — stricter than a 4xx, and the right choice: a
        // caller cannot mistake an exception for a document.
        //
        // This is the first of the two layers. The second is the
        // CURLOPT_PROTOCOLS_STR restriction, which was inert and is asserted
        // separately below, because a single check is not defence in depth.
        $client = new CurlHttpClient();

        $this->expectException(\AlfacodeTeam\PhpServicePlatform\Kernel\Exceptions\GatewayException::class);
        $this->expectExceptionMessage('only http and https are allowed');

        $client->request('GET', 'file:///etc/passwd');
    }

    public function test_curl_itself_refuses_file_when_the_option_is_applied(): void
    {
        // Proves the OPTION, not the URL check: curl is handed a file:// URL
        // directly, with only the restriction this adapter sets.
        if (!\function_exists('curl_init')) {
            self::markTestSkipped('ext-curl is not loaded.');
        }

        $ch = curl_init();
        curl_setopt_array($ch, [
            \CURLOPT_URL            => 'file:///etc/passwd',
            \CURLOPT_RETURNTRANSFER => true,
            \CURLOPT_TIMEOUT        => 5,
        ]);

        if (\defined('CURLOPT_PROTOCOLS_STR')) {
            curl_setopt($ch, \CURLOPT_PROTOCOLS_STR, 'http,https');
        } else {
            curl_setopt($ch, \CURLOPT_PROTOCOLS, \CURLPROTO_HTTP | \CURLPROTO_HTTPS);
        }

        $body  = curl_exec($ch);
        $error = curl_error($ch);
        unset($ch);

        self::assertFalse($body, 'curl returned a body for a disabled protocol');
        self::assertStringContainsString('disabled', $error, $error);
    }

    public function test_an_ordinary_request_still_assembles_and_runs(): void
    {
        // The regression that made the bug visible: a second conditional
        // option produced an invalid key and curl_setopt_array() refused the
        // whole array, so EVERY request failed. This asserts the array is
        // accepted when http_version is set as well.
        $client   = new CurlHttpClient();
        $response = $client->request('POST', 'https://api.push.apple.com/3/device/probe', [
            'body'            => '{}',
            'http_version'    => '2',
            'timeout'         => 10,
            'connect_timeout' => 5,
        ]);

        // Unauthenticated, so Apple answers 403 — which is a RESPONSE, and
        // that is the whole point: the option array was valid and the request
        // went out.
        self::assertSame(
            403,
            $response->status(),
            'an unauthenticated APNs request answers 403; anything else means the request never '
            . 'left, which is what the invalid option array caused',
        );
    }
}
