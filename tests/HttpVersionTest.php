<?php

declare(strict_types=1);

namespace Plugins\HttpClient\Tests;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Plugins\HttpClient\Infrastructure\CurlHttpClient;

/**
 * The opt-in `http_version` option.
 *
 * WHY IT EXISTS
 * -------------
 * Nothing here used to set `CURLOPT_HTTP_VERSION`, so every request took
 * libcurl's default — HTTP/2 over TLS since 7.62. That is the right default and
 * it is unchanged: passing no option sets nothing.
 *
 * But some APIs REQUIRE a version rather than preferring one. Apple's push
 * service is the clear case ("Use HTTP/2 and TLS 1.2 or later"), and on a cURL
 * built without nghttp2 the default silently falls back to HTTP/1.1, which APNs
 * refuses — a failure that looks like a network fault rather than a missing
 * library. A caller that can say `'http_version' => '2'` finds out at the call.
 *
 * MEASURED, NOT ASSUMED: forcing HTTP/1.1 against `api.push.apple.com` fails
 * with "Received HTTP/0.9 when not allowed", while the default and a forced
 * HTTP/2 both negotiate HTTP/2 and get a clean 403. So the option is not
 * decorative — it changes what happens on the wire.
 */
#[CoversClass(CurlHttpClient::class)]
final class HttpVersionTest extends TestCase
{
    private static function resolve(mixed $value): ?int
    {
        $method = (new \ReflectionClass(CurlHttpClient::class))->getMethod('resolveHttpVersion');

        /** @var int|null $resolved */
        $resolved = $method->invoke(null, $value);

        return $resolved;
    }

    private static function http2(): int
    {
        return \defined('CURL_HTTP_VERSION_2TLS') ? \CURL_HTTP_VERSION_2TLS : \CURL_HTTP_VERSION_2_0;
    }

    public function test_no_option_leaves_libcurls_default_alone(): void
    {
        self::assertNull(self::resolve(null));
        self::assertNull(self::resolve(''));
    }

    public function test_an_INTEGER_2_means_HTTP_2_and_not_curl_constant_2(): void
    {
        // The trap this guards. CURL_HTTP_VERSION_1_1 happens to be 2, so an
        // earlier version of this method — which passed integers through as
        // raw constants — turned the obvious `'http_version' => 2` into
        // HTTP/1.1: the exact opposite of what the caller asked for, silently,
        // against a service that requires HTTP/2.
        self::assertSame(self::http2(), self::resolve(2));
        self::assertNotSame(\CURL_HTTP_VERSION_1_1, self::resolve(2));
    }

    public function test_the_string_spellings_a_caller_would_write(): void
    {
        foreach (['2', '2.0', 'http/2', ' 2 ', 'HTTP/2'] as $spelling) {
            self::assertSame(self::http2(), self::resolve($spelling), var_export($spelling, true));
        }
    }

    public function test_http_1_1_and_1_0_are_selectable(): void
    {
        self::assertSame(\CURL_HTTP_VERSION_1_1, self::resolve('1.1'));
        self::assertSame(\CURL_HTTP_VERSION_1_1, self::resolve(1.1));
        self::assertSame(\CURL_HTTP_VERSION_1_0, self::resolve('1.0'));
    }

    public function test_an_unrecognised_value_falls_back_to_the_default(): void
    {
        // Ignored rather than rejected: this is a transport hint, and failing
        // an outbound request over a typo in an optional option would be worse
        // than sending it on the default.
        self::assertNull(self::resolve('nonsense'));
        self::assertNull(self::resolve(99));
        self::assertNull(self::resolve([]));
        self::assertNull(self::resolve(true));
    }

    public function test_prior_knowledge_and_h3_are_available_where_curl_has_them(): void
    {
        if (\defined('CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE')) {
            self::assertSame(\CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE, self::resolve('2-prior-knowledge'));
        }

        self::assertSame(
            \defined('CURL_HTTP_VERSION_3') ? \CURL_HTTP_VERSION_3 : null,
            self::resolve('3'),
        );
    }

    public function test_this_build_of_curl_can_actually_do_http_2(): void
    {
        // Not a test of this plugin — a test of the ENVIRONMENT, recorded here
        // because a build without nghttp2 makes every APNs notification fail
        // and the option above unable to help.
        if (!\function_exists('curl_version')) {
            self::markTestSkipped('ext-curl is not loaded.');
        }

        $version = curl_version();

        self::assertIsArray($version);
        self::assertNotSame(
            0,
            ($version['features'] ?? 0) & \CURL_VERSION_HTTP2,
            'this cURL was built without HTTP/2, so APNs cannot be reached from here at all',
        );
    }
}
