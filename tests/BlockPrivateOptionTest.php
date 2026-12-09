<?php

declare(strict_types=1);

namespace Tests\Unit\Plugins\HttpClient;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\HttpClientResponse;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Plugins\HttpClient\Infrastructure\CurlHttpClient;
use Plugins\HttpClient\Infrastructure\OutboundTarget;

/**
 * The per-request `block_private` option.
 *
 * `HTTP_CLIENT_BLOCK_PRIVATE` is off by default and that default is right for a
 * first-party gateway, which legitimately calls an internal service. It is
 * wrong the moment the URL came from a USER — a webhook endpoint, an avatar to
 * fetch, an OIDC issuer someone typed — because then
 * `http://169.254.169.254/latest/meta-data/` and `http://127.0.0.1:6379/` are
 * the whole attack, and the global setting is not that caller's to change.
 *
 * So the option exists for the caller to declare the destination untrusted.
 * These tests drive `execute()` through reflection because the refusal is
 * returned on its transport-failure channel (a string) rather than thrown, and
 * because the public path wraps it in a retry loop.
 */
#[CoversClass(CurlHttpClient::class)]
#[CoversClass(OutboundTarget::class)]
final class BlockPrivateOptionTest extends TestCase
{
    private function execute(string $url, ?bool $blockPrivate): HttpClientResponse|string
    {
        $client = new CurlHttpClient(defaultTimeout: 1, defaultConnectTimeout: 1, defaultRetry: 0);
        $method = new \ReflectionMethod(CurlHttpClient::class, 'execute');

        return $method->invoke($client, 'POST', $url, [], '{}', 1, 1, null, $blockPrivate);
    }

    /** @return list<array{string}> */
    public static function privateDestinations(): array
    {
        return [
            ['http://127.0.0.1:6379/'],      // a local Redis, unauthenticated by default
            ['http://10.0.0.5/internal'],    // RFC1918
            ['http://192.168.1.1/admin'],    // the router's own console
            ['http://172.16.0.1/'],          // the other RFC1918 block people forget
            ['http://[::1]:6379/'],          // the same Redis, reached over IPv6
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('privateDestinations')]
    public function test_a_private_destination_is_refused_when_the_caller_asks(string $url): void
    {
        $result = $this->execute($url, blockPrivate: true);

        self::assertIsString($result, 'the guard must refuse before curl is touched');
        self::assertStringContainsString('HTTP_CLIENT_BLOCK_PRIVATE', $result);
    }

    public function test_the_option_is_what_makes_the_difference(): void
    {
        // The SAME url, and the only thing that changed is the caller's
        // declaration. Without it the request proceeds to curl and fails for a
        // transport reason instead — which is the existing behaviour every
        // first-party gateway depends on, and must not change.
        $url = 'http://127.0.0.1:1/';

        $refused  = $this->execute($url, blockPrivate: true);
        $attempted = $this->execute($url, blockPrivate: false);

        self::assertIsString($refused);
        self::assertStringContainsString('HTTP_CLIENT_BLOCK_PRIVATE', $refused);

        self::assertIsString($attempted, 'port 1 answers nothing, so this is a transport failure');
        self::assertStringNotContainsString(
            'HTTP_CLIENT_BLOCK_PRIVATE',
            $attempted,
            'opting out must not be overridden by the guard',
        );
    }

    public function test_the_metadata_address_is_refused_either_way(): void
    {
        // Link-local is refused unconditionally — it is not part of the
        // private-range opt-in, because no legitimate first-party gateway calls
        // the cloud metadata service through this port.
        foreach ([null, false, true] as $choice) {
            $result = $this->execute('http://169.254.169.254/latest/meta-data/', $choice);

            self::assertIsString($result);
            self::assertStringContainsString('link-local', $result);
        }
    }

    /** @return list<array{mixed, int, ?int, string}> */
    public static function responseCeilings(): array
    {
        return [
            [null,        1000, null, 'omitted means the app-wide limit'],
            [500,         1000, 500,  'a lower request is honoured'],
            [5000,        1000, 1000, 'a HIGHER request is clamped to the app-wide limit'],
            [0,           1000, null, 'zero would abort every response, including an empty one'],
            [-1,          1000, null, 'negative is nonsense, not "unlimited"'],
            ['abc',       1000, null, 'non-numeric falls back rather than casting to 0'],
            ['512',       1000, 512,  'a numeric string is accepted'],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('responseCeilings')]
    public function test_the_response_ceiling_can_only_be_lowered(
        mixed $requested,
        int $appWide,
        ?int $expected,
        string $why,
    ): void {
        // The app-wide limit is an OOM guard for THIS process, so a caller is
        // not entitled to raise it — a webhook receiver should be read with a
        // small ceiling, and nothing should be able to ask for a large one.
        $method = new \ReflectionMethod(CurlHttpClient::class, 'resolveResponseCeiling');

        self::assertSame($expected, $method->invoke(null, $requested, $appWide), $why);
    }

    public function test_a_public_name_is_not_refused_by_the_private_guard(): void
    {
        // The option must not become "refuse everything". This asserts on the
        // VERDICT rather than making a request, so the test needs no network.
        $target = OutboundTarget::evaluate('https://example.com/hook', blockPrivate: true);

        self::assertFalse(
            $target->isRefused(),
            'blocking private ranges must still allow an ordinary public endpoint',
        );
    }
}
