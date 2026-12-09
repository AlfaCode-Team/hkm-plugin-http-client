<?php

declare(strict_types=1);

namespace Tests\Unit\Plugins\HttpClient;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Plugins\HttpClient\Infrastructure\OutboundTarget;

/**
 * The SSRF policy AND the address pinning that makes it hold.
 *
 * The pinning tests are the point of this file. The policy half was already
 * covered by SsrfGuardTest, and it was passing the whole time the guard was
 * bypassable: the check resolved the host, and curl then resolved it again and
 * connected whereever the second answer pointed. A test that only asserts the
 * verdict cannot see that, which is why these assert the PIN.
 */
#[CoversClass(OutboundTarget::class)]
final class OutboundTargetTest extends TestCase
{
    // ── Pinning ───────────────────────────────────────────────────────────────

    public function test_a_resolving_name_is_pinned_to_what_was_inspected(): void
    {
        $target = OutboundTarget::evaluate('http://localhost/x');

        self::assertFalse($target->isRefused());
        self::assertNotNull($target->pin, 'a name that resolved must be pinned');
        self::assertNotSame([], $target->addresses);

        // The pin and the inspected set must be the SAME set. If they can drift,
        // the guard is checking one thing and allowing another — which is the
        // entire defect this class exists to close.
        foreach ($target->addresses as $ip) {
            $member = str_contains($ip, ':') ? "[{$ip}]" : $ip;
            self::assertStringContainsString($member, $target->pin);
        }

        self::assertSame(
            \count($target->addresses),
            \substr_count($target->pin, ',') + 1,
            'the pin must carry every inspected address and nothing else',
        );
    }

    public function test_an_ipv6_address_is_bracketed_in_the_pin(): void
    {
        $target = OutboundTarget::evaluate('http://localhost/x');

        $v6 = array_values(array_filter(
            $target->addresses,
            static fn (string $ip): bool => str_contains($ip, ':'),
        ));

        if ($v6 === []) {
            // Asserting on ::1 would make this a test of the host's /etc/hosts.
            self::assertNotNull($target->pin);
            self::markTestSkipped('this host does not resolve localhost to an IPv6 address');
        }

        foreach ($v6 as $ip) {
            // CURLOPT_RESOLVE parses on ':', so an unbracketed v6 address makes
            // the whole entry unparseable and curl silently ignores the pin —
            // failing open, which is the worst available outcome.
            self::assertStringContainsString("[{$ip}]", (string) $target->pin);
        }
    }

    /** @return list<array{string, int}> */
    public static function portCases(): array
    {
        return [
            ['http://localhost/x', 80],
            ['https://localhost/x', 443],
            ['http://localhost:8080/x', 8080],
            ['https://localhost:8443/x', 8443],
        ];
    }

    #[DataProvider('portCases')]
    public function test_the_pin_carries_the_right_port(string $url, int $expected): void
    {
        $target = OutboundTarget::evaluate($url);

        // curl's resolve cache is keyed on host AND port: a pin written for the
        // wrong port simply never matches, so the request resolves normally and
        // the protection is absent without anything looking wrong.
        self::assertStringStartsWith("localhost:{$expected}:", (string) $target->pin);
    }

    public function test_an_ip_literal_is_not_pinned(): void
    {
        $target = OutboundTarget::evaluate('http://93.184.216.34/x');

        self::assertFalse($target->isRefused());
        self::assertNull($target->pin, 'there is nothing to pin: the URL names the address');
        self::assertSame(['93.184.216.34'], $target->addresses);
    }

    public function test_a_bracketed_ipv6_literal_is_not_pinned_and_keeps_its_address(): void
    {
        $target = OutboundTarget::evaluate('http://[2606:2800:220:1:248:1893:25c8:1946]/x');

        self::assertFalse($target->isRefused());
        self::assertNull($target->pin);
        self::assertSame(['2606:2800:220:1:248:1893:25c8:1946'], $target->addresses);
    }

    public function test_a_name_that_does_not_resolve_is_allowed_but_unpinned(): void
    {
        // .invalid is reserved by RFC 2606 and never resolves.
        $target = OutboundTarget::evaluate('http://does-not-exist.invalid/x');

        // Unchanged behaviour, and stated in the class: nothing was verified, so
        // there is nothing to pin. Refusing here would break every host this
        // process cannot resolve but curl can.
        self::assertFalse($target->isRefused());
        self::assertNull($target->pin);
        self::assertSame([], $target->addresses);
    }

    public function test_a_refused_target_never_carries_a_pin(): void
    {
        // The invariant a caller depends on: it checks isRefused() and then,
        // separately, applies the pin. A refusal that still carried one would
        // let a bypass through the second branch.
        foreach (['http://169.254.169.254/', 'ftp://example.com/', 'http:///nohost'] as $url) {
            $target = OutboundTarget::evaluate($url);

            self::assertTrue($target->isRefused(), $url);
            self::assertNull($target->pin, $url);
        }
    }

    // ── The /etc/hosts blind spot ─────────────────────────────────────────────

    public function test_the_system_resolver_is_used_so_the_hosts_file_is_visible(): void
    {
        if (!\function_exists('socket_addrinfo_lookup')) {
            self::markTestSkipped('ext-sockets is absent, so the DNS-only fallback is in use');
        }

        // A name from /etc/hosts under .local: reserved for mDNS by RFC 6762, so
        // it is never in public DNS, and present here only because an operator
        // mapped it by hand.
        //
        // That makes it the exact discriminator. The old implementation used
        // dns_get_record() alone, which queries DNS and cannot see /etc/hosts,
        // so such a host resolved to NOTHING during the check, skipped the
        // address loop entirely, and sailed through the guard — an operator who
        // pointed a name at 169.254.169.254 by hand got no protection at all.
        //
        // Measured on this workstation: dns_get_record('app.hkm.local') returns
        // EMPTY and takes SIXTY SECONDS to do it, while getaddrinfo answers
        // 127.0.0.1 in under a millisecond. Nothing here may call
        // dns_get_record(), or this test alone outlasts the whole suite.
        $hostsOnly = self::hostsFileNames()[0] ?? null;

        if ($hostsOnly === null) {
            self::markTestSkipped('no .local /etc/hosts name available on this machine');
        }

        if (!@socket_addrinfo_lookup($hostsOnly, null, ['ai_socktype' => SOCK_STREAM])) {
            self::markTestSkipped("[{$hostsOnly}] is in /etc/hosts but the system resolver does not answer for it");
        }

        $target = OutboundTarget::evaluate('http://' . $hostsOnly . '/x');

        self::assertNotSame(
            [],
            $target->addresses,
            "[{$hostsOnly}] is in /etc/hosts; the policy must see its address, not an empty set",
        );
        self::assertNotNull($target->pin);
    }

    /**
     * Names from /etc/hosts that end in .local and carry at least three labels.
     *
     * Both filters are load-bearing:
     *
     *  - `.local` is reserved for mDNS and never in public DNS, which is what
     *    makes the name prove the system resolver was used;
     *  - three labels, because a TWO-label .local name goes out to mDNS and
     *    costs about five seconds on macOS. A deeper name is answered from
     *    /etc/hosts immediately.
     *
     * @return list<string>
     */
    private static function hostsFileNames(): array
    {
        $contents = @file_get_contents('/etc/hosts');
        if (!\is_string($contents)) {
            return [];
        }

        $names = [];
        foreach (explode("\n", $contents) as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) {
                continue;
            }

            $fields = preg_split('/\s+/', $line) ?: [];
            foreach (\array_slice($fields, 1) as $name) {
                if (!str_ends_with($name, '.local') || substr_count($name, '.') < 2) {
                    continue;
                }
                $names[] = $name;
            }
        }

        return array_values(array_unique($names));
    }

    // ── Policy (the half SsrfGuardTest already covered, re-asserted here) ─────

    public function test_cloud_metadata_is_refused(): void
    {
        $target = OutboundTarget::evaluate('http://169.254.169.254/latest/meta-data/');

        self::assertTrue($target->isRefused());
        self::assertStringContainsString('link-local', (string) $target->rejection);
    }

    public function test_ipv6_link_local_is_refused(): void
    {
        self::assertTrue(OutboundTarget::evaluate('http://[fe80::1]/')->isRefused());
    }

    /** @return list<array{string}> */
    public static function forbiddenSchemes(): array
    {
        return [['file:///etc/passwd'], ['gopher://x/'], ['dict://localhost:11211/'], ['scp://h/f'], ['ftp://h/f']];
    }

    #[DataProvider('forbiddenSchemes')]
    public function test_non_http_schemes_are_refused(string $url): void
    {
        self::assertTrue(OutboundTarget::evaluate($url)->isRefused());
    }

    public function test_private_addresses_pass_by_default(): void
    {
        // Service-to-service calls to internal hosts are a normal use of this
        // client. The flag is passed explicitly so this never depends on ambient
        // environment, which is how the original test had to be written.
        self::assertFalse(OutboundTarget::evaluate('http://10.0.0.5/internal', false)->isRefused());
    }

    public function test_private_addresses_are_refused_when_asked(): void
    {
        $target = OutboundTarget::evaluate('http://10.0.0.5/internal', true);

        self::assertTrue($target->isRefused());
        self::assertStringContainsString('private or reserved', (string) $target->rejection);
    }

    public function test_loopback_is_refused_when_private_is_blocked(): void
    {
        self::assertTrue(OutboundTarget::evaluate('http://127.0.0.1/x', true)->isRefused());
    }

    public function test_a_url_without_a_host_is_refused(): void
    {
        self::assertTrue(OutboundTarget::evaluate('http:///nohost')->isRefused());
    }
}
