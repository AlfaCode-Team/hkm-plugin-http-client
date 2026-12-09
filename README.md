# hkm-plugin-http-client

> HKM Kernel plugin — provides **`http.client`**.
> Part of the [HKM Kernel](https://github.com/AlfaCode-Team/hkm-kernel) Gated Demand Architecture framework.

[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)
![PHP](https://img.shields.io/badge/PHP-8.4%2B-777bb4)

## Install

```bash
composer require alfacode-team/hkm-plugin-http-client
# or, from a project:
hkm plugins add http-client
```

## Capability

Provides `http.client`.

## Outbound safety

Every request is checked before cURL is touched, and the connection is then
**pinned to the addresses that were checked**.

| Rule | Default | Notes |
| --- | --- | --- |
| Scheme must be http/https | always on | `CURLOPT_PROTOCOLS*` enforces it again at the cURL level |
| Link-local refused — `169.254.0.0/16`, `fe80::/10` | always on | Every major cloud serves instance metadata on `169.254.169.254` and hands out IAM credentials to anything that asks |
| Private/reserved ranges refused | **off** — `HTTP_CLIENT_BLOCK_PRIVATE=true`, or per request | Service-to-service calls to internal hosts are a normal use of this client, so blocking them by default would break them silently |
| Response body ceiling | `HTTP_CLIENT_MAX_RESPONSE_BYTES` (32 MB) | Aborted mid-transfer |

### `'block_private' => true` — when the URL came from a user

The global default is right for a first-party gateway and **wrong for a URL
somebody typed**. A webhook endpoint, an avatar to fetch, an OIDC issuer
pasted into a form: for those, `http://169.254.169.254/latest/meta-data/` and
`http://127.0.0.1:6379/` are the whole attack — and the global setting is not
that caller's to change, because turning it on app-wide would break the
internal calls it was off for.

So the caller declares the destination untrusted, per request:

```php
$this->http->request('POST', $userSuppliedUrl, [
    'body'          => $payload,
    'block_private' => true,
    'retry'         => 0,
]);
```

The verdict is re-evaluated on **every retry**, not cached for the request: a
name that resolves publicly on the first attempt and privately on the second is
the rebind attack, and reusing the first verdict would hand it exactly the
window it needs.

Omit the option and nothing changes — it reads `HTTP_CLIENT_BLOCK_PRIVATE` as
before. Passing `false` opts out even when the env var is on.

**Registration-time validation of a user-supplied URL can never be
authoritative**, whatever this option does: DNS can change between the moment a
URL is saved and the moment it is fetched. Treat a check at save time as
advice to the person typing, and this one as the control.

**The pin is why the check holds.** A host name is resolved once here, every
address it returns is inspected, and those exact addresses are handed to cURL
through `CURLOPT_RESOLVE`. Without that, cURL resolves the name a *second*
time and can connect to an address the check never saw — a DNS-rebind window
that was open, and documented as open, until it was closed. An IP literal is
not pinned, because the URL already names the address that was checked.

**`ext-sockets` is strongly recommended.** When present, resolution goes
through `getaddrinfo`, which is the system resolver: it sees `/etc/hosts`,
`nsswitch` and everything else cURL itself will see. Without it the fallback is
`dns_get_record()`, which queries DNS directly and therefore **cannot see
`/etc/hosts` at all** — a name mapped there by hand gets no address check and
no pin. Measured on macOS, that fallback also takes **60 seconds** to return
nothing for a `.local` name, where `getaddrinfo` answers in under a
millisecond.

**The remaining limit, stated plainly:** a host this process cannot resolve is
neither checked nor pinned — it is passed to cURL to resolve and, usually,
fail on. Refusing unresolvable names would break every host reachable only
through something this process cannot query. Nothing is verified in that case,
so there is nothing to bypass; it is the pin not applying rather than a hole in
it.

## Documentation

- [Kernel guides](https://github.com/AlfaCode-Team/hkm-kernel/tree/main/docs/guides) — the framework contracts this plugin builds on.

## License

MIT — see [LICENSE](LICENSE).
