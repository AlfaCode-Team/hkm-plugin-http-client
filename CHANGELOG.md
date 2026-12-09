# Changelog

All notable changes to `hkm-plugin-http-client` are documented here.

## 1.2.0 — 2026-12-09
### Added

- **`'block_private' => true` — a per-request opt-in to refusing private and
  reserved ranges.** `HTTP_CLIENT_BLOCK_PRIVATE` stays off by default, which is
  right for a first-party gateway calling an internal service and wrong the
  moment the URL came from a USER: a webhook endpoint, an avatar to fetch, an
  OIDC issuer somebody typed. For those, `http://169.254.169.254/latest/meta-data/`
  and `http://127.0.0.1:6379/` are the whole attack, and the global setting is
  not that caller's to change — turning it on app-wide would break the internal
  calls it was off for. So the caller declares the destination untrusted instead.

  The verdict is re-evaluated on **every retry** rather than once per request,
  because a name that resolves publicly on the first attempt and privately on
  the second is the rebind attack, and caching it across attempts would hand it
  exactly the window it needs.

  Omitting the option changes nothing; passing `false` opts out even when the
  env var is on.

### Fixed

- **The SSRF guard could be bypassed by a DNS rebind, and said so itself.** The
  check resolved the host and cURL then resolved it *again*, so an answer that
  changed between the two lookups decided where the request actually went. The
  address that was inspected and the address that was connected to were never
  required to be the same one.

  The policy now hands the verified addresses to cURL through
  `CURLOPT_RESOLVE`, so the connection can only reach an address that was
  inspected. A second DNS answer — hostile, or merely round-robin — cannot be
  substituted. An IP literal is not pinned: the URL already names the address
  that was checked.

  This also removes cURL's own resolution step on a pinned request, so it is
  not a second lookup added on top of the first.

- **The guard could not see `/etc/hosts`, which is where hand-mapped hosts
  live.** Resolution used `dns_get_record()`, which queries DNS directly and
  does not consult the system resolver. Measured on this workstation:
  `dns_get_record('app.hkm.local')` returns an **empty** record set — so the
  address loop ran zero times and the host passed the guard completely
  unchecked — while `getaddrinfo` answers `127.0.0.1`. Every locally mapped
  development host was exempt from the link-local block, which is a strange
  place to have a blind spot: a name an operator pointed somewhere by hand is
  exactly the kind that might point at `169.254.169.254`.

  Resolution now prefers `getaddrinfo` (`ext-sockets`), the same resolver cURL
  uses, for both address families. `dns_get_record()` remains as the fallback
  where `ext-sockets` is absent, with the limitation intact and no worse than
  before — `ext-sockets` is now listed under `suggest` for that reason.

  It is also dramatically faster: that same `.local` lookup took **60 seconds**
  to return nothing through `dns_get_record()` and under a millisecond through
  `getaddrinfo`.

### Changed

- The policy moved out of `CurlHttpClient` into **`OutboundTarget`**, which
  returns the verdict and the pin together so the two cannot drift apart.
  `CurlHttpClient::assertUrlIsAllowed()` remains as a one-line delegation.
  No public API changed.

- A host that cannot be resolved here is still allowed through unpinned, and
  that is now written down rather than implied: nothing was verified, so there
  is nothing to bypass. Refusing those names would break every host reachable
  only through a resolver this process cannot query.

## 1.2.0

### Fixed

- **The SSRF protocol restriction was never applied.** This is the important
  entry: `CURLOPT_PROTOCOLS_STR` was set through a conditional array SPREAD,

  ```php
  ...(defined('CURLOPT_PROTOCOLS_STR')
      ? [CURLOPT_PROTOCOLS_STR => 'http,https']
      : [CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS]),
  ```

  and cURL option constants are **integers**, which PHP's array unpacking
  RENUMBERS. So the value did not land on option `10318`. It landed on the
  array's next free integer key — `19914` — which is `CURLOPT_BINARYTRANSFER`,
  an option PHP has ignored since 5.1.2 and deprecated outright in 8.4. No
  error, no warning, and the restriction silently absent on every build.

  Measured: with the option genuinely applied, curl answers
  `Protocol "file" is disabled`. Without it, `file:///etc/passwd` returns the
  file — 9350 bytes of it on the machine this was found on.

  `assertUrlIsAllowed()` still rejected a non-http scheme before curl was
  reached, so this was the loss of a defence-in-depth layer rather than an open
  door. But it was the layer that does not depend on the URL check being
  complete, and it had been inert for its whole existence.

  Conditional options are now assigned explicitly after the literal, and a
  regression test pins both the language behaviour and the live refusal.

### Added

- **An opt-in `http_version` request option.** Passing nothing is unchanged:
  libcurl keeps its own default, which has been HTTP/2 over TLS since 7.62 and
  is what every request here has always got.

  Some APIs require a version rather than preferring one. Apple's push service
  is the clear case — *"Use HTTP/2 and TLS 1.2 or later"* — and on a cURL built
  without nghttp2 the default falls back to HTTP/1.1, which APNs refuses, with a
  failure that looks like a network fault rather than a missing library.

  ```php
  $http->request('POST', $url, ['http_version' => '2']);
  ```

  Accepts `'1.0'`, `'1.1'`, `'2'`, `'2-prior-knowledge'`, `'3'` and the
  `http/x` spellings. An unrecognised value is IGNORED rather than rejected: it
  is a transport hint, and failing an outbound request over a typo in an
  optional option would be the worse outcome.

  **An integer means a version number, not a cURL constant.** That was got
  wrong first: raw integers were passed through as constants, and
  `CURL_HTTP_VERSION_1_1` happens to be `2` — so the obvious
  `'http_version' => 2`, meaning HTTP/2, produced HTTP/1.1. The exact opposite
  of the request, silently, against a service that requires HTTP/2.

- **`HTTP_CLIENT_BLOCK_PRIVATE` declared in `module.json` `config[]`.** It was
  read by the SSRF guard and declared nowhere, so `hkm plugins enable` never
  seeded it and it always read null — an opt-in hardening flag that could not
  be opted into from a project `.env`. Found by `ground check`.
