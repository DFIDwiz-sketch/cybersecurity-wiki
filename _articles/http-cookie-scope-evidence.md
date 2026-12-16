---
title: "HTTP Cookie Scope · Trace Issuance, Delivery and Session Decisions"
description: "Follow Set-Cookie and Cookie across the browser, proxy and application, then verify nine domain, path and deletion cases in a loopback lab."
category: network
tags: [HTTP, Cookies, Browser Security, Blue Team, DFIR]
level: Beginner
updated: "2026-12-17"
translation_url: /ko/wiki/http-cookie-scope-evidence/
---

A user logs out, but the next request still contains a cookie named `sid`. Another user reaches the login page even though the server sent `Set-Cookie`. The investigation needs four separate observations: issuance, client storage, request delivery, and the application's session decision. Start with [HTTP request and response evidence]({{ '/wiki/http-evidence/' | relative_url }}) if you have not traced a browser request through a proxy before.

## 1. Follow one session from sign-in to logout

HTTP requests can reach different application processes over time. A **session** lets those processes associate a series of requests with a signed-in account. In a common design the server generates an unpredictable identifier and stores the corresponding account, authentication time and expiry on the server. A **cookie** is a client-held name/value pair with delivery rules. Some cookies carry preferences, and some applications use a signed token in a cookie instead of an opaque identifier. Either design needs a separate policy for accepting it.

1. After a valid sign-in, the response from `https://shop.example.test` includes `Set-Cookie: __Host-session=DEMO; Path=/; Secure; HttpOnly; SameSite=Lax`. `DEMO` is a label, never an operational value.
2. The browser evaluates the response's URL, cookie attributes and applicable profile policies. The cookie is host-only because it omits `Domain`. Supporting clients enforce the `__Host-` requirements: a secure origin and `Secure`, an explicit `Path=/`, and no `Domain` attribute.
3. An eligible later request to `https://shop.example.test/orders` includes `Cookie: __Host-session=DEMO`. The request omits the original attributes. A sibling host such as `help.example.test` is outside this host-only scope even though it is ordinarily same-site over HTTPS.
4. The application checks the session or token, expiry and authorization for the requested order. At logout, invalidate the server-side session where the design supports it and send a matching expiration cookie, for example `__Host-session=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0` over HTTPS. For self-contained tokens, document how logout, expiry and revocation are enforced.

<figure>
  <img src="{{ '/assets/diagrams/http-cookie-scope-evidence-en.svg' | relative_url }}" alt="Four observation points: response issues Set-Cookie, client accepts and stores it, a matching request returns Cookie, and the application makes its session decision." width="360" height="330">
  <figcaption>Use response metadata, browser diagnostics and application events for different parts of the same request trail.</figcaption>
</figure>

## 2. Read the attributes as separate controls

| Attribute | What the client does | What to check |
| --- | --- | --- |
| No `Domain` | Uses host-only scope for the response host. | The actual response host, including login redirects. Cookie matching does not distinguish TCP ports. |
| `Domain=example.test` | Sends to that domain and matching subdomains, subject to other restrictions. The issuer must domain-match, and modern browsers reject public suffix scopes. | Which hosts share the parent domain, especially services with a different trust boundary. A leading dot has no effect. |
| `Path=/admin` | Matches `/admin` and `/admin/report`. The slash boundary excludes `/administrator`. An omitted path defaults based on the response URL's directory. | The final URL after redirects and each recorded cookie's path. Paths influence delivery and do not provide an isolation boundary for same-origin scripts. |
| `Secure` | Restricts sending to a secure context as defined by the client, typically HTTPS. | Scheme on the browser-facing hop. Some clients make a localhost exception. |
| `HttpOnly` | Keeps the cookie out of non-HTTP APIs such as `document.cookie`, while eligible browser requests can still carry it. | Browser storage and network diagnostics. A script running in the origin can still make authenticated requests. |
| `SameSite` | `Strict` limits delivery to same-site contexts. `Lax` also allows certain top-level cross-site navigations using safe methods. `None` allows cross-site use in supporting browsers and requires `Secure`. | Top-level site, schemes, request type and method, explicit attribute and browser version. Defaults and third-party restrictions vary. |
| `Max-Age` / `Expires` | Controls client-side lifetime. `Max-Age` takes precedence where both are supported, and zero expires a matching entry. | Name, domain scope and path of the original entry. Check application expiry separately. |

A browser **origin** is defined by scheme, host and port. For cookie SameSite decisions, a **site** generally uses scheme and registrable domain. For example, the HTTPS shop and help hosts above can be same-site while remaining cross-origin. CORS governs browser access to cross-origin responses, so check [CORS evidence]({{ '/wiki/http-cors-evidence/' | relative_url }}) alongside cookie rules during a cross-origin sign-in. Cookie omission in a cross-site iframe can also reflect browser privacy settings, partitioning or request credentials mode.

## 3. Recognize collisions and session abuse

A permitted parent-domain cookie can reach multiple subdomains. If those hosts have different owners, broad scope increases exposure. A malicious or misconfigured issuer can also cause same-name entries with distinct paths or domains to coexist. A request can therefore contain `sid=demo-admin; sid=demo-root`. The wire representation provides neither the original paths nor the issuer. Parsing the first or last value can give different outcomes across middleware. Capture a duplicate count before any parser discards entries and define an explicit policy for ambiguous authentication cookies.

**Session fixation** occurs when an application accepts a session identifier that someone else already knows and keeps using it after the account signs in. Generating a fresh identifier after authentication or a privilege change and invalidating the earlier identifier cuts that link. **Session replay** occurs when a still-valid bearer value is presented again. Browser flags constrain delivery and reading, while the application must enforce expiry, revocation and authorization. Repeated presentation of one session identifier is normal in a single browser, so evaluate multiple observations before classifying replay. Use CSRF protection appropriate to the application for operations that change state, including designs that require cross-site cookies.

## 4. Collect and correlate before changing configuration

| Observation point | Minimum fields to preserve | What it establishes |
| --- | --- | --- |
| Browser Network and Storage on an approved test profile | Client version, top-level site, request scheme/host/path and method, redirects, cookie name and attributes, inclusion or blocked reason when exposed | Whether this client accepted or returned the cookie. Diagnostic labels vary between browsers. |
| TLS-terminating proxy and application ingress | UTC time, trustworthy request ID, authority, route template, status, cookie name presence and duplicate count, configured backend | Which hop saw a cookie and where to compare behavior. Encrypted traffic at a passive tap won't ordinarily expose the headers. |
| Application authentication and authorization | Request ID, session lifecycle event, decision reason, pseudonymous correlation ID, account/tenant reference where approved, build or config revision | Whether the session was issued, rotated, rejected, revoked or accepted for an operation. |

Never log raw session values, full Cookie/Set-Cookie headers or unredacted HAR files into shared systems. Prefer a server-generated audit ID or a separate, keyed correlation value that the application never accepts as a credential. At each hop record whether fields are available and sanitized. In the absence of a request ID, use a narrow UTC window, route and trustworthy host metadata and label any inferred join.

This is a synthetic incident timeline. At `10:04:23Z`, request `r-21` receives 204 from `/logout` with a deletion at `Path=/account`. The issuance record has `Path=/`. At `10:04:26Z`, `r-22` reaches `/orders` with one matching cookie name and the application records `session_revoked`. Here the client deletion missed and server invalidation worked. If `r-22` recorded an authenticated action, compare the server's lookup and invalidation across replicas and preserve the provenance of both records before concluding that logout failed.

A useful initial detection joins `session_revoked` to later `session_accepted` on the trusted audit ID for the same tenant. Check clock skew, in-flight requests, rollback and expected propagation before escalating. Track duplicate authentication cookie counts by route and release version. If exposure is confirmed, revoke affected sessions, inspect actions during the exposure window, fix scope or parsing, and rerun the original flow using fresh and pre-existing test profiles.

## 5. Run a loopback-only control test

Use Python 3.8+ and curl on an authorised machine with loopback listeners enabled. [Download the Python lab]({{ '/assets/labs/http-cookie-scope-evidence.py' | relative_url }}). The script binds an ephemeral port on `127.0.0.1`, pins all three reserved test names to it with curl's `--resolve`, disables proxy use and ignores curl's user config. Its cookie jar lives in an automatically cleaned temporary directory. The local HTTP listener echoes only synthetic labels sent by curl. The lab uses no browser profile or real session.

~~~sh
python3 http-cookie-scope-evidence.py
~~~

The lab executes nine checks. The first request has no cookie. After seeding, a root request carries only the root-scoped `sid` plus `theme`, and `/admin/report` carries both `sid` values. `/administrator` misses the narrower scope. The child and sibling hosts receive only `theme` because it has the parent-domain scope. Expiration sent for `/account` leaves both `sid` entries. Expiration at `/admin` removes only the narrow one, and expiration at `/` leaves only `theme`. Neither the script nor its assertions rely on cookie order.

On a connection error, check whether the environment permits a loopback listener and whether curl is on PATH. On a scope mismatch, record `curl --version`, the case and the printed pair list. Start with a fresh run and avoid using a manually injected Cookie header because it bypasses the cookie engine. The nine checks were executed with Python 3.12.16 and curl 8.14.1. Browser SameSite, JavaScript access, Secure and prefix enforcement, HTTPS and production session handling were reviewed or described separately from the executed lab.

## 6. Check your reasoning

1. **The response contains `Set-Cookie` but the next request has no cookie. Where do you look?** Verify the browser's accepted/rejected state, response host, next URL, expiry, request type and site context. Trace redirects and confirm that the request you saw followed the issuance.
2. **Two entries named `sid` arrive. Which is the more trusted one?** The request alone cannot establish this. Use issuance and client storage evidence and verify the application's handling of ambiguous inputs.
3. **A 204 logout response was followed by a request carrying `sid`. Can you declare compromise?** Confirm the deletion scope and application lifecycle record. A retained cookie can map to a revoked or expired session.
4. **A request is same-site. Does this imply same-origin?** Same-site and same-origin use different comparisons. HTTPS sibling hosts can be same-site while their different hosts make them cross-origin.

Completion means explaining each of the four decisions with distinct evidence, recording nine lab results, and writing a short incident note that separates an observation from the session verdict.

## Official and project references

Reviewed 2026-12-17.

- [RFC 6265, sections 4–5 and 8](https://www.rfc-editor.org/rfc/rfc6265.html) · April 2011. Baseline header semantics, storage, delivery and limitations.
- [IETF HTTPbis cookie draft revision 22](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/) · Revision dated December 2025 and Datatracker status checked in December 2026. Active Internet-Draft covering SameSite and prefixes.
- [MDN Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie) · Living browser documentation. Attribute definitions, default caveats and compatibility.
- [curl HTTP Cookies](https://curl.se/docs/http-cookies.html) · Living product documentation. Cookie engine, jar and localhost behavior.
- [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) · Living project guidance on scope, rotation, expiration and session logging.

**Related learning** · [HTTP request and response evidence]({{ '/wiki/http-evidence/' | relative_url }}) → Cookie scope → [CORS decisions]({{ '/wiki/http-cors-evidence/' | relative_url }}) and [HSTS upgrades]({{ '/wiki/http-hsts-evidence/' | relative_url }}).
