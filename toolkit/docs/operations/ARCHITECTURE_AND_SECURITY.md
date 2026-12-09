# Architecture and security model

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


[Return to the operations index](../AAREADME.operations.md)

## 1. Production request path

```mermaid
flowchart TD
    C["Browser or research client"] --> N["Dedicated Nginx public frontend"]
    N --> A["Anubis policy and challenge service"]
    A --> H["Apache loopback HTTPS origin"]
    H --> D["Website files, applications and protected datasets"]
```

Observed public address: `198.51.100.11`. The dedicated Nginx configuration is
`/etc/isip-waf/nginx.conf`; its unit is `isip-waf-nginx.service`.
Apache runs as `httpd.service`. The supplied listener checks showed Nginx on
public IPv4 ports 80/443 and Apache on `127.0.0.1:80`/`:443`.

This proves the observed listeners, not the absence of every alternate network
path. IPv6, alternate addresses/ports, other proxies, NAT and future changes
require their own review. Do not assume an IPv4 socket listing audits them.

Known HTTP names redirect to HTTPS with status 308. The default HTTP server
returns 404. The default TLS server uses `ssl_reject_handshake on` to reject
unrecognized TLS hostnames. Certificates are selected per HTTPS server block.

Nginx forwards to `unix:/run/isip-waf-anubis/anubis.sock`. Anubis forwards to the
Apache origin. The design and rehearsals use Apache TLS and origin identity
verification. Do not turn off origin TLS verification to resolve an unrelated
health-check or hostname issue.

## 2. Service identities and runtime boundaries

| Component | Observed identity / boundary |
| --- | --- |
| Nginx workers | `nginx`, observed UID 487 |
| Apache | `apache`, observed UID 48 |
| Anubis | systemd DynamicUser, named `isipwaf`; numeric UID can change |
| Anubis socket group | `nginx` |
| Intended usable socket mode | 0660; startup readiness/identity tests establish usability |
| Anubis runtime directory | `/run/isip-waf-anubis`, declared mode 0750 |
| Nginx runtime directory | `/run/isip-waf-nginx`, declared mode 0755 |

Runtime paths under `/run` are ephemeral. A directory manually created during
troubleshooting is not a durable boot-time provisioning strategy.
`RuntimeDirectory=` gives systemd responsibility when starting the unit.

The observed Nginx unit uses `Type=forking`, a PID file under its runtime
directory, an `ExecStartPre` syntax check, and explicit commands against the
dedicated config. It requires Anubis and starts after it. A service dependency
establishes ordering, **not application socket readiness**.

The observed Anubis unit uses `Type=simple`, `DynamicUser=yes`, `Group=nginx`,
an environment file, `NoNewPrivileges=yes`, `PrivateTmp=yes`,
`ProtectSystem=strict`, and `ProtectHome=yes`. A privileged signing-key staging
helper is configured through `10-isip-signing.conf`. Its role is startup
provisioning, not permission to expose private signing material.

Cross-UID tests established that Nginx could reach the socket and Apache could
not. Reconfirm permissions after a unit, binary or filesystem-label change.
Do not depend on a fixed DynamicUser UID.

## 3. Three different policies

### Browser verification

Anubis evaluates a policy in `/etc/isip-waf/anubis-policy.yaml`. The installed
policy retains a catch-all challenge using algorithm `fast`, difficulty 2,
and challenge status 429, with ordered ALLOW exceptions before it.
The challenge adds computational cost; it does not establish a human identity.
Difficulty changes do not affect routes that are ALLOW and may not invalidate
already granted browser clearance.

Normal clearance was documented as up to 168 hours / seven days. Treat that as
an observed configuration, not a universal promise. Cookies, browser state,
network binding, domains and future configuration can alter the experience.
Do not promise an exact completion time on all devices.

### Traffic budgets

Nginx limits request rates and active requests independently of Anubis ALLOW.
An exempt course download still passes through the frontend limits and Apache.
A 429 can mean an Anubis challenge or a Nginx budget rejection. Status alone
does not distinguish them. Response content and error-log evidence matter.

### Origin authorization

Apache controls authenticated access, including applicable `.htaccess` rules,
directory configuration and permissions. If a request passes Anubis, it has
not thereby been authorized to download restricted EEG data.
An unauthorized request should receive the application's expected denial,
observed as 401 for the EEG directory and TEST file.

## 4. Academic and asset exceptions

For GET and HEAD on `research.example.test` and `www.research.example.test`, the
four prefixes `/publications/`, `/projects/`, `/courses/`, and `/patents/`
were exempted from browser verification. Their exact prefix roots were also
covered by the prepared expression. This is intentionally broad support for
non-JavaScript browsers, wget, curl and research scripts. It is not limited
to well-behaved clients and does not classify request legitimacy.

Earlier rules allowed `/robots.txt`, `/favicon.ico` and five exact public images:

| Image path |
| --- |
| `/conferences/ieee_spmb/2020/images/ieee_filmstrip.jpg` |
| `/images/general/logos/nedc/v03/logo_nedc_transparent_v03_lowres.png` |
| `/images/general/logos/ieee/ieee_logo.jpg` |
| `/images/general/logos/ieee/ieee_logo_blue.jpg` |
| `/images/general/logos/ieee/ieee_sp_logo.jpg` |

The first image paths used `www.research.example.test` and redirected to the
canonical non-WWW host. Fresh clients could receive challenge HTML where an
image was expected. Exceptions covered both the redirecting and destination
hosts. A previously cleared browser could hide this problem, which is why
fresh-client acceptance checks are necessary.

Do not implement script access by trusting the literal wget/curl User-Agent.
It is trivial to impersonate. Define access by route, method, origin
authorization and resource budgets.

## 5. Classroom classification and limits

The classroom overlay modifies only two HTTPS server blocks: the ISIP names
above. Other eleven protected blocks retain the original limits. The original
all-site total key is `$hostname`, the Nginx machine hostname, not `$host` from
the request. That deliberately shares the same overall counter across hosts.

The original settings were 10 requests/second, burst 40 with nodelay, 16 active
requests per IP, and overall 128. The classroom policy introduces separate
browsing and bulk keys, with empty keys excluding a request from the other class.

Classification order is significant:

1. Normalized `/courses` and descendants use classroom/browsing limits,
   including `resources/data` and archive extensions.
2. `/projects/datasets/data` and descendants use bulk limits.
3. Outside Courses, case-insensitive extensions zip, gz, tgz, tar, bz2, xz, 7z,
   rar, iso, edf, dat and npy use bulk limits.
4. Other routes use browsing limits, including ordinary CSS, JS, images and PDF.

The map uses `$uri`, so the query string is not part of classification.
This is a route heuristic. It does not measure file size, CPU cost, bandwidth,
or the number of backend workers consumed. A huge course file is still a
classroom request. Unknown download extensions and expensive dynamic endpoints
can use browsing limits. Review actual workloads rather than claiming universal
bulk isolation.

| Candidate now committed on ISIP hosts | Value |
| --- | --- |
| Browsing rate per IP | 60 requests/second |
| Browsing burst | 600 |
| Delay threshold | 120 excess requests |
| Browsing active requests per IP | 128 |
| Bulk rate per IP | 10 requests/second |
| Bulk burst | 40, nodelay |
| Bulk active requests per IP | 16 |
| Classified bulk total across the two ISIP hosts | 32 |
| Existing overall cap across protected locations | 128 |

The delay threshold allows the initial excess burst through without delay by
that limiter; later excess requests wait, and requests exceeding the burst are
rejected. A burst of 600 is **not** a promise to admit 600 active requests: the
connection budgets also apply. Pending requests can count toward those budgets.
In HTTP/2, concurrent requests can be counted separately; the private test did
not exercise HTTP/2.

The 32 bulk cap leaves potential overall room for browsing only with respect
to this classification and scope. Traffic on other unchanged hosts or expensive
unclassified requests can consume the overall allowance. No fair-share scheduler,
reserved Apache worker pool, per-user quota or bandwidth cap was introduced.

## 6. Public IPs and trust

An SSID is a Wi-Fi network name. The server does not see it. NAT may make a
classroom or a larger institution share a public address; one SSID may use
multiple public addresses, and different SSIDs may share one. A VPN can change
the visible address. Never infer university egress ranges from the web server's
own subnet.

Nginx overwrites inbound `X-Real-IP` and `X-Forwarded-For` with `$remote_addr`.
Apache's permanent remote-IP configuration trusts loopback for the chosen
header. Its access-log format uses `%a` for the interpreted client address.
`%{c}a` represents the connection peer, which should remain the proxy address.
Tests with forged `192.0.2.123` headers showed that address was not logged.

Treat this as a trusted-proxy chain, not a general-purpose instruction to trust
all forwarded headers. Local processes able to reach the origin may still
submit requests directly. Expanding trusted proxies or enabling public Apache
listeners changes the security boundary and requires a separate review.

## 7. Presentation and custom binary

Nginx supplies plain verification CSS at the exact Xess stylesheet location.
The visible heading is “Verifying your browser...”; artwork/footer display is
suppressed. CSS-only hiding did not remove old prose from underlying HTML, so
a custom neutral-English Anubis build was installed separately.

The custom build replaces the relevant catalog text and includes only English
catalogs. Its service override selects a separate executable; the packaged
`/usr/bin/anubis` is preserved. It does not make JavaScript challenges invisible,
remove proof of work, or translate the websites themselves to English.

The audited source catalog and tested HTML/JSON responses did not contain the
reviewed unwanted commentary. This is not a blanket guarantee about every
future error, policy-authored message, external link or old browser cache.
Restoring the stock executable can restore its original embedded text even if
the CSS still hides some elements.
