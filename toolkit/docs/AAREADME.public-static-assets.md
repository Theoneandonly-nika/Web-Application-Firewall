# ISIP public static assets and fresh-visitor verification

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


file: docs/AAREADME.public-static-assets.md  
revision: 20261127 (NE) — Record dependency-policy correction and audit procedure.  
intended location: /opt/isip-waf/docs/AAREADME.public-static-assets.md

## Status and scope

This note documents the proposed `public-static-assets` policy and the evidence
that led to it. At the time of writing, commands to create, validate and apply
the candidate have been supplied, but successful application and a subsequent
browser report have **not been provided**. Do not treat this document as a
production deployment receipt.

The affected hostnames are `research.example.test` and
`www.research.example.test`. This change does not extend the public asset policy
to every hostname behind the frontend. Toolkit sources live in `/opt/isip-waf`;
installed policy and runtime state remain in their system locations.

## Incident and underlying cause

Professor Picone reported missing graphs and images on a first visit to the
Neuronix website using Brave on Android. The page appeared correctly after he
visited the ISIP home page and returned. The problem was also reproduced in a
fresh private desktop browser session.

Browser evidence showed that a shared jQuery script returned HTTP 429 with
`Content-Type: text/html` and an Anubis verification cookie. A browser resource
request was receiving challenge HTML instead of JavaScript. Other stylesheets,
scripts and images failed in the same session. The subsequent `$ is not defined`
exception was a consequence of jQuery not loading.

A 429 alone does not distinguish an Anubis challenge from Nginx rate limiting.
Here, challenge response content and headers identified Anubis for the observed
jQuery failure. Other 429s still require examination rather than assumption.

The policy permitted public document sections such as `/projects/` and
`/courses/`, but their dependencies lived in other directories. A page's URL
prefix was not a complete description of the resources needed to render it.
Existing clearance cookies or cached resources could mask the first-visit
problem. Reloading successfully did not prove that the policy was correct.

An initial shared-assets rule covered `/bootstrap/`, `/chart.js/`,
`/templates/bootstrap/` and `/images/`. Manual fresh-session rendering improved.
The automated smoke check then found a remaining class of dependencies at the
website root: `/index.css`, `/header.css` and `/footer.css`.

## Evidence from the first Windows audit

The operator built auditor version 0.1.0 on Windows and completed seven seeds in
76 seconds. The report was `reports/run-1795800812-19976/report.json`.

| Target | Observed main response | Interpretation |
|---|---|---|
| `/projects/neuronix/` | 200 | Configured chart/resource assertions did not produce findings. A favicon 404 and an empty-source image were reported. |
| `/projects/nedc/` | 200 | Favicon missing; the auditor blocked Font Awesome and Google Search dependencies. |
| `/courses/_index.shtml` | 200 | Three root stylesheets received 429 HTML; the auditor also blocked external dependencies. |
| `/publications/_index.shtml` | 200 | Same three root stylesheet failures and external-dependency restrictions. |
| `/patents/_index.shtml` | 200 | Same three root stylesheet failures and external-dependency restrictions. |
| `/` | 429 | Expected challenge; favicon 404 caused an additional failure. |
| `/projects/datasets/data/tuh_eeg/` | 401 | Expected authentication denial; Chromium's credential transport error was incorrectly counted as another failure. |

The 1,057 depth-limited links in that report were links beyond the deliberate
seven-seed smoke scope. They were not 1,057 broken links. Seven failed page
results did not mean seven independent WAF defects: several shared the same
three stylesheet failures, and some findings came from the auditor itself.

The audit did not prove that every graph was visually correct, every chart value
was accurate, or every route on the website worked.

## Apache mapping review

Read-only configuration output showed:

- ISIP's document root is `/srv/www/isip`.
- The parent website directory permits `.htaccess` overrides and CGI execution.
- Global CGI handlers include `.cgi` and `.pl`; PHP configuration includes `.php`.
- Parent and ISIP-root `.htaccess` files associate PHP handling/content types
  with `.php`, `.htm` and `.html`.
- The shown handlers did not assign `.css` to PHP or CGI.
- `index.css`, `header.css` and `footer.css` exist as regular files at the root.
- Application proxy routes exist beneath `/projects/`, including IMLD, dfake and
  Neuronix Netdata. Some other virtual hosts also have application proxies.

This supports a narrowly defined root asset class. It is **not** proof that all
URLs ending in `.css`, `.js` or `.json` anywhere on every host are static files.
Aliases, rewrites, multiple filename extensions, handlers, fallback routing and
per-directory overrides can change request handling. The supplied review was
scoped; it did not recursively inspect every override below the website root.

## Policy decision

Replace the existing `public-shared-static-assets` rule with one
`public-static-assets` rule in the same position, preserving other rules and
therefore their surrounding evaluation order.

The rule permits GET and HEAD on the two ISIP hostnames when either:

1. The URL is a root-level asset filename with a simple basename and one listed
   asset extension; or
2. The URL is under an existing shared asset namespace and ends with a listed
   asset extension.

Supported extensions are CSS, JS, MJS, PNG, JPG/JPEG, GIF, WebP, SVG, ICO, AVIF,
WOFF/WOFF2, TTF and OTF. Extension matching is case-insensitive.

The root basename accepts letters, digits, underscores and hyphens. It excludes
embedded dots and directory separators. Thus `/index.css` and `/new-layout.css`
match this root branch, while `/app.php.css`, `/.env`, `/nested/app.css` and
`/index.shtml` do not. Existing shared-directory matching still permits names
such as `jquery.min.js`; that branch is retained rather than newly generalized
to arbitrary application paths.

This is a maintained URL-class policy. Anubis cannot determine Apache's eventual
filesystem handler from the response Content-Type before deciding whether to
challenge the initial request. New asset namespaces or unusual root naming
conventions need a deliberate review, not an assertion that every suffix is safe.

### Candidate rule

```yaml
  - name: public-static-assets
    expression: >-
      method in ["GET", "HEAD"] &&
      host in ["research.example.test", "www.research.example.test"] &&
      (
        path.matches("(?i)^/[A-Za-z0-9_-]+[.](css|js|mjs|png|jpe?g|gif|webp|svg|ico|avif|woff2?|ttf|otf)$") ||
        (
          (
            path.startsWith("/bootstrap/") ||
            path.startsWith("/chart.js/") ||
            path.startsWith("/templates/bootstrap/") ||
            path.startsWith("/images/")
          ) &&
          path.matches("(?i)[.](css|js|mjs|png|jpe?g|gif|webp|svg|ico|avif|woff2?|ttf|otf)$")
        )
      )
    action: ALLOW
```

This table describes this rule only. A non-match may still be allowed or
challenged by another installed rule, such as the public academic-sections rule.

| Request | This rule |
|---|---|
| GET `/index.css` on an ISIP hostname | Matches |
| HEAD `/header.css` on an ISIP hostname | Matches |
| GET `/new-layout.css` on an ISIP hostname | Matches |
| GET `/bootstrap/v4.4.1/jquery/jquery.min.js` | Matches |
| GET `/images/general/logos/isip/isip_logo_transparent.png` | Matches |
| POST `/index.css` | Does not match |
| GET `/app.php.css` | Does not match |
| GET `/index.shtml` | Does not match |
| GET `/arbitrary-application/styles.css` | Does not match |
| GET `/index.css` on a different protected hostname | Does not match |

## Ownership of protections

An ALLOW decision skips the Anubis browser challenge for a matching request. It
does not grant Apache filesystem permissions or override Apache authentication.
The existing Nginx request-rate and concurrency limits still run at the frontend.

No Apache authentication change, Nginx limit change, backend listener change or
new asset-serving location is part of this policy candidate. Existing academic
section exceptions and unrelated rules are retained. EEG authentication must be
checked after application rather than assumed from the policy text alone.

## Candidate construction and application

Candidate path:

`/opt/isip-waf/config/anubis/public-static-assets-policy.yaml`

Installed policy:

`/etc/isip-waf/anubis-policy.yaml`

The supplied construction command reads the installed policy, requires exactly
one existing `public-shared-static-assets` rule, finds the following rule, and
replaces only that rule block. It creates a new root-owned, `isip`-group file
with mode 0640 using exclusive creation, then prints the candidate digest.
It does not install the candidate or operate a service.

If the candidate already exists, exclusive creation refuses to overwrite it.
Inspect it before reusing it. If the old rule cannot be found, inspect the current
installed policy instead of rerunning replacements against an unexpected layout.

Preview on example-host-3:

```bash
sudo isip-wafctl policy-update \
    /opt/isip-waf/config/anubis/public-static-assets-policy.yaml
```

A successful preview is not deployment. Apply through the transaction helper:

```bash
sudo isip-wafctl policy-update \
    /opt/isip-waf/config/anubis/public-static-assets-policy.yaml --apply
sudo isip-wafctl policy-verify
sudo isip-wafctl classroom status
sudo systemctl is-active httpd isip-waf-anubis isip-waf-nginx
```

Run subsequent verification only after successful application. Retain the actual
output and printed policy fingerprint. Expected classroom status remains
`Phase: committed` and `Matches classroom config: True`. This policy operation
must not replace the installed classroom Nginx configuration.

The existing updater has policy/receipt recovery records and dependent-frontend
state restoration. Those transaction safeguards remain part of wafctl. This note
does not introduce an additional full-system backup or a large rebuild.

## Verification before closure

### Resource responses

From a normal client, GET each root stylesheet. Require HTTP 200 and an
appropriate CSS MIME type. A 200 HTML response is a failure even if its status
looks successful. Confirm the response is CSS rather than an Anubis challenge.

Also test a shared JavaScript file and an image. Exercise both ISIP hostnames,
including normal redirects. Preserve non-success responses for investigation.
Do not whitelist the auditor's IP or give it a clearance cookie to obtain a pass.

### Fresh-browser smoke run

Use auditor version 0.2.0 on the Windows laptop after updating both source and
configuration files together. Retain the existing `target` and `reports`
directories if updating in place so dependency builds and prior evidence survive.

From the folder containing Cargo.toml:

```powershell
cargo run --release --locked -- --config config/smoke.json
```

Required outcomes:

- Public documents render without unexpected resource challenges.
- The three root stylesheets load with successful responses and CSS content.
- No missing-jQuery `$ is not defined` cascade appears.
- Neuronix's required dependencies and both configured populated Chart.js
  instances pass their assertions.
- The homepage challenge probe still observes its expected challenge.
- The unauthenticated EEG directory still returns HTTP 401.
- The final report has `summary.running=false`; failures and incomplete pages
  are reviewed before proceeding.

A missing favicon or an empty image placeholder is a cleanup warning, not proof
of a WAF challenge. It should remain visible in the report. A blocked third-party
dependency means incomplete coverage until its purpose and permissions are reviewed.

### Broader crawl

After the smoke check is acceptable:

```powershell
cargo run --release --locked -- --config config/crawl.json
```

The supplied crawl is bounded to 300 pages, five link levels and four hours.
It excludes query links, unlinked routes, authenticated interactions, forms and
dataset downloads. It records skipped links and the unvisited frontier. This is
not an exhaustive audit of all websites or all application behavior. Report the
actual number visited and any failures, warnings and coverage gaps.

Android/Brave still needs a real first-visit check. Mobile viewport emulation on
a desktop Chromium browser does not reproduce Brave Shields or Android behavior.

## Auditor correction — version 0.2.0

The original test mixed crawl scope with dependency-loading permission. The new
configuration separates them:

- `allowed_origins` controls discovered page traversal and document navigation.
- `resource_origins` permits reviewed third-party Script, Stylesheet, Image, Font,
  XHR and Fetch dependencies without making those origins crawl targets.
- External document navigation remains blocked even when its origin may serve
  a script or font. Non-GET/HEAD methods remain blocked.
- Optional automatic favicon 404s and source-less image placeholders are warnings.
- Chromium's exact credential transport error is accepted only for an explicitly
  expected, actually observed HTTP 401 on the same document. Other transport or
  asset failures remain failures. Raw evidence is retained.

Version 0.2.0 passed seven unit checks and thirteen browser acceptance groups
against local fixtures on Linux. The fixtures include real browser execution,
external dependencies without external crawling, blocked external redirects,
asset challenges, console exceptions, image issues, expected responses and limits.
The chart fixture uses a minimal Chart.js instance shape rather than full Chart.js.

Version 0.1.0 was built and used on Windows. A production pass for version 0.2.0
has not yet been supplied. Tests of the tool do not establish that the pending
server policy has been deployed successfully.

## Recovery and records

If policy application reports an interrupted transaction, use the established
`sudo isip-wafctl policy-recover` procedure and verify policy and service state.
Do not delete pending recovery records to force a new update.

Policy recovery addresses the updater's recorded transaction. After a completed
successful update, `policy-recover` is not a generic undo command for any historical
policy. To revert a committed change, identify the verified prior policy from
the existing history and submit it through policy-update, then repeat verification.
Never guess a historical filename or rewrite receipt hashes to suppress a mismatch.

After successful deployment and verification, record:

- Applied policy SHA256 and application timestamp.
- wafctl application/verification output and service states.
- Auditor version, run directory, final summary and reviewed coverage gaps.
- Real Android/Brave first-visit result.
- Any remaining favicon, image markup or third-party dependency cleanup.

Add this note and the reviewed source policy to Git under `/opt/isip-waf`.
Preserve existing deployment receipts in their canonical system locations.
If adding this note to `docs/operations/SHA256SUMS`, append its actual digest
using the repository's existing maintenance process. Do not overwrite that
inventory or imply that a checksum validates the note's operational claims.

## Further maintenance

When a public page gains a dependency, confirm its URL belongs to an existing
reviewed asset class or review the new namespace. Recheck handlers and overrides
when changing Apache mappings. Keep public presentation assets, application
routes, authenticated content and bulk-download controls conceptually distinct.
Use the crawler to find regressions in this policy model rather than treating
individual failed URLs as an endless list of unrelated exceptions.
