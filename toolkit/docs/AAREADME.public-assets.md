# Shared public assets and first-visit rendering

> Sanitized historical reference. Identifiers and deployment pins are illustrative. Historical verification does not validate this public export. Some referenced private artifacts are intentionally absent.


Fresh private sessions exposed 429 responses for shared CSS, JavaScript
and images. The inspected jQuery response contained HTML and an Anubis
verification cookie instead of JavaScript. Missing jQuery caused
"$ is not defined" and prevented dependent scripts from running.

The academic-section exceptions did not cover dependencies under
/bootstrap/, /chart.js/, /templates/bootstrap/ and /images/.

The public-shared-static-assets rule now allows GET/HEAD for specified
static file types under those prefixes on the two ISIP hostnames.
Existing access rules, Nginx traffic limits and Apache authentication
remain in effect.

The candidate initialized successfully in isolated Anubis.
After application, the operator confirmed Neuronix and NEDC rendered
correctly in fresh private sessions, including images and graphs.

Regression criterion: complete pages and their dependencies must work
on a first visit without prior homepage clearance. Testing only the
page response or a previously cleared browser is insufficient.

Maintained candidate: config/anubis/public-assets-policy.yaml
Installed policy: /etc/isip-waf/anubis-policy.yaml
