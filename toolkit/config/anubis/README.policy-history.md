# Public reference policy example; preserve backend authentication and review before use.
# Anubis policy source history

The installed policy is /etc/isip-waf/anubis-policy.yaml.
Project files are editable candidates and references, not automatically live.

| File | Role |
| --- | --- |
| public-sections-policy.yaml | Matched the installed policy during this review |
| public-courses-policy.yaml | Earlier course-only access revision |
| public-images-policy-v2.yaml | Earlier expanded image exceptions |
| public-images-policy.yaml | Initial image exceptions |
| staging-policy.yaml.reference | Historical challenge-all staging reference |

The experiment-01 policy under config/candidates is a separate experimental
fixture. It does not match the installed production policy.

Do not apply an older revision without reviewing which later exceptions
would be lost. Use wafctl policy-update preview before any intended change.
Keeping these files in Git does not deploy them.

The production match is a point-in-time observation. Recheck against the
installed policy after subsequent updates.
