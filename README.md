# ISIP Web Application Firewall

ISIP WAF is an operator toolkit for putting Nginx and Anubis in front of Apache. Nginx handles public HTTPS, Anubis evaluates requests over a Unix socket, and Apache continues to serve applications behind the proxy. The toolkit includes source for configuration preparation, verification, checkpointing, and rollback.

## Review the source

- `scripts/isip_wafctl.sh` is the operator entry point.
- `scripts/isip_wafctl_utilities.sh` and `lib/` contain shared shell code.
- The Python helpers in `scripts/` handle configuration, bundles, and transactions.
- `config/examples/` contains blank environment templates.

This source preview uses reserved example domains and addresses. It does not include deployment bundles, generated state, or site configuration. Some operator commands require a separately prepared environment and use privileged system services. Review commands and supply your own configuration before attempting any deployment.

No end-to-end deployment was run against this public snapshot. Use a disposable environment to evaluate it.

## Explore the CLI

From the repository root, list the available operator commands:

```sh
bash scripts/isip_wafctl.sh help
```

This command prints help without starting services or changing configuration.
The source preview does not include the site fixtures referenced by some
commands.
