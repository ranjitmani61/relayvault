# Reporting a security issue

For confidential reports, use the repository's [private vulnerability reporting page](https://github.com/ranjitmani61/relayvault/security/advisories/new) if available. If unavailable, request a private contact from the maintainer without disclosing details publicly. A guaranteed response time and a dedicated reporting address have not been established.

Include version, OS, SQLite version, deployment boundary, operator impact and a minimal synthetic regression case. Omit real keys, personal data, access tokens, vault contents and provider transcripts. Revoke exposed service credentials and rotate affected underlying secrets through their issuers. Preserve protected evidence and isolate the affected host.

The [security model](docs/SECURITY.md), [recovery guide](docs/RECOVERY.md) and [release status](docs/REVIEW.md) describe assumptions and current limits. This local candidate has no independent security certification or enterprise support commitment.
