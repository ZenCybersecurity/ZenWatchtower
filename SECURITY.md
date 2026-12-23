# Security and deployment boundaries

[Overview](README.md) · [Credential handling](docs/03-DESIGN.md#credential-handling-and-trust) · [Acceptance checklist](docs/04-OPERATIONS.md#commissioning-acceptance-gates)

## Reporting a concern

Contact the repository owner privately through an approved channel. If the hosted project offers private vulnerability reporting, use it. Include the release or commit, affected component, expected behaviour, observed behaviour and a minimal synthetic example. Keep sensitive details out of public issues and pull requests.

If a credential may have escaped, use the organisation's incident process immediately. Revoke or rotate it at the provider, identify affected copies and review access. Removing a file in a later commit leaves earlier copies in history. Do not send live credentials to a maintainer.

## Trust assumptions in 0.3.0

| Boundary | Control in the application | Residual risk to manage |
| --- | --- | --- |
| Management network | [nftables](secure/filter.nft), [SSH policy](secure/sshd.conf), [nginx](secure/nginx.conf), certificate-bound sessions, TOTP and request tokens | Restrict upstream routes, check every interface and verify access after restart. Local processes can reach trusted loopback ports. |
| Microsoft identity | [Local enrolment](watchtower/enrol.py), host-bound systemd credential and a dedicated collector account | Root or a compromised collector can exercise granted access. Verify Graph and Azure scopes separately. Re-enrol on a replacement host. |
| Application vault | [Argon2id and Fernet](watchtower/vault.py), manual unlock and volatile master key | Portal and engine share an identity. Unlocked services can use stored credentials. Telemetry and plans require disk encryption. |
| Model | Local endpoint, curated inputs, bounded lookups, schema checks and revision checks | Evidence and model outputs can contain untrusted instructions or errors. Review weights and executable model code. Require human verification. |
| Outbound actions | Dedicated Teams Workflow, manual Jira creation, explicit delegated Sentinel reads | Review the recipient, payload, data residency and duplicate handling for each destination. A signed Workflow URL is a secret. |
| Recovery | Authenticated encrypted history and separate age-encrypted snapshots | Test recovery with off-host keys. Archive object names disclose tenant and time metadata. The operator owns external expiration. |

## Keep operational data outside Git

- Store real site JSON, PFX files, secrets, TLS material, signed URLs, tokens and recovery keys outside the checkout. Use the private prompt in [enrol-ms](bin/enrol-ms).
- Exclude SQLite databases and sidecars, approvals, support bundles, log exports, user identifiers, evidence, prompts containing site data, screenshots of live consoles and archive objects.
- Use synthetic identifiers for examples. Inspect new files, staged changes and prior history before sharing. [Ignore patterns](.gitignore) cover common paths and cannot detect a secret embedded in source code.
- Use a clean export of a trusted commit for installation. The included checksums detect changed contents. They do not authenticate the publisher.

## Before live use

Validate the [installed collector boundary](bin/check-ms), restore a backup, test denied access, measure upstream lag and compare counts at the source. Exercise the pilot with integrations pointed at approved test destinations. Review [the validation record](docs/05-VALIDATION.md) for remaining platform tests. No production certification or support window is implied.
