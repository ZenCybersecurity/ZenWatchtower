# Release notes

## 0.3.0 · DGX-local collection

- The Spark runs Microsoft collection through a local service and PowerShell workers. App credentials are enrolled on the host. The earlier Azure relay is no longer required.
- The [three enrolment profiles](docs/COLLECTION.md#choose-a-starting-profile) support a Graph-only pilot, workspace collection and extended coverage. Scheduled Sentinel incident reads and interactive Sentinel history lookups have separate access paths.
- The [commissioning workflow](docs/02-TENANT.md#enrol-and-commission) binds the approved scope to a reviewed plan. Source failures, credential expiry and coverage gaps have dedicated health indicators.
- [Offline migration](docs/04-OPERATIONS.md#moving-from-020) imports a supported 0.2.0 data snapshot into a new directory. It clears old sessions and source configuration and disables Teams, Jira and FortiGate pending review. Keep the old environment available for rollback.

### Repository edition

The initial Git import retains the 0.3.0 application, collectors, prompts, tests, installation scripts and dependency lock. It adds English onboarding and reference guides, Git defaults, a manifest utility and an updated checksum list. This packaging change introduces no new runtime version or database schema.

See [validation scope](docs/05-VALIDATION.md) for tested paths and hardware checks that remain open.
