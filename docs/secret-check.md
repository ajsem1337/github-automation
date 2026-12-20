# Secret check

The reusable `.github/workflows/secret-check.yml` workflow runs Gitleaks when
native GitHub secret scanning is unavailable on a repository's plan.
Calling repositories pin the workflow to a full commit SHA, grant only
`contents: read` and pass no secrets. The scan covers the fetched Git history.

The Gitleaks binary has a pinned version and a verified SHA-256 checksum.
The report is redacted and is not published as an artifact; finding details in
the log are limited to the rule ID, file, line and commit. A finding or scanner
error fails the workflow, which the existing monitor records in the private
project. This does not replace CodeQL or create native Secret Scanning alerts.
