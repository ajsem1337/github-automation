<p align="center">
  <img src="https://raw.githubusercontent.com/ajsem1337/ajsem1337/main/assets/projects/github-automation.svg" alt="GitHub automation" width="100%" />
</p>

![Made with AI](https://raw.githubusercontent.com/ajsem1337/ajsem1337/main/assets/made-with-ai.svg)
[![CI](https://img.shields.io/github/actions/workflow/status/ajsem1337/github-automation/tests.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=F2C9DC&label=CI&labelColor=161B22)](https://github.com/ajsem1337/github-automation/actions/workflows/tests.yml)

Collects dependency updates, security alerts and workflow failures from all my repositories
on a private GitHub Projects board.

- New repositories are found automatically.
- Each finding is one card, closed when it is resolved and archived after 30 days.
- Each repository has a card with its version, CI state, updates and alerts.
- A health card shows what could not be checked.

## Usage

The sync runs every six hours. To start it by hand:

```sh
gh workflow run security-project.yml
```

Preview without writing anything:

```sh
python3 automation/security_project_sync.py
```

Private repositories also call the reusable [secret check](docs/secret-check.md), which scans
their Git history with Gitleaks.

Rules, options, and the required board fields: [security monitor](docs/monitor.md).

---

<p align="center"><sub>Built by <a href="https://github.com/ajsem1337">ajsem</a> with AI assistance.</sub></p>
