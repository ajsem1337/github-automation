# GitHub automation

![Made with AI](https://raw.githubusercontent.com/ajsem1337/ajsem1337/main/assets/made-with-ai.svg)
[![CI](https://img.shields.io/github/actions/workflow/status/ajsem1337/github-automation/tests.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=F2C9DC&label=CI&labelColor=161B22)](https://github.com/ajsem1337/github-automation/actions/workflows/tests.yml)

Automatically collects dependency updates, security alerts and automation failures from repositories and updates their statuses on a GitHub Projects board.

## Scope

New active repositories owned by the account are discovered automatically.
Use `--exclude-repo OWNER/REPO` to skip a repository without closing or dismissing
its alerts; the option can be repeated. Exclusions appear on the private monitor
health card, rather than in the public log.

The single `monitor:health` card uses Markdown sections and wrapping lists for
the summary, source counts (`ok`, `degraded`, `unavailable`, `unsupported`),
sources needing attention, owner-marked unsupported sources, exclusions and notes.
It reports the last completed sync and each degraded or unavailable source's
reason and last successful check. Successful empty lists count as `ok`; 403/404
means unavailable, not unsupported. Use `--unsupported-source OWNER/REPO:SOURCE`
(for example `OWNER/REPO:code-scanning-alerts`) to report a capability the owner
knows is unavailable as `unsupported` while it cannot be read; a successful read
still counts as `ok`. A hidden JSON block preserves successful
timestamps between syncs; missing history is shown as unknown. The card is
written after finding updates succeed.

“No open findings observed” only describes the sources read successfully.
“All supported sources checked” requires every monitored source to be `ok` or
owner-marked `unsupported`. Existing open
findings from non-ok sources are counted as unverified and retain their state.
Each workflow is checked independently across at most three pages of 100
completed runs, on the default branch (any branch for GitHub dynamic scans).
A workflow with no default-branch runs is judged by its latest run for a tag or a
published release (release and packaging workflows); runs on other branches never
count. When the CodeQL default setup is turned off, its dynamic workflow no longer
runs, so its finding is closed with that reason instead of staying open.
Repositories with pull requests switched off report Dependabot PRs as
`unsupported` (`pull_requests_disabled`) without a manual flag.
Cancelled, skipped and neutral runs are skipped; an unknown or missing conclusion
preserves the finding. Only explicit success resolves a workflow finding.
Exhausted history, disabled workflows and workflows absent from inventory preserve
existing findings and appear on the health card. Reusable workflows whose only
trigger is `workflow_call` record no runs of their own and are skipped when they
have no runs.

After the health card is written in `--apply` mode, the project badge becomes
`OFF_TRACK` if repository discovery failed or any source is unavailable;
otherwise `AT_RISK` if any source is degraded, an open finding was observed, or
an existing open finding remains unverified; otherwise `ON_TRACK`. A short status
update points to **Security monitoring — health**. Its hidden
`<!-- security-project-status:v1 -->` marker prevents another update when the
latest update belongs to this monitor and already has the same status. If the
latest update cannot be read, posting is skipped and the public counts log sets
`status_update_read_failed` to `true`; the sync continues. Mutations are attempted
once. Preview mode never posts status updates.

After finding and health writes, `--apply` archives at most 50 monitor-managed
finding cards per run whose `Status` is `Gotowe`, whose `Stan źródła` is terminal
(`Rozwiązane`, `Zamknięte` or `Scalone`), and whose item `updatedAt` is strictly
older than 30 days. Cards changed during the sync, the health card, manual cards
(including review and release cards) and already archived items are skipped.
The public log's `archived` count reports completed archives in apply mode and
would-be archives in preview mode; preview does not mutate the project.

GitHub's [ProjectV2 schema reference](https://docs.github.com/en/graphql/reference/projects#projectv2)
documents that `items` defaults to `archivedStates: [NOT_ARCHIVED]`. The monitor
also ignores any returned item with `isArchived` set. Terminal findings without
a visible item are already ignored, so archived resolved findings are not
recreated on the next run. A reopened alert after archival may appear as a new
card.

The scheduled workflow excludes the deleted `ajsem1337/system-health`
repository, whose last findings stay in the Project unchanged. Code and secret
scanning in the private `dotfiles`, `obs-setup` and `webapp` repositories are
marked unsupported (not available on their plan; each runs the Gitleaks workflow
instead). Code scanning and Dependabot alerts are also marked unsupported for the
upstream forks `ajsem1337/rebox` and `ajsem1337/wine-cachyos`, where neither is
enabled; their workflows, Dependabot PRs and secret scanning stay monitored.

## One run at a time

The workflow's concurrency group lets only one sync run at a time. A run started
outside GitHub Actions is invisible to that group, so `--apply` on a local machine
is refused unless `--local-apply` is given, and even then only when no run of the
monitor workflow is queued or running. Start syncs with
`gh workflow run security-project.yml` instead.

Each sync keeps one card per monitor ID: when overlapping writes left copies, the
oldest card stays and later copies are archived (reported as
`duplicates_archived` in the public log).

## Application cards

With `--app-cards`, the monitor keeps one card per monitored repository (`Typ` =
`Aplikacja`, no board status). Its fields are refreshed on every sync:

| Field | Content |
| --- | --- |
| `Wersja` | latest published release and its date, `—` without releases |
| `CI` | `✅ ok/total` workflows, `❌` failing workflow names, `⚠️` when some have no qualifying run |
| `Aktualizacje` | open Dependabot PRs |
| `Alerty` | open code scanning, Dependabot and secret scanning alerts |

Counts show `?` when a source could not be read and `n/d` when it is unsupported;
`(+N n/d)` marks sources that are unsupported next to ones that were read. The card
body links the repository, releases, Actions and Security pages. Cards of
repositories that stop being monitored are archived, but only after a successful
repository discovery.

## Private repositories

The reusable `.github/workflows/secret-check.yml` workflow runs Gitleaks when
native GitHub secret scanning is unavailable on a repository's plan.
Calling repositories pin the workflow to a full commit SHA, grant only
`contents: read` and pass no secrets. The scan covers the fetched Git history.

The Gitleaks binary has a pinned version and a verified SHA-256 checksum.
The report is redacted and is not published as an artifact; finding details in
the log are limited to the rule ID, file, line and commit. A finding or scanner
error fails the workflow, which the existing monitor records in the private
project. This does not replace CodeQL or create native Secret Scanning alerts.

## Project status names

The monitor requires an existing private user project. Keep these literal
option values in its `Status` field; the code matches their Polish names exactly:

| Value | Meaning |
| --- | --- |
| `Do zrobienia` | To do: new or reopened findings |
| `W trakcie` | In progress: the active monitor health card |
| `Gotowe` | Done: resolved, closed or merged source items |

An open finding keeps its existing board status unless its source was previously
resolved, closed or merged, or it has no board status. The source-state values are `Otwarte`
(open), `Aktywny` (active), `Rozwiązane` (resolved), `Zamknięte` (closed) and
`Scalone` (merged).

The monitor fields keep their exact names: `ID monitora` (monitor ID, text),
`Repozytorium` (repository), `Typ` (finding type), `Stan źródła` (source state),
`Ważność` (severity), and for application cards `Wersja`, `CI`, `Aktualizacje`
and `Alerty` (text). `Repozytorium`, `Typ`, `Stan źródła` and `Ważność` may be text
or single select fields; for a single select field the monitor adds a missing
option and always sends the existing option IDs, because options sent without
their IDs are recreated and their item values lost. A field still named
`Typ zgłoszenia` stops the sync until it is renamed.

---

<p align="center"><sub>Built by <a href="https://github.com/ajsem1337">ajsem</a> with AI assistance.</sub></p>
