#!/usr/bin/env python3
"""Synchronize security metadata to a PRIVATE user Project. Python stdlib + gh CLI."""
import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import json
import os
import random
import re
import subprocess
import time
from urllib.parse import urlencode


class APIError(RuntimeError):
    def __init__(self, status="API"):
        status = str(status)
        known = r"[1-5]\d{2}|timeout|request failed|invalid response|GraphQL errors|rate limited"
        self.status = status if re.fullmatch(known, status) else "request failed"
        super().__init__(f"GitHub API: {self.status}")


class GitHub:
    READ_ATTEMPTS = 3
    READ_BUDGET = 90

    def call(self, endpoint, payload=None, paginate=False):
        # gh credentials stay in the existing credential store or GH_TOKEN.
        args = ["gh", "api", "--hostname", "github.com", endpoint,
                "-H", "Accept: application/vnd.github+json",
                "-H", "X-GitHub-Api-Version: 2022-11-28", "--include"]
        if payload is not None:
            args += ["--input", "-"]
        if paginate:
            args += ["--paginate"]
        # GraphQL uses POST for both queries and mutations. Only queries are reads.
        read = payload is None or (endpoint == "graphql" and bool(re.match(
            r"\s*(?:#[^\n]*\n\s*)*(?:query\b|\{)", payload.get("query", ""))))
        deadline = time.monotonic() + self.READ_BUDGET
        for attempt in range(self.READ_ATTEMPTS if read else 1):
            retry_after = None
            try:
                result = subprocess.run(
                    args, input=json.dumps(payload) if payload is not None else None,
                    capture_output=True, text=True,
                    timeout=min(30, max(0.01, deadline - time.monotonic())) if read else 90,
                    check=False)
            except subprocess.TimeoutExpired:
                error = APIError("timeout")
                transient = True
            else:
                # Inspect headers/error categories, but never expose response bodies or stderr.
                match = re.search(r"HTTP(?:/\S+)?\s+(\d{3})", result.stderr)
                headers = re.findall(r"(?m)^HTTP/\S+\s+(\d{3})", result.stdout)
                status = match.group(1) if match else (headers[-1] if headers else "")
                secondary = "secondary rate limit" in (result.stderr + result.stdout).lower()
                retry_after = self.retry_after(result.stdout)
                if result.returncode or (status and int(status) >= 400):
                    # The explicit no-retry rule for 401/403/404 takes precedence.
                    denied = status in {"401", "403", "404"}
                    error = APIError("rate limited" if secondary and not denied else status or "request failed")
                    transient = (status == "429" or status.startswith("5") or
                                 (secondary and not denied))
                else:
                    data = self.decode(result.stdout, paginate)
                    if isinstance(data, dict) and data.get("errors"):
                        error = APIError("rate limited" if secondary else "GraphQL errors")
                        transient = secondary
                    else:
                        if endpoint == "graphql" and (not isinstance(data, dict) or not isinstance(data.get("data"), dict)):
                            raise APIError("invalid response")
                        return data
            if not read or not transient or attempt == self.READ_ATTEMPTS - 1:
                raise error from None
            delay = max(0.5 * 2 ** attempt + random.uniform(0, 0.25), retry_after or 0)
            if delay >= deadline - time.monotonic():
                raise error from None
            time.sleep(delay)

    @staticmethod
    def retry_after(output):
        match = re.search(r"(?im)^Retry-After:\s*([^\r\n]+)", output)
        if not match:
            return None
        value = match.group(1).strip()
        if value.isdigit():
            return int(value)
        try:
            return max(0, (parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds())
        except (ValueError, TypeError, OverflowError):
            return None

    @staticmethod
    def decode(output, paginate):
        # --include exposes Retry-After. Decode each gh page after its HTTP headers.
        pages = []
        remaining = output.replace("\r\n", "\n").strip()
        try:
            while remaining:
                if remaining.startswith("HTTP/"):
                    _, separator, remaining = remaining.partition("\n\n")
                    if not separator:
                        raise ValueError
                    remaining = remaining.lstrip()
                page, end = json.JSONDecoder().raw_decode(remaining)
                if not isinstance(page, (dict, list)):
                    raise ValueError
                pages.append(page)
                remaining = remaining[end:].lstrip()
            if not pages or (not paginate and len(pages) != 1):
                raise ValueError
        except ValueError:
            raise APIError("invalid response") from None
        return pages if paginate else pages[0]

    def gql(self, query, **variables):
        return self.call("graphql", {"query": query, "variables": variables})["data"]

    def pages(self, endpoint, key=None, **params):
        # Let gh follow Link headers, including cursor pagination (Dependabot
        # explicitly rejects the numeric page parameter).
        pages = self.call(endpoint + "?" + urlencode(dict(params, per_page=100)), paginate=True)
        try:
            return [row for page in pages for row in records(page[key] if key else page)]
        except (KeyError, TypeError):
            raise APIError("invalid response") from None


# Live Project field names and option/state values must keep their exact Polish spelling.
MONITOR_ID_FIELD, REPO_FIELD, KIND_FIELD, SOURCE_STATE_FIELD, SEVERITY_FIELD = (
    "ID monitora", "Repozytorium", "Typ", "Stan źródła", "Ważność")
# Overview fields of the per-repository application cards.
VERSION_FIELD, CI_FIELD, UPDATES_FIELD, ALERTS_FIELD = "Wersja", "CI", "Aktualizacje", "Alerty"
APP_FIELDS = [VERSION_FIELD, CI_FIELD, UPDATES_FIELD, ALERTS_FIELD]
# These may be single select fields (sortable, groupable); missing options are added.
SELECT_FIELDS = {REPO_FIELD, KIND_FIELD, SOURCE_STATE_FIELD, SEVERITY_FIELD}
# A renamed field must be migrated first; never create a duplicate next to it.
LEGACY_FIELD_NAMES = {"Typ zgłoszenia": KIND_FIELD}
STATUS_FIELD = "Status"
TODO, IN_PROGRESS, COMPLETE = "Do zrobienia", "W trakcie", "Gotowe"
OPEN = "Otwarte"
ACTIVE = "Aktywny"
DONE = "Rozwiązane"
CLOSED, MERGED = "Zamknięte", "Scalone"
INFO, UNKNOWN = "Informacja", "Nieznana"
TERMINAL = {DONE, CLOSED, MERGED}
FIELDS = [MONITOR_ID_FIELD, REPO_FIELD, KIND_FIELD, SOURCE_STATE_FIELD, SEVERITY_FIELD]
SEVERITY = {"critical": "Krytyczna", "high": "Wysoka", "medium": "Średnia", "low": "Niska"}
SOURCES = {"dependabot": "Dependabot alert", "code-scanning": "CodeQL / code scanning",
           "secret-scanning": "Secret scanning"}
BAD_CONCLUSIONS = {"failure", "timed_out", "action_required", "startup_failure", "stale"}
IGNORED_CONCLUSIONS = {"cancelled", "skipped", "neutral"}
HEALTH_KEY = "monitor:health"
APP_KIND, HEALTH_KIND, WORKFLOW_KIND, PR_KIND = "Aplikacja", "Monitor health", "Automation failure", "Dependabot PR"
DEFAULT_CODEQL_PATH = "dynamic/github-code-scanning/codeql"
STATE_MARKER = "security-project-source-state:v1"
STATUS_MARKER = "<!-- security-project-status:v1 -->"
ON_TRACK, AT_RISK, OFF_TRACK = "ON_TRACK", "AT_RISK", "OFF_TRACK"
SOURCE_STATES = ("ok", "degraded", "unavailable", "unsupported")
SOURCE_ICONS = dict(zip(SOURCE_STATES, ("✅", "⚠️", "❌", "➖")))


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass
class SourceState:
    source_id: str
    state: str = "ok"
    reason: str = "checked"
    last_attempt_at: str = field(default_factory=utc_now)
    last_success_at: str = ""

    def __post_init__(self):
        if self.state == "ok" and not self.last_success_at:
            self.last_success_at = self.last_attempt_at


def failed_source(source_id, error):
    reason = {"404": "missing_or_inaccessible", "timeout": "timeout",
              "request failed": "request_failed", "invalid response": "invalid_response",
              "GraphQL errors": "graphql_errors", "rate limited": "rate_limited"}.get(
                  error.status, "http_" + error.status)
    return SourceState(source_id, "degraded" if error.status == "invalid response" else "unavailable", reason)


def records(value):
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        raise APIError("invalid response")
    return value


def source_for_key(key):
    parts = key.split(":", 2)
    if len(parts) != 3:
        return None
    kind, repo, number = parts
    if kind == "workflow":
        return f"{repo}:workflow:{number}"
    if kind == "pr":
        return f"{repo}:dependabot-prs"
    if kind in SOURCES:
        return f"{repo}:{kind}-alerts"
    return None


def source_history(body):
    match = re.search(r"<!-- " + STATE_MARKER + r"\s+(.*?)\s*-->", body, re.DOTALL)
    if not match:
        return {}
    try:
        history = json.loads(match.group(1))
        if not isinstance(history, dict):
            return {}
        valid = {}
        for source, timestamp in history.items():
            if not isinstance(timestamp, str) or not timestamp:
                continue
            parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if parsed.utcoffset() == timezone.utc.utcoffset(None):
                valid[source] = timestamp
        return valid
    except (ValueError, TypeError):
        return {}


@dataclass
class Finding:
    key: str
    repo: str
    kind: str
    title: str
    body: str
    state: str = OPEN
    severity: str = INFO
    content_id: str = ""
    # Additional field values (application cards) and whether Status is managed.
    extra: dict = field(default_factory=dict)
    managed_status: bool = True

    def draft_body(self):
        # Marker permits recovery after a run interrupted before custom fields were saved.
        return self.body + f"\n\n<!-- security-project-monitor:v1 {self.key} -->"

    def fields(self):
        return dict(zip(FIELDS, (self.key, self.repo, self.kind, self.state, self.severity)), **self.extra)


def alert_finding(repo, source, alert):
    number = alert["number"]
    state = alert["state"]
    resolved = DONE if state in {"fixed", "resolved"} else CLOSED
    severity = UNKNOWN
    # Deliberately whitelist metadata. Do NOT copy secret, locations, code snippets,
    # tool messages, advisory summaries or other free-form alert payloads.
    if source == "secret-scanning":
        detail = "Type: " + alert.get("secret_type_display_name", "Secret")
        severity = SEVERITY["high"]
    elif source == "dependabot":
        advisory = alert.get("security_advisory") or {}
        severity = SEVERITY.get(advisory.get("severity"), UNKNOWN)
        dependency = alert.get("dependency") or {}
        package = dependency.get("package") or {}
        detail = f"Package: {package.get('ecosystem', '?')} / {package.get('name', '?')}\n\n"
        detail += f"Identifier: {advisory.get('ghsa_id', '?')}\n\n"
        detail += f"Classification: {advisory.get('classification', 'general')}"
    else:
        rule = alert.get("rule") or {}
        detail = "Rule: " + rule.get("id", "?")
        severity = SEVERITY.get(rule.get("security_severity_level"), INFO)
    url = alert["html_url"]
    return Finding(f"{source}:{repo}:{number}", repo, SOURCES[source],
                   f"[{repo.split('/')[-1]}] {SOURCES[source]} #{number}",
                   f"{detail}\n\nSource: {url}\n\n"
                   "Details and triage remain in the repository's Security tab.\n"
                   "This item contains metadata only, without secret values.",
                   OPEN if state == "open" else resolved, severity)


def pull_finding(repo, pull):
    state = OPEN if pull["state"] == "open" else (MERGED if pull.get("merged_at") else CLOSED)
    return Finding(f"pr:{repo}:{pull['number']}", repo, PR_KIND, "", "",
                   state, content_id=pull["node_id"])


def workflow_finding(repo, workflow, run):
    conclusion = run.get("conclusion")
    if conclusion not in BAD_CONCLUSIONS | {"success"}:
        return None
    return Finding(f"workflow:{repo}:{workflow['id']}", repo, WORKFLOW_KIND,
                   f"[{repo.split('/')[-1]}] Workflow: {workflow['name']}",
                   f"Workflow: {workflow['name']}\n\nConclusion: {conclusion}\n\n"
                   f"Run: {run['html_url']}\n\n"
                   "Tracks completed runs on the default branch, or any branch for GitHub dynamic scans.\n"
                   "Only an explicit successful run resolves this finding.",
                   DONE if conclusion == "success" else OPEN)


def reusable_only(text):
    # Reusable workflows that only declare workflow_call never record runs of their own.
    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r"""^(?:on|"on"|'on'):[ \t]*([^#]*)""", line)
        if not match:
            continue
        if match.group(1).strip():
            return set(re.findall(r"[A-Za-z_]+", match.group(1))) == {"workflow_call"}
        keys, indent = set(), None
        for child in lines[index + 1:]:
            if not child.strip() or child.lstrip().startswith("#"):
                continue
            if not child[0].isspace():
                break
            width = len(child) - len(child.lstrip())
            indent = width if indent is None else indent
            if width == indent:
                key = re.match(r"\s*(?:-\s*)?([A-Za-z_]+)", child)
                keys.add(key.group(1) if key else "?")
        return keys == {"workflow_call"}
    return False


def is_reusable_workflow(api, repo, workflow):
    try:
        data = api.call(f"repos/{repo['full_name']}/contents/{workflow['path']}?" +
                        urlencode({"ref": repo["default_branch"]}))
        return reusable_only(base64.b64decode(data["content"]).decode("utf-8"))
    except (APIError, KeyError, TypeError, ValueError):
        return False


def default_setup_retired(api, repo, workflow):
    """The default CodeQL setup was switched off; its old runs no longer say anything."""
    if workflow["path"] != DEFAULT_CODEQL_PATH:
        return False
    try:
        return api.call(f"repos/{repo['full_name']}/code-scanning/default-setup").get("state") == "not-configured"
    except (APIError, AttributeError):
        return False


def retired_finding(repo, workflow):
    name = repo["full_name"]
    return Finding(f"workflow:{name}:{workflow['id']}", name, WORKFLOW_KIND,
                   f"[{name.split('/')[-1]}] Workflow: {workflow['name']}",
                   f"Workflow: {workflow['name']}\n\nCodeQL default setup is turned off, so this "
                   "dynamic workflow no longer runs. Its earlier runs are not current.\n\n"
                   f"Code scanning: https://github.com/{name}/security/code-scanning",
                   CLOSED)


def is_tag(api, repo, ref):
    try:
        return bool(ref) and api.call(f"repos/{repo['full_name']}/git/ref/tags/{ref}").get("ref") == f"refs/tags/{ref}"
    except (APIError, AttributeError):
        return False


def tag_or_release_run(api, repo, workflow):
    """Latest run of a workflow that only runs for tags or releases (no default-branch runs)."""
    data = api.call(f"repos/{repo['full_name']}/actions/workflows/{workflow['id']}/runs?" +
                    urlencode({"status": "completed", "per_page": 100}))
    for run in records(data["workflow_runs"]):
        if run.get("conclusion") in IGNORED_CONCLUSIONS:
            continue
        if run.get("event") == "release" or (
                run.get("event") in {"push", "workflow_dispatch"} and is_tag(api, repo, run.get("head_branch"))):
            return run
    return None


def collect_workflow(api, repo, workflow):
    name, workflow_id = repo["full_name"], workflow["id"]
    source_id = f"{name}:workflow:{workflow_id}"
    if workflow.get("state") != "active":
        return None, SourceState(source_id, "degraded", "workflow_disabled")
    if default_setup_retired(api, repo, workflow):
        return retired_finding(repo, workflow), SourceState(source_id, reason="default_setup_disabled")
    params = {"status": "completed", "per_page": 100}
    if not workflow["path"].startswith("dynamic/"):
        params["branch"] = repo["default_branch"]
    for page in range(1, 4):
        data = api.call(f"repos/{name}/actions/workflows/{workflow_id}/runs?" + urlencode(dict(params, page=page)))
        runs = records(data["workflow_runs"])
        for run in runs:
            if run.get("conclusion") in IGNORED_CONCLUSIONS:
                continue
            finding = workflow_finding(name, workflow, run)
            if finding is None:
                return None, SourceState(source_id, "degraded", "unknown_conclusion")
            return finding, SourceState(source_id)
        if len(runs) < 100:
            if page == 1 and not runs and is_reusable_workflow(api, repo, workflow):
                return None, None
            # Release workflows run for tags or published releases, never on the branch.
            run = None if workflow["path"].startswith("dynamic/") else tag_or_release_run(api, repo, workflow)
            if run is not None:
                finding = workflow_finding(name, workflow, run)
                if finding is not None:
                    return finding, SourceState(source_id, reason="tag_or_release_run")
            return None, SourceState(source_id, "degraded", "no_qualifying_run")
    return None, SourceState(source_id, "degraded", "history_cap_exhausted")


def collect_repo(api, repo):
    name = repo["full_name"]
    found, states = [], []
    prefix = f"repos/{name}"
    try:
        if repo.get("has_pull_requests") is False:
            # Pull requests are switched off for the repository; Dependabot cannot open any.
            states.append(SourceState(f"{name}:dependabot-prs", "unsupported", "pull_requests_disabled"))
        else:
            found.extend([pull_finding(name, pull) for pull in api.pages(prefix + "/pulls", state="open")
                          if pull.get("user", {}).get("login") == "dependabot[bot]"])
            states.append(SourceState(f"{name}:dependabot-prs"))
    except APIError as exc:
        states.append(failed_source(f"{name}:dependabot-prs", exc))
    except (KeyError, TypeError, ValueError):
        states.append(failed_source(f"{name}:dependabot-prs", APIError("invalid response")))
    for source in SOURCES:
        try:
            found.extend([alert_finding(name, source, alert)
                          for alert in api.pages(f"{prefix}/{source}/alerts", state="open")])
            states.append(SourceState(f"{name}:{source}-alerts"))
        except APIError as exc:
            states.append(failed_source(f"{name}:{source}-alerts", exc))
        except (KeyError, TypeError, ValueError):
            states.append(failed_source(f"{name}:{source}-alerts", APIError("invalid response")))
    try:
        workflows = records(api.pages(prefix + "/actions/workflows", key="workflows"))
        if any(not isinstance(w.get("id"), int) for w in workflows):
            raise APIError("invalid response")
        states.append(SourceState(f"{name}:workflows"))
    except APIError as exc:
        states.append(failed_source(f"{name}:workflows", exc))
        workflows = []
    for workflow in workflows:
        # A failed workflow read must never prevent checking the remaining workflows.
        source_id = f"{name}:workflow:{workflow['id']}"
        try:
            finding, state = collect_workflow(api, repo, workflow)
            if finding:
                found.append(finding)
            if state:
                states.append(state)
        except APIError as exc:
            states.append(failed_source(source_id, exc))
        except (KeyError, TypeError, ValueError):
            states.append(failed_source(source_id, APIError("invalid response")))
    return found, states


PROJECT_QUERY = """query($owner:String!, $number:Int!) {
  user(login:$owner) { projectV2(number:$number) {
    id public title
    fields(first:100) { nodes {
      ... on ProjectV2Field { id name dataType }
      ... on ProjectV2SingleSelectField { id name dataType options { id name color description } }
    } }
  } }
}"""
ITEMS_QUERY = """query($id:ID!, $cursor:String) {
  node(id:$id) { ... on ProjectV2 { items(first:100, after:$cursor) {
    nodes { id isArchived createdAt updatedAt content {
      ... on DraftIssue { id title body }
      ... on PullRequest { id title url }
      ... on Issue { id title url }
    } fieldValues(first:100) { nodes {
      ... on ProjectV2ItemFieldTextValue { text field { ... on ProjectV2Field { name } } }
      ... on ProjectV2ItemFieldSingleSelectValue { name field { ... on ProjectV2SingleSelectField { name } } }
    } } }
    pageInfo { hasNextPage endCursor }
  } } }
}"""
STATUS_UPDATES_QUERY = """query($id:ID!) {
  node(id:$id) { ... on ProjectV2 {
    statusUpdates(first:1, orderBy:{field:CREATED_AT, direction:DESC}) {
      nodes { status body createdAt }
    }
  } }
}"""


def item_values(item):
    return {row["field"]["name"]: row.get("text", row.get("name"))
            for row in item["fieldValues"]["nodes"] if row.get("field")}


def managed_key(item):
    key = item_values(item).get(MONITOR_ID_FIELD)
    if key:
        return key
    body = (item.get("content") or {}).get("body", "")
    match = re.search(r"<!-- security-project-monitor:v1 ([^\s<>]+) -->", body)
    return match.group(1) if match else None


def desired_status(old, state, todo=TODO, done=COMPLETE):
    if state == ACTIVE:
        return IN_PROGRESS
    if state in TERMINAL:
        return done
    if old.get(SOURCE_STATE_FIELD) in TERMINAL or not old.get(STATUS_FIELD):
        return todo
    return old[STATUS_FIELD]


def overall_status(states, open_count, unverified):
    discovery = states.get("repos")
    if ((discovery is not None and discovery.state != "ok") or
            any(source.state == "unavailable" for source in states.values())):
        return OFF_TRACK
    if open_count or unverified or any(source.state == "degraded" for source in states.values()):
        return AT_RISK
    return ON_TRACK


class Project:
    def __init__(self, api, owner, number, apply=False, app_cards=False):
        self.api, self.apply, self.app_cards = api, apply, app_cards
        self.data = api.gql(PROJECT_QUERY, owner=owner, number=number)["user"]["projectV2"]
        if not self.data or self.data["public"]:
            raise RuntimeError("Monitoring requires an existing PRIVATE Project.")
        self.id = self.data["id"]
        self.fields = {f["name"]: f for f in self.data["fields"]["nodes"] if f}
        self.items = []
        cursor = None
        while True:
            page = api.gql(ITEMS_QUERY, id=self.id, cursor=cursor)["node"]["items"]
            self.items.extend(page["nodes"])
            if not page["pageInfo"]["hasNextPage"]:
                break
            cursor = page["pageInfo"]["endCursor"]
        # items defaults to NOT_ARCHIVED. Also ignore archived rows defensively:
        # terminal findings without a visible item are ignored by upsert below.
        visible = [i for i in self.items if not i.get("isArchived")]
        # One card per monitor ID. Later copies (e.g. from overlapping runs) are archived.
        groups = {}
        for item in visible:
            key = managed_key(item)
            if key:
                groups.setdefault(key, []).append(item)
        self.managed, self.duplicates = {}, []
        for key, group in groups.items():
            group.sort(key=lambda i: (i.get("createdAt") or "", i["id"]))
            self.managed[key] = group[0]
            self.duplicates += group[1:]
        self.content_ids = {i["content"]["id"] for i in visible if i.get("content")}
        self.changed_items = set()

    def setup(self):
        status = self.fields.get(STATUS_FIELD, {})
        self.status_options = {o["name"]: o["id"] for o in status.get("options", [])}
        if not {TODO, IN_PROGRESS, COMPLETE} <= self.status_options.keys():
            raise RuntimeError("Required Project status options are missing; no changes made.")
        if any(old in self.fields for old in LEGACY_FIELD_NAMES):
            raise RuntimeError("A monitor field still has its old name; migrate it first. No changes made.")
        for name in FIELDS + (APP_FIELDS if self.app_cards else []):
            if name in self.fields:
                allowed = {"TEXT", "SINGLE_SELECT"} if name in SELECT_FIELDS else {"TEXT"}
                if self.fields[name].get("dataType") not in allowed:
                    raise RuntimeError("A monitor field has the wrong type; no changes made.")
            elif self.apply:
                data = self.api.gql("""mutation($input:CreateProjectV2FieldInput!) {
                  createProjectV2Field(input:$input) { projectV2Field { ... on ProjectV2Field { id name dataType } } }
                }""", input={"projectId": self.id, "name": name, "dataType": "TEXT"})
                self.fields[name] = data["createProjectV2Field"]["projectV2Field"]

    def upsert(self, finding):
        item = self.managed.get(finding.key)
        if not item and finding.state in TERMINAL:
            return "ignored"
        # Keep existing manually managed PRs/issues untouched.
        if not item and finding.content_id and finding.content_id in self.content_ids:
            return "manual"
        old = item_values(item) if item else {}
        content = (item.get("content") or {}) if item else {}
        values = finding.fields()
        if finding.managed_status:
            values[STATUS_FIELD] = desired_status(old, finding.state)
        body_changed = (not finding.content_id and content.get("id") and
                        (content.get("title"), content.get("body")) != (finding.title, finding.draft_body()))
        if item and (body_changed or any(old.get(name) != value for name, value in values.items())):
            # The loaded updatedAt is stale after a write. Track preview changes
            # too, so reopening/changing an old card never makes it an archive candidate.
            self.changed_items.add(item["id"])
        if not self.apply:
            return "updated" if item else "created"
        if not item:
            if finding.content_id:
                data = self.api.gql("""mutation($input:AddProjectV2ItemByIdInput!) {
                  addProjectV2ItemById(input:$input) { item { id } }
                }""", input={"projectId": self.id, "contentId": finding.content_id})
                item = data["addProjectV2ItemById"]["item"]
            else:
                data = self.api.gql("""mutation($input:AddProjectV2DraftIssueInput!) {
                  addProjectV2DraftIssue(input:$input) { projectItem { id content { ... on DraftIssue { id title body } } } }
                }""", input={"projectId": self.id, "title": finding.title, "body": finding.draft_body()})
                item = data["addProjectV2DraftIssue"]["projectItem"]
            item["fieldValues"] = {"nodes": []}
            created = True
        else:
            created = False
        if body_changed:
            self.api.gql("""mutation($input:UpdateProjectV2DraftIssueInput!) {
              updateProjectV2DraftIssue(input:$input) { draftIssue { id } }
            }""", input={"draftIssueId": content["id"], "title": finding.title, "body": finding.draft_body()})
        for name, value in values.items():
            if old.get(name) == value:
                continue
            if name == STATUS_FIELD:
                field_value = {"singleSelectOptionId": self.status_options[value]}
            elif self.fields[name].get("dataType") == "SINGLE_SELECT":
                if not value:
                    if old.get(name):
                        self.api.gql("""mutation($input:ClearProjectV2ItemFieldValueInput!) {
                          clearProjectV2ItemFieldValue(input:$input) { projectV2Item { id } }
                        }""", input={"projectId": self.id, "itemId": item["id"], "fieldId": self.fields[name]["id"]})
                    continue
                field_value = {"singleSelectOptionId": self.option_id(name, value)}
            else:
                field_value = {"text": value}
            self.api.gql("""mutation($input:UpdateProjectV2ItemFieldValueInput!) {
              updateProjectV2ItemFieldValue(input:$input) { projectV2Item { id } }
            }""", input={"projectId": self.id, "itemId": item["id"],
                         "fieldId": self.fields[name]["id"], "value": field_value})
        self.managed[finding.key] = item
        if finding.content_id:
            self.content_ids.add(finding.content_id)
        return "created" if created else "updated"

    def option_id(self, name, value):
        """Option ID for a single select value; adds the option, keeping existing IDs and values."""
        field_data = self.fields[name]
        for option in field_data.get("options", []):
            if option["name"] == value:
                return option["id"]
        # Options sent without their IDs are recreated and their item values lost.
        options = [{"id": o["id"], "name": o["name"], "color": o.get("color") or "GRAY",
                    "description": o.get("description") or ""} for o in field_data.get("options", [])]
        options.append({"name": value, "color": "GRAY", "description": ""})
        data = self.api.gql("""mutation($input:UpdateProjectV2FieldInput!) {
          updateProjectV2Field(input:$input) { projectV2Field {
            ... on ProjectV2SingleSelectField { id name dataType options { id name color description } }
          } }
        }""", input={"fieldId": field_data["id"], "singleSelectOptions": options})
        self.fields[name] = data["updateProjectV2Field"]["projectV2Field"]
        return next(o["id"] for o in self.fields[name]["options"] if o["name"] == value)

    def archive_items(self, items):
        if self.apply:
            for item in items:
                self.api.gql("""mutation($input:ArchiveProjectV2ItemInput!) {
                  archiveProjectV2Item(input:$input) { item { id } }
                }""", input={"projectId": self.id, "itemId": item["id"]})
                item["isArchived"] = True
        return len(items)

    def update_status(self, status, states, open_count, unverified):
        """Return False only when the latest status could not be read safely."""
        if not self.apply:
            return True
        try:
            updates = records(self.api.gql(STATUS_UPDATES_QUERY, id=self.id)["node"]["statusUpdates"]["nodes"])
            latest = updates[0] if updates else None
            if latest is not None:
                # Missing fields are a failed read, not permission to post.
                body, previous_status = latest["body"], latest["status"]
                if body is not None and not isinstance(body, str):
                    raise APIError("invalid response")
                if STATUS_MARKER in (body or "") and previous_status == status:
                    return True
        except (APIError, KeyError, TypeError):
            return False
        sentence = {ON_TRACK: "✅ Security monitoring is on track.",
                    AT_RISK: "⚠️ Security monitoring is at risk.",
                    OFF_TRACK: "❌ Security monitoring is off track."}[status]
        counts = Counter(source.state for source in states.values())
        body = (sentence + "\n- Sources: " + ", ".join(f"{counts[s]} {s}" for s in SOURCE_STATES) + ".\n"
                f"- Open findings observed: {open_count}; unverified: {unverified}.\n"
                "See the **Security monitoring — health** card.\n" + STATUS_MARKER)
        self.api.gql("""mutation($input:CreateProjectV2StatusUpdateInput!) {
          createProjectV2StatusUpdate(input:$input) { statusUpdate { id } }
        }""", input={"projectId": self.id, "status": status, "body": body})
        return True

    def archive_completed(self, now=None):
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=30)
        candidates = []
        for item in self.items:
            key = managed_key(item)
            if (not key or source_for_key(key) is None or item.get("isArchived") or
                    item["id"] in self.changed_items):
                continue
            values = item_values(item)
            if values.get(STATUS_FIELD) != COMPLETE or values.get(SOURCE_STATE_FIELD) not in TERMINAL:
                continue
            try:
                updated_at = datetime.fromisoformat(item["updatedAt"].replace("Z", "+00:00"))
                if updated_at.utcoffset() is None or updated_at >= cutoff:
                    continue
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
            candidates.append(item)
            if len(candidates) == 50:
                break
        if self.apply:
            for item in candidates:
                self.api.gql("""mutation($input:ArchiveProjectV2ItemInput!) {
                  archiveProjectV2Item(input:$input) { item { id } }
                }""", input={"projectId": self.id, "itemId": item["id"]})
                item["isArchived"] = True
        return len(candidates)


def refresh_missing(api, key):
    # Missing list results never mean resolved. Read the individual source instead.
    source, repo, number = key.split(":", 2)
    if source == "pr":
        return pull_finding(repo, api.call(f"repos/{repo}/pulls/{int(number)}"))
    if source in SOURCES:
        return alert_finding(repo, source, api.call(f"repos/{repo}/{source}/alerts/{int(number)}"))
    return None


def health_finding(states, findings, history, completed_at, repo_count, excluded_repos, unverified):
    history = dict(history)
    for source in states.values():
        if source.state != "ok":
            source.last_success_at = history.get(source.source_id, "")
        history[source.source_id] = source.last_success_at
    counts = Counter(source.state for source in states.values())
    open_count = sum(f.state == OPEN for f in findings)
    all_checked = all(source.state in {"ok", "unsupported"} for source in states.values())
    lines = ["## Summary", "", "✅ All supported sources checked" if all_checked else
             "⚠️ Some sources could not be checked", "",
             f"- Last completed sync: {completed_at}", f"- Repositories: {repo_count}",
             f"- Open findings observed: {open_count}.",
             f"- Unverified existing open findings: {unverified}."]
    if not open_count:
        lines.append("- No open findings observed in successfully read sources.")
    lines += ["", "## Sources", ""]
    lines += [f"- {SOURCE_ICONS[state]} {state}: {counts[state]}" for state in SOURCE_STATES]
    lines += ["", "## Needs attention", ""]
    attention = sorted((s for s in states.values() if s.state in {"degraded", "unavailable"}),
                       key=lambda s: s.source_id)
    lines += [f"- {SOURCE_ICONS[s.state]} `{s.source_id}` — {s.reason} — last success: "
              f"{s.last_success_at or 'unknown'}" for s in attention] or ["None."]
    unsupported = sorted((s for s in states.values() if s.state == "unsupported"), key=lambda s: s.source_id)
    if unsupported:
        lines += ["", "## Unsupported", ""] + [f"- ➖ `{s.source_id}` — {s.reason}" for s in unsupported]
    if excluded_repos:
        lines += ["", "## Excluded repositories", ""] + [f"- `{repo}`" for repo in sorted(excluded_repos)]
    lines += ["", "## Notes", "",
              "- 403/404 means unavailable, including missing or inaccessible sources.",
              "- This does not mean there are no vulnerabilities. Failed reads preserve existing findings.",
              "- New alerts and PRs appear as separate to-do items for review.",
              "- The monitor stores metadata and links without copying secrets.",
              "- This health card does not require completion."]
    body = "\n".join(lines) + "\n"
    body += f"\n<!-- {STATE_MARKER}\n" + json.dumps(history, sort_keys=True) + "\n-->"
    return Finding(HEALTH_KEY, "", HEALTH_KIND, "Security monitoring — health", body, state=ACTIVE)


def other_runs(api, workflow, own_run_id=""):
    """Runs of the monitor workflow that are queued or running, other than this one."""
    owner_repo, _, file_name = workflow.rpartition("/")
    found = []
    for status in ("in_progress", "queued"):
        data = api.call(f"repos/{owner_repo}/actions/workflows/{file_name}/runs?" +
                        urlencode({"status": status, "per_page": 20}))
        found += [run for run in records(data["workflow_runs"]) if str(run.get("id")) != str(own_run_id)]
    return found


def latest_release(api, repo):
    try:
        release = api.call(f"repos/{repo['full_name']}/releases/latest")
        return f"{release['tag_name']} ({release['published_at'][:10]})"
    except APIError as exc:
        return "—" if exc.status == "404" else "?"
    except (KeyError, TypeError, AttributeError):
        return "?"


def open_count_text(count, sources):
    """An open-item count, or why it is not known: n/d (unsupported) or ? (not read)."""
    kinds = {s.state for s in sources}
    if kinds and kinds == {"unsupported"}:
        return "n/d"
    if kinds & {"unavailable", "degraded"}:
        return f"{count}?" if count else "?"
    unsupported = sum(s.state == "unsupported" for s in sources)
    return f"{count} (+{unsupported} n/d)" if unsupported else str(count)


def app_finding(repo, version, findings, states):
    """One overview card per monitored repository."""
    name = repo["full_name"]
    mine = [f for f in findings if f.repo == name]
    own = [s for s in states.values() if s.source_id.startswith(name + ":")]
    workflows = [f for f in mine if f.kind == WORKFLOW_KIND]
    failing = sorted({f.title.split("Workflow: ", 1)[-1] for f in workflows if f.state == OPEN})
    passing = sum(f.state == DONE for f in workflows)
    unknown = sum(":workflow:" in s.source_id and s.state != "ok" for s in own)
    if failing:
        ci = "❌ " + ", ".join(failing)
    elif unknown:
        ci = f"⚠️ {passing}/{passing + unknown}"
    else:
        ci = f"✅ {passing}/{passing}" if passing else "—"
    updates = open_count_text(sum(f.kind == PR_KIND and f.state == OPEN for f in mine),
                              [s for s in own if s.source_id.endswith(":dependabot-prs")])
    alerts = open_count_text(sum(f.kind in SOURCES.values() and f.state == OPEN for f in mine),
                             [s for s in own if s.source_id.endswith("-alerts")])
    url = repo.get("html_url") or f"https://github.com/{name}"
    flags = [label for label, on in (("prywatne", repo.get("private")), ("fork", repo.get("fork"))) if on]
    lines = ([repo["description"], ""] if repo.get("description") else []) + [
        f"- Repozytorium: {url}", f"- Wydania: {url}/releases", f"- Actions: {url}/actions",
        f"- Bezpieczeństwo: {url}/security",
        f"- Gałąź główna: {repo.get('default_branch', '?')}" + (f" · {', '.join(flags)}" if flags else ""),
        "", "Wersja, CI, Aktualizacje i Alerty odświeża monitor przy każdej synchronizacji."]
    return Finding(f"app:{name}", name, APP_KIND, name.split("/")[-1], "\n".join(lines), state=ACTIVE,
                   severity="", extra={VERSION_FIELD: version, CI_FIELD: ci, UPDATES_FIELD: updates,
                                       ALERTS_FIELD: alerts}, managed_status=False)


def synchronize(api, owner, number, apply=False, excluded_repos=(), unsupported_sources=(), app_cards=False):
    excluded_repos = {name.lower() for name in excluded_repos}
    unsupported_sources = {name.lower() for name in unsupported_sources}
    project = Project(api, owner, number, apply, app_cards)
    duplicates = project.archive_items(project.duplicates) if project.duplicates else 0
    health_item = project.managed.get(HEALTH_KEY, {})
    history = source_history((health_item.get("content") or {}).get("body", ""))
    states = {}

    def record(source):
        # Owner-declared unsupported capabilities are reported as such while unreadable;
        # a successful read still counts as ok.
        if source.state != "ok" and source.source_id.lower() in unsupported_sources:
            source = SourceState(source.source_id, "unsupported", "owner_marked_unsupported",
                                 source.last_attempt_at)
        previous = states.get(source.source_id)
        # A successful individual refresh cannot repair a failed collection read.
        if previous is None or source.state != "ok":
            states[source.source_id] = source

    try:
        repos = [r for r in api.pages("user/repos", affiliation="owner")
                 if r["owner"]["login"].lower() == owner.lower() and not r["archived"] and not r["disabled"]
                 and r["full_name"].lower() not in excluded_repos]
        record(SourceState("repos"))
    except APIError as exc:
        repos = []
        record(failed_source("repos", exc))
    except (KeyError, TypeError, ValueError):
        repos = []
        record(failed_source("repos", APIError("invalid response")))
    project.setup()
    findings = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        for rows, sources in pool.map(lambda r: collect_repo(api, r), repos):
            findings.extend(rows)
            for source in sources:
                record(source)
    present = {f.key for f in findings}
    active_repos = {r["full_name"]: r for r in repos}
    existing = []
    for key, item in project.managed.items():
        source_id = source_for_key(key)
        if source_id is None:
            continue
        old = item_values(item)
        kind, repo, number_id = key.split(":", 2)
        if repo.lower() in excluded_repos or (old.get(REPO_FIELD) or "").lower() in excluded_repos:
            continue
        existing.append((key, source_id, old.get(SOURCE_STATE_FIELD, OPEN)))
        if key in present:
            continue
        # Removed/archived/inaccessible repositories keep their last known state.
        if repo not in active_repos:
            record(SourceState(source_id, "unavailable", "repository_inactive_or_inaccessible"))
            continue
        if kind == "workflow":
            # Known workflows absent from inventory need an individual read, even if resolved.
            if source_id in states:
                continue
            try:
                workflow = api.call(f"repos/{repo}/actions/workflows/{int(number_id)}")
                if workflow["id"] != int(number_id):
                    raise APIError("invalid response")
                reason = "workflow_not_in_inventory" if workflow["state"] == "active" else "workflow_disabled"
                record(SourceState(source_id, "degraded", reason))
            except APIError as exc:
                record(failed_source(source_id, exc))
            except (KeyError, TypeError, ValueError):
                record(failed_source(source_id, APIError("invalid response")))
            continue
        if old.get(SOURCE_STATE_FIELD) in TERMINAL:
            continue
        try:
            refreshed = refresh_missing(api, key)
            if refreshed:
                findings.append(refreshed)
                record(SourceState(source_id))
        except APIError as exc:
            record(failed_source(source_id, exc))
        except (KeyError, TypeError, ValueError):
            record(failed_source(source_id, APIError("invalid response")))
    observed = {finding.key: finding.state for finding in findings}
    unverified = sum(observed.get(key, old_state) == OPEN and
                     (source_id not in states or states[source_id].state != "ok")
                     for key, source_id, old_state in existing)
    apps = []
    if app_cards:
        with ThreadPoolExecutor(max_workers=4) as pool:
            versions = list(pool.map(lambda r: latest_release(api, r), repos))
        apps = [app_finding(repo, version, findings, states) for repo, version in zip(repos, versions)]
    counts = Counter()
    for finding in findings + apps:
        counts[project.upsert(finding)] += 1
    # Finalize history and publish health only after all finding writes succeeded.
    project.upsert(health_finding(states, findings, history, utc_now(), len(repos), excluded_repos, unverified))
    open_count = sum(f.state == OPEN for f in findings)
    status_read_failed = (not project.update_status(overall_status(states, open_count, unverified),
                                                   states, open_count, unverified)) if apply else False
    archived = project.archive_completed()
    if app_cards and states["repos"].state == "ok":
        # Cards of repositories that are no longer monitored (archived, deleted, excluded).
        active = {f"app:{r['full_name']}" for r in repos}
        archived += project.archive_items([item for key, item in project.managed.items()
                                           if key.startswith("app:") and key not in active
                                           and not item.get("isArchived")])
    # Only counts go to public workflow logs; repository names/details stay private.
    print(json.dumps({"mode": "apply" if apply else "preview", "repositories": len(repos),
                      "items": dict(counts), "sources": dict(Counter(s.state for s in states.values())),
                      "unverified_findings": unverified, "excluded_repositories": len(excluded_repos),
                      "status_update_read_failed": status_read_failed, "archived": archived,
                      "duplicates_archived": duplicates}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", default="ajsem1337")
    parser.add_argument("--project", type=int, default=1)
    parser.add_argument("--apply", action="store_true", help="Write to Project; default is read-only preview")
    parser.add_argument("--exclude-repo", action="append", default=[], metavar="OWNER/REPO",
                        help="Exclude a repository without dismissing its alerts; may be repeated")
    parser.add_argument("--local-apply", action="store_true",
                        help="Allow --apply outside GitHub Actions when no monitor run is queued or running")
    parser.add_argument("--workflow", default="ajsem1337/github-automation/security-project.yml",
                        metavar="OWNER/REPO/FILE", help="The scheduled monitor workflow, checked before a local --apply")
    parser.add_argument("--app-cards", action="store_true",
                        help="Keep one overview card per repository (version, CI, updates, alerts)")
    parser.add_argument("--unsupported-source", action="append", default=[], metavar="SOURCE_ID",
                        help="Report an unreadable source as unsupported, e.g. OWNER/REPO:code-scanning-alerts; may be repeated")
    args = parser.parse_args()
    in_actions = os.environ.get("GITHUB_ACTIONS") == "true"
    if in_actions and not os.environ.get("GH_TOKEN"):
        raise RuntimeError("Add the SECURITY_PROJECT_TOKEN secret in the repository Actions settings.")
    if args.apply and not in_actions:
        # In Actions the workflow's concurrency group serializes runs. A local run is
        # invisible to it, so it is refused unless asked for and nothing else is running.
        if not args.local_apply:
            raise RuntimeError("Run the workflow instead (gh workflow run security-project.yml), "
                               "or add --local-apply to write from this machine.")
        if other_runs(GitHub(), args.workflow):
            raise RuntimeError("A monitor workflow run is queued or running; no changes made.")
    synchronize(GitHub(), args.owner, args.project, args.apply, args.exclude_repo, args.unsupported_source,
                args.app_cards)


if __name__ == "__main__":
    try:
        main()
    except (APIError, RuntimeError) as error:
        # Exceptions above deliberately contain no API payloads.
        print(str(error))
        raise SystemExit(1) from None
