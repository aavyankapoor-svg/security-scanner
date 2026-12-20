"""Five public-habit checks and the score built from them."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from scanner.github import (
    ApiResponse,
    AuthError,
    CanonicalName,
    GitHubClient,
    GitHubError,
    NotFoundError,
    RateLimited,
    rate_limit_message,
)

MAX_REPOS = 8
MAX_LIST_PAGES = 3

LABELS = {
    "pass": "Pass",
    "fail": "Fail",
    "na": "Not applicable",
    "unknown": "Unknown",
}

# Manifests and lockfiles are matched by filename, anywhere outside vendored folders.
# A ecosystem passes when at least one of its lockfiles is present in the tree.
ECOSYSTEMS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    (
        "JavaScript",
        ("package.json",),
        ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"),
    ),
    (
        "Python",
        ("pyproject.toml", "pipfile", "requirements.txt", "setup.py"),
        ("poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock"),
    ),
    ("Rust", ("cargo.toml",), ("cargo.lock",)),
    ("Go", ("go.mod",), ("go.sum",)),
    ("PHP", ("composer.json",), ("composer.lock",)),
    ("Ruby", ("gemfile",), ("gemfile.lock",)),
    ("Dart", ("pubspec.yaml",), ("pubspec.lock",)),
    ("Elixir", ("mix.exs",), ("mix.lock",)),
    ("Gradle", ("build.gradle", "build.gradle.kts"), ("gradle.lockfile",)),
    ("Nix", ("flake.nix",), ("flake.lock",)),
)

IGNORED_DIRS = {
    "node_modules",
    "bower_components",
    "vendor",
    "third_party",
    "third-party",
    "site-packages",
    "venv",
    ".venv",
}

# Repos with these root files look like published libraries; libraries usually
# don't commit lockfiles. Repos with app markers are treated as apps instead.
LIBRARY_MARKERS = {"setup.py", "setup.cfg", "pyproject.toml"}
APP_MARKERS = {
    "dockerfile", "procfile", "docker-compose.yml", "docker-compose.yaml",
    "fly.toml", "render.yaml", "vercel.json", "manage.py",
}
LIBRARY_ECOSYSTEMS = {"Python", "JavaScript"}

UPDATE_FILES = (
    ".github/dependabot.yml",
    ".github/dependabot.yaml",
    "renovate.json",
    "renovate.json5",
    ".renovaterc",
    ".renovaterc.json",
    ".renovaterc.json5",
    ".renovaterc.yml",
    ".renovaterc.yaml",
    ".github/renovate.json",
    ".github/renovate.json5",
)

RULE_PHRASES = {
    "pull_request": "required pull requests",
    "required_signatures": "required signed commits",
    "required_status_checks": "required status checks",
    "non_fast_forward": "blocked force pushes",
    "deletion": "blocked deletion",
    "required_linear_history": "required linear history",
    "creation": "restricted branch creation",
}

CATALOG = {
    "branch_protection": {
        "title": "Branch protection on the default branch",
        "short": "Branch protection",
        "why": "Protection blocks direct pushes to the default branch, so changes go through review before they land.",
        "fix": "In the repository settings, open Branches or Rules and protect the default branch. Require a pull request before merging.",
    },
    "signed_commits": {
        "title": "Recent commits are signed and verified",
        "short": "Signed commits",
        "why": "A verified signature shows the commit came from a key the author controls, so history cannot quietly impersonate them.",
        "fix": "Sign new commits with an SSH or GPG key so GitHub shows them as Verified. GitHub's docs cover SSH commit signing and vigilant mode.",
    },
    "lockfile": {
        "title": "Dependencies are pinned with a lockfile",
        "short": "Lockfile",
        "why": "A lockfile records exact dependency versions, so an install stays repeatable and a new release cannot arrive unannounced.",
        "fix": "Commit the lockfile your tool generates, such as package-lock.json, pnpm-lock.yaml, yarn.lock, poetry.lock, uv.lock, Cargo.lock, or go.sum.",
    },
    "security_md": {
        "title": "SECURITY.md is present",
        "short": "SECURITY.md",
        "why": "A security policy tells researchers how to report a vulnerability in private instead of opening a public issue.",
        "fix": "Add SECURITY.md to the repository root, .github/, or docs/, with a contact method and what happens after a report.",
    },
    "dependency_updates": {
        "title": "Automated dependency updates are configured",
        "short": "Dependency updates",
        "why": "Dependabot or Renovate opens pull requests when dependencies publish new versions, so known fixes do not sit unnoticed.",
        "fix": "Commit .github/dependabot.yml for the ecosystems you use, or add renovate.json and enable Renovate. Alerts alone do not satisfy this check.",
    },
}

CHECK_ORDER = (
    "branch_protection",
    "signed_commits",
    "lockfile",
    "security_md",
    "dependency_updates",
)


@dataclass
class Check:
    key: str
    title: str
    short: str
    status: str
    label: str
    why: str
    detail: str
    fix: str | None = None


@dataclass
class RepoReport:
    owner: str
    repo: str
    html_url: str
    default_branch: str | None
    archived: bool
    score: int | None
    passed: int
    applicable: int
    checks: list[Check]
    warning: str | None = None
    notice: str | None = None

    @property
    def mode(self) -> str:
        return "repository"

    @property
    def name(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def misses(self) -> list[str]:
        return [check.short for check in self.checks if check.status == "fail"]


@dataclass
class AccountReport:
    owner: str
    kind: str
    html_url: str
    score: int | None
    repos: list[RepoReport]
    checks: list[Check]
    summary: str
    warning: str | None = None
    notice: str | None = None

    @property
    def mode(self) -> str:
        return "account"

    @property
    def name(self) -> str:
        return self.owner


def score_repository(
    client: GitHubClient,
    owner: str,
    repo: str,
    listed: dict[str, Any] | None = None,
) -> RepoReport:
    """Score one public repository. `listed` is a repo object from an account listing."""
    if listed is None:
        meta = client.get(f"/repos/{_seg(owner)}/{_seg(repo)}")
        if meta.status == 404:
            raise NotFoundError("No public GitHub repository was found at that URL.")
        if meta.status != 200 or not isinstance(meta.data, dict):
            return _unreadable_repo(owner, repo, _github_message(meta, "this repository"))
        data = meta.data
        if data.get("private"):
            raise NotFoundError("That repository is not public, so it was not scored.")
        full_name = data.get("full_name")
        if isinstance(full_name, str) and full_name != f"{owner}/{repo}" and "/" in full_name:
            canonical_owner, canonical_repo = full_name.split("/", 1)
            raise CanonicalName(canonical_owner, canonical_repo)
        archived = bool(data.get("archived"))
        branch = data.get("default_branch")
        html_url = _github_url(owner, repo, data.get("html_url"))
    else:
        if listed.get("private"):
            raise NotFoundError("That repository is not public, so it was not scored.")
        archived = bool(listed.get("archived"))
        branch = listed.get("default_branch")
        html_url = _github_url(owner, repo, listed.get("html_url"))

    if not isinstance(branch, str) or not branch:
        return _unreadable_repo(owner, repo, "GitHub did not report a default branch for this repository.", html_url)

    blocked: list[str | None] = [None]

    def fetch(path: str, params: dict[str, str] | None = None) -> ApiResponse | None:
        if blocked[0]:
            return None
        try:
            return client.get(path, params)
        except RateLimited:
            blocked[0] = rate_limit_message(client.reset_at)
            return None

    branch_resp = fetch(f"/repos/{_seg(owner)}/{_seg(repo)}/branches/{_seg(branch)}")
    protected = _protected_flag(branch_resp)
    rules_resp: ApiResponse | None = None
    if protected is not True:
        rules_resp = fetch(f"/repos/{_seg(owner)}/{_seg(repo)}/rules/branches/{_seg(branch)}")
    commits_resp = fetch(
        f"/repos/{_seg(owner)}/{_seg(repo)}/commits",
        {"sha": branch, "per_page": "10"},
    )
    tree_resp = fetch(
        f"/repos/{_seg(owner)}/{_seg(repo)}/git/trees/{_seg(branch)}",
        {"recursive": "1"},
    )

    skip = blocked[0] or "GitHub did not return enough data for this check."
    checks = [
        judge_branch_protection(branch, branch_resp, rules_resp, skip if branch_resp is None else None),
        judge_signed_commits(branch, commits_resp, skip if commits_resp is None else None),
        *judge_files(tree_resp, skip if tree_resp is None else None),
    ]
    score, passed, applicable = tally(checks)
    warning = blocked[0]
    return RepoReport(
        owner=owner,
        repo=repo,
        html_url=html_url,
        default_branch=branch,
        archived=archived,
        score=score,
        passed=passed,
        applicable=applicable,
        checks=checks,
        warning=warning,
    )


def score_account(client: GitHubClient, owner: str) -> AccountReport:
    user = client.get(f"/users/{_seg(owner)}")
    if user.status == 404:
        raise NotFoundError(f"No public GitHub user or organization named {owner} was found.")
    if user.status != 200 or not isinstance(user.data, dict):
        raise NotFoundError(_github_message(user, "that account"))

    login = user.data.get("login") or owner
    if isinstance(login, str) and login != owner:
        raise CanonicalName(login, None)

    kind = user.data.get("type") if user.data.get("type") in {"Organization", "User"} else "User"
    html_url = _github_url(login, None, user.data.get("html_url"))
    selected, skipped_forks, skipped_archived, capped = _select_repos(client, login, kind)

    if not selected and client.rate_limited:
        raise RateLimited(client.reset_at)
    if not selected:
        notice = "No public repositories to score. Forks and archived repositories are skipped."
        return AccountReport(
            owner=login,
            kind=kind,
            html_url=html_url,
            score=None,
            repos=[],
            checks=[],
            summary=notice,
            notice=notice,
        )

    def score_one(item: dict[str, Any]) -> RepoReport:
        name = str(item.get("name") or "")
        try:
            return score_repository(client, login, name, listed=item)
        except AuthError:
            raise
        except RateLimited:
            return _unreadable_repo(
                login, name, "Skipped because GitHub's rate limit was reached.", item.get("html_url")
            )
        except NotFoundError as exc:
            return _unreadable_repo(login, name, exc.message, item.get("html_url"))
        except GitHubError:
            return _unreadable_repo(login, name, "This repository could not be scored.", item.get("html_url"))

    workers = min(4, len(selected))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        repos = list(pool.map(score_one, selected))

    scored = [repo for repo in repos if repo.score is not None]
    score = _average([repo.score for repo in scored if repo.score is not None])
    checks = aggregate_checks(repos)
    summary = _account_summary(len(repos), skipped_forks, skipped_archived, capped)
    warning = rate_limit_message(client.reset_at) if client.rate_limited else None
    return AccountReport(
        owner=login,
        kind=kind,
        html_url=html_url,
        score=score,
        repos=repos,
        checks=checks,
        summary=summary,
        warning=warning,
    )


def judge_branch_protection(
    branch: str,
    branch_resp: ApiResponse | None,
    rules_resp: ApiResponse | None,
    skipped: str | None,
) -> Check:
    if branch_resp is None and rules_resp is None:
        return build_check("branch_protection", "unknown", skipped or "GitHub did not return branch protection.")

    protected = _protected_flag(branch_resp)
    rules = _rule_list(rules_resp)
    phrases = _rule_phrases(rules) if rules else []

    if protected is True:
        return build_check(
            "branch_protection",
            "pass",
            f"The default branch ({branch}) is protected.",
        )
    if rules:
        described = _phrase(phrases) if phrases else "active repository rules"
        return build_check(
            "branch_protection",
            "pass",
            f"The default branch ({branch}) has repository rules: {described}.",
        )
    rules_hidden = rules_resp is not None and rules_resp.status not in {200, 404}
    rules_known = rules_resp is not None and rules_resp.status in {200, 404}
    branch_missing = branch_resp is not None and branch_resp.status == 404
    if protected is False and rules_resp is None:
        return build_check(
            "branch_protection",
            "unknown",
            skipped or f"Rules for {branch} could not be read, so protection is incomplete.",
        )
    if rules_hidden:
        return build_check(
            "branch_protection",
            "unknown",
            f"The default branch ({branch}) is not marked protected, and GitHub hid rulesets from this scan.",
        )
    if protected is False or (branch_missing and rules_known):
        if branch_missing:
            detail = f"There is no branch named {branch} yet, and no protection rules apply to it."
        else:
            detail = f"The default branch ({branch}) is not protected, so direct pushes are still allowed."
        return build_check("branch_protection", "fail", detail)
    if branch_resp is None:
        return build_check("branch_protection", "unknown", skipped or "GitHub did not return the default branch.")
    return build_check(
        "branch_protection",
        "unknown",
        f"GitHub did not return a protection status for {branch}.",
    )


def judge_signed_commits(branch: str, response: ApiResponse | None, skipped: str | None) -> Check:
    if response is None:
        return build_check("signed_commits", "unknown", skipped or "GitHub did not return recent commits.")
    if response.status == 409:
        return build_check("signed_commits", "na", "This repository has no commits to verify.")
    if response.status != 200 or not isinstance(response.data, list):
        return build_check("signed_commits", "unknown", "GitHub did not return recent commits.")
    commits = response.data
    if not commits:
        return build_check("signed_commits", "na", "This repository has no commits to verify.")

    verified = sum(1 for commit in commits if _is_verified(commit))
    total = len(commits)
    status = "pass" if verified * 2 > total else "fail"
    detail = (
        f"{verified} of {total} recent commits on {branch} are verified. "
        "This check passes when more than half of the last 10 commits are verified."
    )
    return build_check("signed_commits", status, detail)


def judge_files(response: ApiResponse | None, skipped: str | None) -> list[Check]:
    if response is None:
        reason = skipped or "GitHub did not return the file list."
        return [build_check(key, "unknown", reason) for key in ("lockfile", "security_md", "dependency_updates")]
    if response.status == 409:
        paths: set[str] = set()
        truncated = False
    elif response.status == 200 and isinstance(response.data, dict):
        paths = _blob_paths(response.data)
        truncated = bool(response.data.get("truncated"))
    else:
        reason = "GitHub did not return the file list for the default branch."
        return [build_check(key, "unknown", reason) for key in ("lockfile", "security_md", "dependency_updates")]
    return [
        judge_lockfile(paths, truncated),
        judge_security_md(paths, truncated),
        judge_dependency_updates(paths, truncated),
    ]


def judge_lockfile(paths: set[str], truncated: bool) -> Check:
    visible = _visible(paths)
    names = _basenames(visible)
    library = _looks_like_library(visible)
    found: list[str] = []
    missing: list[str] = []
    library_skips: list[str] = []
    for label, manifests, lockfiles in ECOSYSTEMS:
        if not any(manifest in names for manifest in manifests):
            continue
        present = next((lock for lock in lockfiles if lock in names), None)
        if present:
            found.append(f"{label} ({present})")
        elif library and label in LIBRARY_ECOSYSTEMS:
            library_skips.append(label)
        else:
            missing.append(f"{label} dependencies are declared, but none of these lockfiles were found: {', '.join(lockfiles)}.")

    if not found and not missing:
        if library_skips:
            return build_check(
                "lockfile",
                "na",
                "Not applicable: this looks like a published library, and libraries usually don't commit lockfiles.",
            )
        if truncated:
            return build_check(
                "lockfile",
                "unknown",
                "GitHub truncated the file list, so a dependency manifest may have been missed.",
            )
        return build_check(
            "lockfile",
            "na",
            "No dependency manifest was found, such as package.json, pyproject.toml, Cargo.toml, or go.mod, so there is nothing to pin.",
        )
    if missing and truncated:
        return build_check(
            "lockfile",
            "unknown",
            "GitHub truncated the file list, so a lockfile later in the tree may have been missed. " + " ".join(missing),
        )
    if missing:
        return build_check("lockfile", "fail", " ".join(missing))
    return build_check("lockfile", "pass", f"Found lockfiles for {_phrase(found)}.")


def judge_security_md(paths: set[str], truncated: bool) -> Check:
    found = _find_security_md(_visible(paths))
    if found:
        return build_check("security_md", "pass", f"Found {found}.")
    if truncated:
        return build_check(
            "security_md",
            "unknown",
            "GitHub truncated the file list, so SECURITY.md may have been missed.",
        )
    return build_check(
        "security_md",
        "fail",
        "No SECURITY.md was found in the repository root, .github/, or docs/.",
    )


def judge_dependency_updates(paths: set[str], truncated: bool) -> Check:
    found = _find_update_config(_visible(paths))
    if found:
        return build_check("dependency_updates", "pass", f"Found {found}.")
    if truncated:
        return build_check(
            "dependency_updates",
            "unknown",
            "GitHub truncated the file list, so a Dependabot or Renovate config may have been missed.",
        )
    return build_check(
        "dependency_updates",
        "fail",
        "No Dependabot or Renovate config file was found.",
    )


def aggregate_checks(repos: list[RepoReport]) -> list[Check]:
    rolled: list[Check] = []
    for key in CHECK_ORDER:
        relevant: list[tuple[RepoReport, Check]] = []
        for repo in repos:
            match = next((check for check in repo.checks if check.key == key), None)
            if match is not None:
                relevant.append((repo, match))
        decided = [(repo, check) for repo, check in relevant if check.status in {"pass", "fail"}]
        if not relevant:
            rolled.append(build_check(key, "unknown", "No repository could be checked."))
            continue
        if not decided:
            if any(check.status == "unknown" for _, check in relevant):
                rolled.append(build_check(key, "unknown", "This check could not be read on the scored repositories."))
            else:
                rolled.append(build_check(key, "na", "This check does not apply to the scored repositories."))
            continue
        failed = [repo for repo, check in decided if check.status == "fail"]
        applicable = len(decided)
        if failed:
            names = ", ".join(repo.repo for repo in failed[:8])
            detail = f"Missed by {len(failed)} of {applicable} applicable {_noun(applicable)}: {names}."
            status = "fail"
        else:
            detail = f"Passed on all {applicable} applicable {_noun(applicable)}."
            status = "pass"
        unknowns = sum(1 for _, check in relevant if check.status == "unknown")
        if unknowns:
            detail += f" {unknowns} {_noun(unknowns)} could not be checked."
        rolled.append(build_check(key, status, detail))
    return rolled


def tally(checks: list[Check]) -> tuple[int | None, int, int]:
    decided = [check for check in checks if check.status in {"pass", "fail"}]
    if not decided:
        return None, 0, 0
    passed = sum(1 for check in decided if check.status == "pass")
    score = int(passed * 100 / len(decided) + 0.5)
    return score, passed, len(decided)


def build_check(key: str, status: str, detail: str) -> Check:
    meta = CATALOG[key]
    text = detail if len(detail) <= 700 else detail[:697] + "..."
    return Check(
        key=key,
        title=meta["title"],
        short=meta["short"],
        status=status,
        label=LABELS[status],
        why=meta["why"],
        detail=text,
        fix=meta["fix"] if status == "fail" else None,
    )


def _select_repos(
    client: GitHubClient, owner: str, kind: str
) -> tuple[list[dict[str, Any]], int, int, bool]:
    if kind == "Organization":
        path = f"/orgs/{_seg(owner)}/repos"
        params = {"type": "public", "sort": "pushed", "direction": "desc", "per_page": "100"}
    else:
        path = f"/users/{_seg(owner)}/repos"
        params = {"type": "owner", "sort": "pushed", "direction": "desc", "per_page": "100"}

    selected: list[dict[str, Any]] = []
    forks = 0
    archived = 0
    capped = False
    pages_read = 0
    last_page_full = False
    for page in range(1, MAX_LIST_PAGES + 1):
        if client.rate_limited:
            break
        try:
            response = client.get(path, {**params, "page": str(page)})
        except RateLimited:
            break
        if response.status != 200 or not isinstance(response.data, list):
            break
        batch = [item for item in response.data if isinstance(item, dict)]
        pages_read += 1
        last_page_full = len(batch) == 100
        finished_batch = True
        for index, item in enumerate(batch):
            if item.get("private") or item.get("visibility") not in {None, "public"}:
                continue
            if item.get("fork"):
                forks += 1
                continue
            if item.get("archived"):
                archived += 1
                continue
            selected.append(item)
            if len(selected) >= MAX_REPOS:
                more_in_batch = index < len(batch) - 1
                capped = more_in_batch or last_page_full
                finished_batch = False
                break
        if not finished_batch or not last_page_full:
            break
    if not capped and pages_read == MAX_LIST_PAGES and last_page_full:
        capped = True
    return selected[:MAX_REPOS], forks, archived, capped


def _account_summary(scored: int, forks: int, archived: int, capped: bool) -> str:
    repo_word = _noun(scored)
    text = (
        f"Scored {scored} public {repo_word}, most recently updated first. "
        f"Skipped {_count(forks, 'fork', 'forks')} and "
        f"{_count(archived, 'archived repository', 'archived repositories')} "
        "among the pages that were read."
    )
    if capped:
        text += f" Stopped after {MAX_REPOS} repositories so the scan stays within GitHub's rate limit."
    text += " The score above is the average of those repository scores."
    return text


def _unreadable_repo(owner: str, repo: str, notice: str, html_url: str | None = None) -> RepoReport:
    return RepoReport(
        owner=owner,
        repo=repo,
        html_url=_github_url(owner, repo, html_url),
        default_branch=None,
        archived=False,
        score=None,
        passed=0,
        applicable=0,
        checks=[],
        notice=notice,
    )


def _protected_flag(response: ApiResponse | None) -> bool | None:
    if response is None or response.status != 200 or not isinstance(response.data, dict):
        return None
    value = response.data.get("protected")
    if isinstance(value, bool):
        return value
    return None


def _rule_list(response: ApiResponse | None) -> list[dict[str, Any]] | None:
    if response is None or response.status != 200 or not isinstance(response.data, list):
        return None
    return [item for item in response.data if isinstance(item, dict)]


def _rule_phrases(rules: list[dict[str, Any]]) -> list[str]:
    phrases: list[str] = []
    for rule in rules:
        phrase = RULE_PHRASES.get(str(rule.get("type") or ""))
        if phrase and phrase not in phrases:
            phrases.append(phrase)
    return phrases


def _is_verified(commit: Any) -> bool:
    if not isinstance(commit, dict):
        return False
    inner = commit.get("commit")
    if not isinstance(inner, dict):
        return False
    verification = inner.get("verification")
    return isinstance(verification, dict) and verification.get("verified") is True


def _blob_paths(tree: dict[str, Any]) -> set[str]:
    paths: set[str] = set()
    for item in tree.get("tree") or []:
        if not isinstance(item, dict) or item.get("type") != "blob":
            continue
        path = item.get("path")
        if isinstance(path, str) and not _ignored(path):
            paths.add(path)
    return paths


def _ignored(path: str) -> bool:
    return any(part.lower() in IGNORED_DIRS for part in path.split("/"))


def _visible(paths: set[str]) -> set[str]:
    return {path for path in paths if not _ignored(path)}


def _basenames(paths: set[str]) -> set[str]:
    return {path.rsplit("/", 1)[-1].lower() for path in paths}


def _looks_like_library(paths: set[str]) -> bool:
    root = {path.lower() for path in paths if "/" not in path}
    return bool(root & LIBRARY_MARKERS) and not (root & APP_MARKERS)


def _find_security_md(paths: set[str]) -> str | None:
    matches: list[str] = []
    for path in paths:
        parent, _, name = path.rpartition("/")
        if name.lower() == "security.md" and parent.lower() in {"", ".github", "docs"}:
            matches.append(path)
    matches.sort(key=lambda path: {"": 0, ".github": 1, "docs": 2}.get(path.rpartition("/")[0].lower(), 9))
    return matches[0] if matches else None


def _find_update_config(paths: set[str]) -> str | None:
    by_lower = {path.lower(): path for path in paths}
    for candidate in UPDATE_FILES:
        if candidate in by_lower:
            return by_lower[candidate]
    return None


def _phrase(items: list[str]) -> str:
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} and {items[1]}"
    return ", ".join(items[:-1]) + f", and {items[-1]}"


def _noun(count: int) -> str:
    return "repository" if count == 1 else "repositories"


def _count(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def _average(scores: list[int]) -> int | None:
    if not scores:
        return None
    return int(sum(scores) / len(scores) + 0.5)


def _github_url(owner: str, repo: str | None, provided: Any) -> str:
    fallback = f"https://github.com/{owner}" + (f"/{repo}" if repo else "")
    if isinstance(provided, str) and provided.startswith("https://github.com/"):
        return provided
    return fallback


def _github_message(response: ApiResponse, subject: str) -> str:
    message = ""
    if isinstance(response.data, dict) and response.data.get("message"):
        message = str(response.data["message"])[:240]
    if message:
        return f"GitHub could not load {subject} (HTTP {response.status}): {message}"
    return f"GitHub could not load {subject} (HTTP {response.status})."


def _seg(value: str) -> str:
    return quote(value, safe="")
