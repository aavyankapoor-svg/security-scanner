"""Turn a GitHub URL or owner/repo string into an owner and optional repo."""

from __future__ import annotations

import re
from dataclasses import dataclass

OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


@dataclass(frozen=True)
class Target:
    owner: str
    repo: str | None = None


def parse_target(raw: str) -> Target:
    text = (raw or "").strip()
    if not text:
        raise ValueError("Enter a GitHub organization, user, or repository.")
    if len(text) > 500:
        raise ValueError("That input is too long.")
    if any(char.isspace() for char in text):
        raise ValueError("Enter one GitHub URL or owner/repo, without spaces.")

    path = _path_from_input(text)
    path = path.strip("/")
    if path.lower().endswith(".git"):
        path = path[:-4].strip("/")

    parts = [part for part in path.split("/") if part]
    if parts and parts[0].lower() in {"orgs", "users"} and len(parts) >= 2:
        parts = [parts[1]]
    if not parts:
        raise ValueError("That does not look like a GitHub organization or repository.")

    owner = parts[0]
    repo = parts[1] if len(parts) > 1 else None
    if not OWNER_RE.match(owner) or (repo is not None and not _valid_repo(repo)):
        raise ValueError("That does not look like a GitHub organization or repository.")
    return Target(owner=owner, repo=repo)


def _path_from_input(text: str) -> str:
    lowered = text.lower()
    if lowered.startswith("git@github.com:"):
        return text.split(":", 1)[1]
    if lowered.startswith("git@"):
        raise ValueError("Only github.com links work here.")

    if "://" in text:
        scheme, rest = text.split("://", 1)
        if scheme.lower() not in {"http", "https"}:
            raise ValueError("Only github.com links work here.")
        text = rest

    text = text.split("?", 1)[0].split("#", 1)[0]
    host = text.split("/", 1)[0]
    if "@" in host:
        raise ValueError("Only github.com links work here.")

    host_lower = host.lower()
    if host_lower in {"github.com", "www.github.com"}:
        return text.split("/", 1)[1] if "/" in text else ""
    if "." in host:
        raise ValueError("Only github.com links work here.")
    return text


def _valid_repo(repo: str) -> bool:
    return repo not in {".", ".."} and bool(REPO_RE.match(repo))
