# Security score

A small Flask app that scores a public GitHub organization, user, or repository out of 100. It uses the public GitHub API only. It does not clone code, open pull requests, or scan for vulnerabilities inside dependencies.

Paste a GitHub URL (or `owner` / `owner/repo`). The result is a normal page, so the link in the address bar is the shareable result.

## Checks

Each check is pass, fail, not applicable, or unknown. The score is the percent of applicable checks that passed, rounded to the nearest whole number. Unknown and not-applicable checks are left out, so a docs-only repo is not punished for having nothing to pin.

| Check | Passes when | Why it matters |
| --- | --- | --- |
| Branch protection | The default branch is protected, or GitHub reports rules on that branch | Direct pushes to the default branch skip review |
| Signed commits | More than half of the last 10 commits are verified | A signature ties a commit to a key the author controls |
| Lockfile | Each dependency ecosystem in the tree has a lockfile | Installs stay repeatable, and updates cannot arrive silently |
| SECURITY.md | `SECURITY.md` is in the root, `.github/`, or `docs/` | Researchers get a private way to report a vulnerability |
| Dependency updates | A Dependabot or Renovate config file is present | New versions become pull requests instead of sitting unnoticed |

Failing checks include a short fix. For an organization or user, the headline number is the average of up to 8 repository scores (most recently updated public repos). Forks and archived repos are skipped. A rollup line fails when any scored repo fails that check.

Lockfiles this looks for include `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `Cargo.lock`, and `go.sum`, plus the same idea for PHP, Ruby, Dart, Elixir, Gradle, and Nix. `SECURITY.md` outside the root, `.github/`, and `docs/` does not count, because GitHub does not treat that file as the security policy.

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
flask --app app run --host 127.0.0.1 --port 5000
```

Open [http://127.0.0.1:5000](http://127.0.0.1:5000).

### Optional token

Unauthenticated requests share a budget of 60 per hour. One repository is a handful of requests. One organization is about 30, because each repo needs its branch, recent commits, rules (only when the branch is not already protected), and file tree.

A classic personal access token with **no scopes** can read public repositories and raises that limit. Put it in the environment, or in a `.env` file (see `.env.example`). The app sends the token only to `api.github.com`. It is not written into the shareable URL.

```bash
export GITHUB_TOKEN=github_pat_or_ghp_token
flask --app app run --host 127.0.0.1 --port 5000
```

`GH_TOKEN` works too. Restart the app after changing it.

## Rate limits and missing data

GitHub responses are cached in memory for 10 minutes, so refreshing a shared link does not repeat the scan immediately.

If the hourly budget runs out mid-scan, finished checks stay on the page, the rest are marked Unknown, and the score ignores them. The page says when to retry. A full outage or a rejected token is its own error page instead of a fake score.

A branch that is not classically protected, whose rulesets GitHub will not show without permission, is Unknown rather than Fail.

## Tests

```bash
python -m unittest discover -s tests
```

## Limits

This is a habit check on public metadata. It does not tell you whether the branch rules are strict, whether commits were signed by a trusted key, or whether a lockfile is current. Dependabot alerts without a config file do not pass. Maven projects are not judged, because they have no single lockfile convention. Private repositories are refused even if a token could see them, so a shared results page cannot list them.
