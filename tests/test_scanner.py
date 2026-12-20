"""Parser, scoring, and page tests. GitHub is not called."""

from __future__ import annotations

import unittest
from unittest.mock import Mock, patch

from app import app
from scanner.github import (
    ApiResponse,
    AuthError,
    GitHubClient,
    NotFoundError,
    RateLimited,
    clear_cache,
)
from scanner.parse import parse_target
from scanner.score import judge_lockfile, judge_security_md, score_account, score_repository, tally


class ParseTests(unittest.TestCase):
    def test_accepts_common_shapes(self):
        cases = {
            "pallets": ("pallets", None),
            "pallets/flask": ("pallets", "flask"),
            "https://github.com/pallets/flask/": ("pallets", "flask"),
            "https://github.com/pallets/flask.git": ("pallets", "flask"),
            "https://github.com/pallets/flask/tree/main/src": ("pallets", "flask"),
            "https://github.com/pallets/flask?tab=security": ("pallets", "flask"),
            "git@github.com:pallets/flask.git": ("pallets", "flask"),
            "https://github.com/orgs/pallets/repositories": ("pallets", None),
            "www.github.com/Pallets": ("Pallets", None),
        }
        for raw, expected in cases.items():
            target = parse_target(raw)
            self.assertEqual((target.owner, target.repo), expected, raw)

    def test_rejects_other_hosts_and_blank_input(self):
        with self.assertRaises(ValueError):
            parse_target("   ")
        with self.assertRaises(ValueError):
            parse_target("https://gitlab.com/pallets/flask")
        with self.assertRaises(ValueError):
            parse_target("pallets flask")
        with self.assertRaises(ValueError):
            parse_target("https://user:token@github.com/pallets/flask")


class FakeClient:
    def __init__(self, routes):
        self.routes = routes
        self.rate_limited = False
        self.reset_at = None
        self.remaining = 40
        self.limit = 60
        self.authenticated = False
        self.calls = []

    def get(self, path, params=None):
        self.calls.append(path)
        handler = self.routes.get(path)
        if handler is None:
            return ApiResponse(404, {"message": "Not Found"})
        if callable(handler):
            return handler(params)
        return handler


def _commits(verified, total):
    return [
        {"commit": {"verification": {"verified": index < verified, "reason": "valid" if index < verified else "unsigned"}}}
        for index in range(total)
    ]


def _tree(paths, truncated=False):
    return ApiResponse(200, {"truncated": truncated, "tree": [{"path": path, "type": "blob"} for path in paths]})


HEALTHY_PATHS = [
    "package.json",
    "package-lock.json",
    "SECURITY.md",
    ".github/dependabot.yml",
    "README.md",
]


def _repo_body(owner, repo, **extra):
    body = {
        "name": repo,
        "full_name": f"{owner}/{repo}",
        "private": False,
        "fork": False,
        "archived": False,
        "visibility": "public",
        "default_branch": "main",
        "html_url": f"https://github.com/{owner}/{repo}",
    }
    body.update(extra)
    return body


def _healthy(owner="acme", repo="demo", verified=8):
    base = f"/repos/{owner}/{repo}"
    return {
        base: ApiResponse(200, _repo_body(owner, repo)),
        f"{base}/branches/main": ApiResponse(200, {"name": "main", "protected": True}),
        f"{base}/commits": ApiResponse(200, _commits(verified, 10)),
        f"{base}/git/trees/main": _tree(HEALTHY_PATHS),
    }


class ScoreTests(unittest.TestCase):
    def test_healthy_repo_scores_100_and_skips_rules_when_protected(self):
        client = FakeClient(_healthy())
        report = score_repository(client, "acme", "demo")
        self.assertEqual(report.score, 100)
        self.assertEqual(report.passed, 5)
        self.assertTrue(all(check.status == "pass" for check in report.checks))
        self.assertFalse(any("/rules/" in path for path in client.calls))
        self.assertIsNone(report.checks[0].fix)
        signed = next(check for check in report.checks if check.key == "signed_commits")
        self.assertIn("8 of 10", signed.detail)

    def test_each_failure_includes_a_fix_and_drops_the_score(self):
        owner, repo = "acme", "demo"
        base = f"/repos/{owner}/{repo}"
        routes = _healthy(owner, repo, verified=5)
        routes[f"{base}/branches/main"] = ApiResponse(200, {"name": "main", "protected": False})
        routes[f"{base}/rules/branches/main"] = ApiResponse(200, [])
        routes[f"{base}/git/trees/main"] = _tree(["package.json", "README.md"])
        report = score_repository(FakeClient(routes), owner, repo)
        self.assertEqual(report.score, 0)
        for check in report.checks:
            self.assertEqual(check.status, "fail")
            self.assertTrue(check.fix)

    def test_rulesets_count_as_protection_when_the_flag_is_off(self):
        owner, repo = "acme", "demo"
        base = f"/repos/{owner}/{repo}"
        routes = _healthy(owner, repo)
        routes[f"{base}/branches/main"] = ApiResponse(200, {"name": "main", "protected": False})
        routes[f"{base}/rules/branches/main"] = ApiResponse(
            200, [{"type": "pull_request"}, {"type": "non_fast_forward"}]
        )
        report = score_repository(FakeClient(routes), owner, repo)
        protection = report.checks[0]
        self.assertEqual(protection.status, "pass")
        self.assertIn("required pull requests", protection.detail)

    def test_hidden_rules_are_unknown_rather_than_a_failure(self):
        owner, repo = "acme", "demo"
        base = f"/repos/{owner}/{repo}"
        routes = _healthy(owner, repo)
        routes[f"{base}/branches/main"] = ApiResponse(200, {"name": "main", "protected": False})
        routes[f"{base}/rules/branches/main"] = ApiResponse(403, {"message": "Resource not accessible"})
        report = score_repository(FakeClient(routes), owner, repo)
        self.assertEqual(report.checks[0].status, "unknown")
        self.assertEqual(report.score, 100)
        self.assertEqual(report.applicable, 4)

    def test_signed_commit_threshold_is_more_than_half(self):
        self.assertEqual(_status_for_commits(6, 10), "pass")
        self.assertEqual(_status_for_commits(5, 10), "fail")
        self.assertEqual(_status_for_commits(1, 1), "pass")

    def test_lockfile_and_security_locations(self):
        self.assertEqual(judge_lockfile(set(), False).status, "na")
        nested = judge_lockfile({"api/package.json", "api/pnpm-lock.yaml", "docs/SECURITY.md"}, False)
        self.assertEqual(nested.status, "pass")
        vendored = judge_lockfile({"node_modules/left-pad/package.json"}, False)
        self.assertEqual(vendored.status, "na")
        missing = judge_lockfile({"pyproject.toml", "examples/requirements.txt"}, False)
        self.assertEqual(missing.status, "fail")
        self.assertIn("poetry.lock", missing.detail)
        self.assertEqual(judge_security_md({"docs/security.md"}, False).status, "pass")
        self.assertEqual(judge_security_md({"src/SECURITY.md"}, False).status, "fail")
        self.assertEqual(judge_security_md(set(), True).status, "unknown")

    def test_not_applicable_checks_are_left_out_of_the_score(self):
        owner, repo = "acme", "docs"
        base = f"/repos/{owner}/{repo}"
        routes = _healthy(owner, repo)
        routes[base] = ApiResponse(200, _repo_body(owner, repo))
        routes[f"{base}/git/trees/main"] = _tree(["README.md", "SECURITY.md", ".github/dependabot.yml"])
        report = score_repository(FakeClient(routes), owner, repo)
        lock = next(check for check in report.checks if check.key == "lockfile")
        self.assertEqual(lock.status, "na")
        self.assertEqual(report.score, 100)
        self.assertEqual(report.applicable, 4)

    def test_private_repository_is_rejected(self):
        routes = _healthy()
        routes["/repos/acme/demo"] = ApiResponse(200, _repo_body("acme", "demo", private=True))
        with self.assertRaises(NotFoundError):
            score_repository(FakeClient(routes), "acme", "demo")

    def test_account_averages_repo_scores_and_caps_the_list(self):
        routes = {
            "/users/acme": ApiResponse(
                200, {"login": "acme", "type": "Organization", "html_url": "https://github.com/acme"}
            )
        }
        listed = [
            _repo_body("acme", "forked", fork=True),
            _repo_body("acme", "old", archived=True),
        ]
        for index in range(9):
            name = f"repo{index}"
            listed.append(_repo_body("acme", name))
            routes.update(_healthy("acme", name, verified=10 if index == 0 else 0))
            if index:
                base = f"/repos/acme/{name}"
                routes[f"{base}/branches/main"] = ApiResponse(200, {"protected": False})
                routes[f"{base}/rules/branches/main"] = ApiResponse(200, [])
                routes[f"{base}/git/trees/main"] = _tree(["README.md"])
        routes["/orgs/acme/repos"] = ApiResponse(200, listed)

        report = score_account(FakeClient(routes), "acme")
        self.assertEqual(len(report.repos), 8)
        self.assertIn("Stopped after 8", report.summary)
        self.assertIn("1 fork", report.summary)
        self.assertEqual(report.repos[0].score, 100)
        self.assertEqual(report.repos[1].score, 0)
        self.assertEqual(report.score, 13)
        protection = next(check for check in report.checks if check.key == "branch_protection")
        self.assertEqual(protection.status, "fail")
        self.assertIn("repo1", protection.detail)
        self.assertTrue(protection.fix)

    def test_tally_rounds_half_up(self):
        from scanner.score import build_check

        checks = [
            build_check("branch_protection", "pass", "ok"),
            build_check("signed_commits", "fail", "no"),
            build_check("lockfile", "na", "n/a"),
        ]
        self.assertEqual(tally(checks), (50, 1, 2))


def _status_for_commits(verified, total):
    owner, repo = "acme", "demo"
    base = f"/repos/{owner}/{repo}"
    routes = _healthy(owner, repo, verified=verified)
    routes[f"{base}/commits"] = ApiResponse(200, _commits(verified, total))
    report = score_repository(FakeClient(routes), owner, repo)
    return next(check.status for check in report.checks if check.key == "signed_commits")


class GitHubClientTests(unittest.TestCase):
    def setUp(self):
        clear_cache()

    def tearDown(self):
        clear_cache()

    def test_rate_limit_and_cache(self):
        limited = Mock(status_code=403)
        limited.headers = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1893456000", "X-RateLimit-Limit": "60"}
        limited.json.return_value = {"message": "API rate limit exceeded"}
        limited.content = b"{}"
        with patch("scanner.github.requests.get", return_value=limited):
            client = GitHubClient(token=None)
            with self.assertRaises(RateLimited):
                client.get("/users/octocat")

        ok = Mock(status_code=200)
        ok.headers = {"X-RateLimit-Remaining": "59", "X-RateLimit-Limit": "60", "X-RateLimit-Reset": "1893456000"}
        ok.json.return_value = {"login": "octocat"}
        ok.content = b"{}"
        with patch("scanner.github.requests.get", return_value=ok) as get:
            client = GitHubClient(token="ghp_example")
            first = client.get("/users/octocat")
            second = client.get("/users/octocat")
            self.assertEqual(first.data["login"], "octocat")
            self.assertEqual(second.status, 200)
            self.assertEqual(get.call_count, 1)
            self.assertTrue(client.authenticated)
            self.assertEqual(get.call_args.kwargs["headers"]["Authorization"], "Bearer ghp_example")

    def test_rejected_token(self):
        denied = Mock(status_code=401)
        denied.headers = {}
        denied.json.return_value = {"message": "Bad credentials"}
        denied.content = b"{}"
        with patch("scanner.github.requests.get", return_value=denied):
            with self.assertRaises(AuthError):
                GitHubClient(token="nope").get("/user")


class PageTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_home_and_validation(self):
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn(b"Branch protection", home.data)
        self.assertIn("default-src 'self'", home.headers["Content-Security-Policy"])
        bad = self.client.post("/scan", data={"target": "https://gitlab.com/acme/demo"})
        self.assertEqual(bad.status_code, 400)
        self.assertIn(b"Only github.com", bad.data)
        redirected = self.client.post("/scan", data={"target": "https://github.com/acme/demo/tree/main"})
        self.assertEqual(redirected.status_code, 302)
        self.assertTrue(redirected.headers["Location"].endswith("/r/acme/demo"))

    def test_results_page_renders_failures(self):
        report = score_repository(FakeClient(_failing_routes()), "acme", "demo")
        with patch("app.score_repository", return_value=report):
            page = self.client.get("/r/acme/demo")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"out of 100", page.data)
        self.assertIn(b"How to fix.", page.data)
        self.assertIn(b"Shareable results", page.data)
        self.assertNotIn(b"ghp_", page.data)

    def test_missing_repo_page(self):
        with patch("app.score_repository", side_effect=NotFoundError("No public GitHub repository was found at that URL.")):
            page = self.client.get("/r/acme/missing")
        self.assertEqual(page.status_code, 404)
        self.assertIn(b"No public GitHub repository", page.data)


def _failing_routes():
    owner, repo = "acme", "demo"
    base = f"/repos/{owner}/{repo}"
    routes = _healthy(owner, repo, verified=1)
    routes[f"{base}/branches/main"] = ApiResponse(200, {"protected": False})
    routes[f"{base}/rules/branches/main"] = ApiResponse(200, [])
    routes[f"{base}/git/trees/main"] = _tree(["package.json"])
    return routes


if __name__ == "__main__":
    unittest.main()
