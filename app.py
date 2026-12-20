"""A small web app that scores public GitHub repositories."""

from __future__ import annotations

import os

from flask import Flask, abort, redirect, render_template, request, url_for

from scanner.github import (
    AuthError,
    CanonicalName,
    GitHubClient,
    GitHubError,
    NotFoundError,
    RateLimited,
    load_dotenv,
    token_from_env,
)
from scanner.parse import parse_target
from scanner.score import score_account, score_repository

load_dotenv()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024


@app.get("/")
def home():
    return render_template("index.html", error=None, target="", using_token=bool(token_from_env()))


@app.post("/scan")
def scan():
    raw = request.form.get("target", "")
    try:
        target = parse_target(raw)
    except ValueError as exc:
        return render_template("index.html", error=str(exc), target=raw, using_token=bool(token_from_env())), 400
    if target.repo:
        return redirect(url_for("result", owner=target.owner, repo=target.repo))
    return redirect(url_for("result", owner=target.owner))


@app.get("/r/<owner>")
@app.get("/r/<owner>/<repo>")
def result(owner: str, repo: str | None = None):
    try:
        parsed = parse_target(f"{owner}/{repo}" if repo else owner)
    except ValueError:
        abort(404)
    if parsed.repo != repo or parsed.owner != owner:
        abort(404)

    client = GitHubClient(token_from_env())
    try:
        report = score_repository(client, owner, repo) if repo else score_account(client, owner)
    except CanonicalName as exc:
        if exc.repo:
            return redirect(url_for("result", owner=exc.owner, repo=exc.repo))
        return redirect(url_for("result", owner=exc.owner))
    except NotFoundError as exc:
        return render_template("error.html", title="Not found", message=exc.message), 404
    except AuthError as exc:
        return render_template("error.html", title="Token rejected", message=str(exc)), 401
    except RateLimited as exc:
        return render_template("error.html", title="Rate limit", message=str(exc)), 429
    except GitHubError as exc:
        return render_template("error.html", title="GitHub unavailable", message=str(exc)), 502

    return render_template(
        "results.html",
        report=report,
        rate=_rate_view(client),
        share_url=request.base_url,
    )


@app.errorhandler(404)
def page_missing(_exc):
    return render_template("error.html", title="Page not found", message="That page does not exist."), 404


@app.after_request
def secure_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; base-uri 'none'; form-action 'self'"
    )
    return response


def _rate_view(client: GitHubClient) -> dict[str, object]:
    return {
        "authenticated": client.authenticated,
        "remaining": client.remaining,
        "limit": client.limit,
        "token_configured": bool(token_from_env()),
    }


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port)
