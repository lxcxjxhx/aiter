# Copyright Advanced Micro Devices, Inc.
# SPDX-License-Identifier: MIT
"""Pin GitHub Action refs in same-repository Dependabot PRs.

Dependabot's `github-actions` updater bumps action tags, but the security
scan requires immutable action refs. This script runs from a trusted
`workflow_run` workflow after a Dependabot PR check completes, verifies that
the PR is a same-repository Dependabot PR, checks out the PR branch without
executing its code, rewrites external `uses:` refs from tags to commit SHAs,
and pushes the branch only when a rewrite was needed.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Iterable
from pathlib import Path

GITHUB_API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
DEPENDABOT_LOGIN = "dependabot[bot]"
COMMIT_MESSAGE = "chore(deps): pin GitHub Actions to resolved commits"

USES_RE = re.compile(
    r"^(?P<indent>\s*(?:-\s*)?uses:\s*)"
    r"(?P<quote>[\"']?)"
    r"(?P<spec>[^\"'\s#]+)"
    r"(?P=quote)"
    r"(?P<suffix>\s*(?:#.*)?)$"
)
FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


def run(cmd: list[str], *, cwd: Path | None = None, capture: bool = False) -> str:
    completed = subprocess.run(
        cmd,
        cwd=cwd,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )
    return completed.stdout if capture else ""


def require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"missing required environment variable: {name}")
    return value


def github_json(path: str) -> dict:
    token = require_env("GH_TOKEN")
    request = urllib.request.Request(
        f"{GITHUB_API}{path}",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"GitHub API request failed for {path}: {exc.code} {body}")


def validate_branch_name(branch: str) -> None:
    if not SAFE_BRANCH_RE.fullmatch(branch):
        raise RuntimeError(f"unsafe branch name: {branch!r}")
    if branch.startswith(("/", "-")) or branch.endswith("/") or ".." in branch:
        raise RuntimeError(f"unsafe branch name: {branch!r}")


def load_dependabot_pr() -> tuple[int, str]:
    repo = require_env("GITHUB_REPOSITORY")
    pr_number_raw = require_env("WORKFLOW_RUN_PR_NUMBER")
    try:
        pr_number = int(pr_number_raw)
    except ValueError as exc:
        raise RuntimeError(f"invalid PR number: {pr_number_raw!r}") from exc

    pr = github_json(f"/repos/{repo}/pulls/{pr_number}")
    author = (pr.get("user") or {}).get("login", "")
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    head_repo = (head.get("repo") or {}).get("full_name", "")
    base_repo = (base.get("repo") or {}).get("full_name", "")
    head_ref = str(head.get("ref") or "")

    if author != DEPENDABOT_LOGIN:
        print(f"Skipping PR #{pr_number}: author is {author!r}, not {DEPENDABOT_LOGIN}")
        sys.exit(0)
    if head_repo != repo or base_repo != repo:
        print(
            f"Skipping PR #{pr_number}: only same-repository Dependabot PRs are supported "
            f"(head={head_repo!r}, base={base_repo!r}, repo={repo!r})"
        )
        sys.exit(0)
    validate_branch_name(head_ref)
    return pr_number, head_ref


def checkout_pr_branch(head_ref: str) -> None:
    run(
        [
            "git",
            "fetch",
            "--no-tags",
            "origin",
            f"+refs/heads/{head_ref}:refs/remotes/origin/{head_ref}",
        ]
    )
    run(
        [
            "git",
            "checkout",
            "-B",
            "dependabot-pin-actions",
            f"refs/remotes/origin/{head_ref}",
        ]
    )


def audited_files(root: Path) -> list[Path]:
    candidates: list[Path] = []
    workflows = root / ".github" / "workflows"
    if workflows.is_dir():
        candidates.extend(workflows.glob("*.yml"))
        candidates.extend(workflows.glob("*.yaml"))

    actions = root / ".github" / "actions"
    if actions.is_dir():
        candidates.extend(actions.glob("**/action.yml"))
        candidates.extend(actions.glob("**/action.yaml"))

    for name in ("action.yml", "action.yaml"):
        path = root / name
        if path.is_file():
            candidates.append(path)
    return sorted(set(candidates))


def is_external_github_action(spec: str) -> bool:
    if spec.startswith(("./", "../", "docker://")):
        return False
    if "@" not in spec or "${{" in spec:
        return False
    action_path, _ref = spec.rsplit("@", 1)
    parts = action_path.split("/")
    if len(parts) < 2:
        return False
    owner, repo = parts[0], parts[1]
    return not (not owner or not repo or owner.startswith(".") or repo.startswith("."))


def resolve_action_ref(spec: str) -> tuple[str, str] | None:
    action_path, ref = spec.rsplit("@", 1)
    if FULL_SHA_RE.fullmatch(ref):
        return None

    parts = action_path.split("/")
    owner, repo = parts[0], parts[1]
    remote = f"https://github.com/{owner}/{repo}.git"
    candidates = [
        f"refs/tags/{ref}^{{}}",
        f"refs/tags/{ref}",
        f"refs/heads/{ref}",
        ref,
    ]
    for candidate in candidates:
        try:
            output = run(["git", "ls-remote", remote, candidate], capture=True)
        except subprocess.CalledProcessError:
            continue
        for line in output.splitlines():
            sha = line.split("\t", 1)[0].strip()
            if FULL_SHA_RE.fullmatch(sha):
                return f"{action_path}@{sha}", ref
    raise RuntimeError(f"could not resolve {spec!r} to a commit SHA")


def rewrite_line(line: str) -> tuple[str, bool]:
    match = USES_RE.match(line.rstrip("\n"))
    if not match:
        return line, False

    spec = match.group("spec")
    if not is_external_github_action(spec):
        return line, False

    resolved = resolve_action_ref(spec)
    if resolved is None:
        return line, False

    pinned_spec, ref = resolved
    quote = match.group("quote")
    replacement = f"{match.group('indent')}{quote}{pinned_spec}{quote} # {ref}\n"
    return replacement, replacement != line


def rewrite_file(path: Path) -> bool:
    original = path.read_text(encoding="utf-8").splitlines(keepends=True)
    changed = False
    rewritten: list[str] = []
    for line in original:
        new_line, line_changed = rewrite_line(line)
        rewritten.append(new_line)
        changed = changed or line_changed
    if changed:
        path.write_text("".join(rewritten), encoding="utf-8")
        print(f"Rewrote action refs in {path}")
    return changed


def rewrite_files(paths: Iterable[Path]) -> bool:
    changed = False
    for path in paths:
        changed = rewrite_file(path) or changed
    return changed


def push_changes(head_ref: str) -> None:
    repo = require_env("GITHUB_REPOSITORY")
    token = require_env("GH_TOKEN")

    status = run(["git", "status", "--porcelain"], capture=True)
    if not status.strip():
        print("No action refs needed pinning.")
        return

    run(["git", "config", "user.name", "aiter-ci[bot]"])
    run(["git", "config", "user.email", "aiter-ci[bot]@users.noreply.github.com"])
    run(["git", "add", "-u"])
    staged = run(["git", "diff", "--cached", "--name-only"], capture=True)
    if not staged.strip():
        print("No audited files changed after rewrite.")
        return

    run(["git", "commit", "-m", COMMIT_MESSAGE])
    remote = f"https://x-access-token:{token}@github.com/{repo}.git"
    run(["git", "push", remote, f"HEAD:refs/heads/{head_ref}"])
    print(f"Pushed pinned action refs to {head_ref}.")


def main() -> int:
    pr_number, head_ref = load_dependabot_pr()
    print(f"Processing Dependabot PR #{pr_number} on branch {head_ref}")
    checkout_pr_branch(head_ref)
    rewrite_files(audited_files(Path.cwd()))
    push_changes(head_ref)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)
