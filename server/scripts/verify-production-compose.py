#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import http.client
import json
import os
import re
import runpy
import stat
from pathlib import Path

SHA = r"[0-9a-f]{40}"
HEADER_RE = re.compile(rf"^# GENERATED exact-SHA AI-Board-VPN production compose: ({SHA})$", re.M)
BROKER_RE = re.compile(rf"(?m)^\s*ROUTER_VPN_GITHUB_SHA:\s*({SHA})\s*$")
IMAGE_RE = re.compile(rf"ghcr\.io/eabusham2/router-vpn-(init|agent|wireguard|awg2|rosenpass|naive|ss-v2ray|aux|updater):({SHA})")
EXPECTED = {
    "init": 8,
    "agent": 1,
    "wireguard": 1,
    "awg2": 1,
    "rosenpass": 2,
    "naive": 2,
    "ss-v2ray": 2,
    "aux": 2,
    "updater": 1,
}

MAX_COMPOSE_BYTES = 4 << 20
REPOSITORY = "Eabusham2/AI-Board-VPN"


def _read_compose(path: Path) -> str:
    before = path.lstat()
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        fail("production release compose is redirected or not a regular file")
    if before.st_size <= 0 or before.st_size > MAX_COMPOSE_BYTES:
        fail("production release compose size is invalid")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        current = path.lstat()
        if (
            stat.S_ISLNK(current.st_mode)
            or not stat.S_ISREG(current.st_mode)
            or not os.path.samestat(before, opened)
            or not os.path.samestat(opened, current)
        ):
            fail("production release compose changed identity during open")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_COMPOSE_BYTES + 1)
    finally:
        os.close(fd)
    if not raw or len(raw) > MAX_COMPOSE_BYTES:
        fail("production release compose size is invalid")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SystemExit("production release compose is not UTF-8") from exc


def fail(message: str) -> "NoReturn":
    raise SystemExit(message)


def verify(path: Path, approved_copy: Path | None = None) -> str:
    text = _read_compose(path)
    if re.search(r"(?m)^\s*build:\s*$", text):
        fail("production release compose contains build:")
    if re.search(r"(?m)^\s*context:\s*https?://", text):
        fail("production release compose contains a remote Git build context")
    if re.search(r"ghcr\.io/eabusham2/router-vpn-[^\s:]+:(?:latest|main|arm64-main)\b", text):
        fail("production release compose contains a moving AI-Board-VPN image tag")
    if "/var/run/docker.sock" in text:
        fail("production release compose must not grant Docker socket access")

    header = HEADER_RE.search(text)
    if not header:
        fail("not a generated exact-SHA AI-Board-VPN production compose")
    target = header.group(1)

    counts = {name: 0 for name in EXPECTED}
    shas: set[str] = set()
    for name, sha in IMAGE_RE.findall(text):
        counts[name] += 1
        shas.add(sha)
    if counts != EXPECTED:
        fail(f"unexpected AI-Board-VPN custom-image reference counts: {counts}")
    if shas != {target}:
        fail(f"AI-Board-VPN custom image SHAs do not equal generated release SHA {target}: {sorted(shas)}")

    brokers = BROKER_RE.findall(text)
    if brokers != [target]:
        fail(f"ROUTER_VPN_GITHUB_SHA does not equal generated release SHA {target}")
    if "ROUTER_VPN_UPDATE_LISTEN: 127.0.0.1:8793" not in text:
        fail("update controller is not pinned to loopback")
    if approved_copy:
        approved_compose(text, target)
        fd = os.open(approved_copy, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(text.encode("utf-8"))
    return target


def github_metadata(path: str) -> dict:
    # All inputs are local constants or verified SHAs/integers. Credentials
    # are confined to the GitHub API connection and redirects are rejected.
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "router-vpn-terminal",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = "Bearer " + token
    connection = http.client.HTTPSConnection("api.github.com", timeout=15)
    try:
        connection.request("GET", f"/repos/{REPOSITORY}/{path}", headers=headers)
        response = connection.getresponse()
        if response.status != 200:
            fail(f"GitHub could not verify the release (HTTP {response.status})")
        body = response.read(MAX_COMPOSE_BYTES + 1)
        if len(body) > MAX_COMPOSE_BYTES:
            fail("GitHub release verification metadata exceeds the size limit")
        result = json.loads(body)
        if not isinstance(result, dict):
            fail("GitHub returned invalid release verification metadata")
        return result
    except (OSError, http.client.HTTPException, ValueError) as error:
        fail(f"Cannot verify the production release with GitHub: {error}")
    finally:
        connection.close()


def successful_workflow(workflow: str, target: str) -> dict:
    path = f"actions/workflows/{workflow}/runs?branch=main&head_sha={target}&per_page=50"
    candidates = [
        run for run in github_metadata(path)["workflow_runs"]
        if run.get("head_sha") == target and run.get("head_branch") == "main"
        and run.get("path") == ".github/workflows/" + workflow
        and (run.get("head_repository") or {}).get("full_name") == REPOSITORY
        and run.get("conclusion") not in ("cancelled", "skipped")
    ]
    run = max(candidates, key=lambda item: item["id"], default={})
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        fail(f"{target} has no settled successful {workflow} run on main")
    return run


def approved_compose(text: str, target: str) -> None:
    successful_workflow("ci.yml", target)
    run = successful_workflow("release.yml", target)
    run_id, attempt = run["id"], run["run_attempt"]
    if (run.get("event") != "workflow_dispatch" or type(run_id) is not int or run_id < 1
            or type(attempt) is not int or attempt < 1):
        fail("Invalid production release workflow attempt")
    jobs = github_metadata(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    rows = jobs["jobs"]
    approvals = [job for job in rows if job.get("name") == "Approve production deployment"]
    if len(rows) != jobs.get("total_count") or len(approvals) != 1:
        fail(f"Missing or ambiguous production approval for {target}")
    approval = approvals[0]
    if (approval.get("head_sha") != target or approval.get("run_id") != run_id
            or approval.get("run_attempt") != attempt or approval.get("status") != "completed" or approval.get("conclusion") != "success"):
        fail(f"Production deployment has not been approved for {target}")

    # Recreate the canonical file from the same public commit the approval
    # names, independent of a local checksum supplied beside the Compose file.
    template = github_metadata(f"contents/server/portainer-current.yaml?ref={target}")
    if template.get("type") != "file" or template.get("encoding") != "base64":
        fail("Missing exact-source production Compose template")
    original = base64.b64decode("".join(template["content"].split()), validate=True).decode("utf-8")
    materializer = Path(__file__).resolve().parents[2] / "deploy" / "materialize-production-compose.py"
    expected = runpy.run_path(str(materializer))["materialize"](original, target)
    if text != expected:
        fail("Compose differs from the generated production file for this commit")
    head = github_metadata("git/ref/heads/main").get("object") or {}
    if head.get("type") != "commit" or head.get("sha") != target:
        fail("The production Compose commit is no longer the current main commit")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify one generated exact-SHA AI-Board-VPN production compose.")
    parser.add_argument("compose")
    parser.add_argument("--approved-copy", type=Path, metavar="PATH",
                        help="verify GitHub production approval and write the exact checked bytes to a new private deployment copy")
    args = parser.parse_args()
    path = Path(args.compose)
    if not path.is_file():
        fail(f"production release compose not found: {path}")
    print(verify(path, args.approved_copy))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
