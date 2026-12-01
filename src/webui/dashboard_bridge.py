"""CLI bridge for interacting with the WebUI Control AI Dashboard server."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import urlencode

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.orchestra.action_policy import operator_auth_header

JOB_RE = re.compile(r"^[0-9a-zA-Z_-]{8,64}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")
ROLES = ("B", "C", "D")

_CSRF_CACHE: Dict[int, str] = {}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _local_open(req, timeout=10):
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect()).open(req, timeout=timeout)


def fetch_csrf_token(port: int, operator_token: Optional[str] = None) -> str:
    """Fetch CSRF token from /api/health and cache it for the given port."""
    url = f"http://127.0.0.1:{port}/api/health"
    token = operator_token if operator_token is not None else os.environ.get("ORCHESTRA_DASHBOARD_OPERATOR_TOKEN", "")
    req = urllib.request.Request(url, method="GET", headers={"Authorization": operator_auth_header(token)})
    with _local_open(req) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        token = str(data.get("csrf_token", ""))
        _CSRF_CACHE[port] = token
        return token


def request(
    port: int,
    path: str,
    data: Optional[Dict[str, Any]] = None,
    *,
    csrf_token: Optional[str] = None,
    reviewer_token: Optional[str] = None,
    operator_token: Optional[str] = None,
) -> Any:
    if not 1024 <= port <= 65535:
        raise ValueError("Invalid localhost port")
    root = f"http://127.0.0.1:{port}"

    token = operator_token if operator_token is not None else os.environ.get("ORCHESTRA_DASHBOARD_OPERATOR_TOKEN", "")
    headers: Dict[str, str] = {"Authorization": operator_auth_header(token)}
    if data is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
        if csrf_token is not None:
            # Explicitly provided (e.g. bad token for testing) -> do not auto-replace
            headers["X-Orchestra-CSRF"] = csrf_token
        else:
            token = _CSRF_CACHE.get(port)
            if not token:
                token = fetch_csrf_token(port, operator_token)
            headers["X-Orchestra-CSRF"] = token

    if reviewer_token is not None:
        headers["X-Orchestra-Reviewer-Token"] = reviewer_token

    body = json.dumps(data, ensure_ascii=False).encode("utf-8") if data is not None else None
    req = urllib.request.Request(
        root + path,
        headers=headers,
        data=body,
        method="POST" if data is not None else "GET",
    )
    try:
        with _local_open(req) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 403 and data is not None and csrf_token is None:
            # Token might have expired or server restarted; re-fetch once and retry
            try:
                new_token = fetch_csrf_token(port, operator_token)
                headers["X-Orchestra-CSRF"] = new_token
                retry_req = urllib.request.Request(
                    root + path,
                    headers=headers,
                    data=body,
                    method="POST",
                )
                with _local_open(retry_req) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except Exception:
                pass
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise RuntimeError(f"Dashboard HTTP {exc.code}: {detail}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description="WebUI Control AI Dashboard Bridge CLI")
    parser.add_argument("--port", type=int, default=8765, help="Dashboard port (default: 8765)")
    sub = parser.add_subparsers(dest="operation", required=True)

    # fetch
    p_fetch = sub.add_parser("fetch", help="Fetch role prompt for a job")
    p_fetch.add_argument("--job", required=True, help="Job identifier")
    p_fetch.add_argument("--role", default="B", help="Role / context ID (B, C, D)")

    # status
    p_status = sub.add_parser("status", help="Get status of a job")
    p_status.add_argument("--job", required=True, help="Job identifier")

    # submit
    p_sub = sub.add_parser("submit", help="Submit a worker JSON response file")
    p_sub.add_argument("--job", required=True, help="Job identifier")
    p_sub.add_argument("--response-file", type=Path, required=True, help="Path to JSON response file")

    # registry
    p_reg = sub.add_parser("registry", help="Query the shared reference registry")
    p_reg.add_argument("--role", choices=ROLES, default=None, help="Filter by role")
    p_reg.add_argument("--project", default="shared", help="Project scope")
    p_reg.add_argument("--kind", default=None, help="Filter by kind (skill, tool, hook, knowledge)")

    # supervisor-jobs
    p_sup_jobs = sub.add_parser("supervisor-jobs", help="List supervisor jobs from orchestra.db")
    p_sup_jobs.add_argument("--limit", type=int, default=50, help="Maximum jobs to list (1..200)")

    # supervisor-view
    p_sup_view = sub.add_parser("supervisor-view", help="View supervisor job details from orchestra.db")
    p_sup_view.add_argument("--job", required=True, help="Job identifier")

    args = parser.parse_args()

    if args.operation == "supervisor-jobs":
        try:
            res = request(args.port, f"/api/supervisor/jobs?limit={args.limit}")
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        except Exception as exc:
            print(f"SUPERVISOR_JOBS_FAILED: {exc}", file=sys.stderr)
            return 2

    if args.operation == "supervisor-view":
        job_id = args.job
        if not SAFE_ID_RE.fullmatch(job_id):
            print(f"ERROR: Invalid job ID '{job_id}'", file=sys.stderr)
            return 2
        try:
            res = request(args.port, f"/api/supervisor/jobs/{job_id}")
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        except Exception as exc:
            print(f"SUPERVISOR_VIEW_FAILED: {exc}", file=sys.stderr)
            return 2

    if args.operation == "registry":
        params = {}
        if args.project:
            params["project"] = args.project
        if args.role:
            params["role"] = args.role
        if args.kind:
            params["kind"] = args.kind
        query_str = ("?" + urlencode(params)) if params else ""
        try:
            catalog = request(args.port, f"/api/registry{query_str}")
            print(json.dumps(catalog, ensure_ascii=False, indent=2))
            return 0
        except Exception as exc:
            print(f"REGISTRY_READ_FAILED: {exc}", file=sys.stderr)
            return 2

    job_id = args.job
    if not JOB_RE.fullmatch(job_id):
        print(f"ERROR: Invalid job ID '{job_id}'", file=sys.stderr)
        return 2

    try:
        if args.operation == "fetch":
            job = request(args.port, f"/api/jobs/{job_id}")
            prompts = job.get("prompts", {})
            if args.role not in prompts:
                print(f"ERROR: Role '{args.role}' prompt not found in job. Available: {list(prompts.keys())}", file=sys.stderr)
                return 2
            print(prompts[args.role])
            return 0

        if args.operation == "status":
            job = request(args.port, f"/api/jobs/{job_id}")
            print(json.dumps({
                "job_id": job.get("job_id"),
                "case_id": job.get("case_id"),
                "status": job.get("status"),
                "missing": job.get("missing"),
                "slots": job.get("slots"),
            }, ensure_ascii=False, indent=2))
            return 0

        if args.operation == "submit":
            if not args.response_file.is_file():
                print(f"ERROR: Response file not found: {args.response_file}", file=sys.stderr)
                return 2
            data = json.loads(args.response_file.read_text(encoding="utf-8"))
            result = request(args.port, f"/api/jobs/{job_id}/submit", {"response": data})
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0

    except Exception as exc:
        print(f"BRIDGE_OPERATION_FAILED: {exc}", file=sys.stderr)
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
