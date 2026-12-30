"""Regression and adversarial tests for Phase 2 Authenticated Real-Time Wakeup & Poller Fallback.

Covers all Phase 2 acceptance criteria in `docs/architecture/A2A_COORDINATOR_CONTRACT.md`
(Section 9 & Section 12):
- Dedicated isolated relay profile boundary & HTTPS target origin allowlist
- Authenticated CDP Extension Relay preflight & minimal secret-free signed wakeup hints
- Process-isolated receiver-side ledger revalidation (`WakeupReceiver` -> `AgentIPCClient`
  -> separate OS process `A2AControlPlaneServer`) with zero object/key reachability
- Duplicate, delayed/expired, tampered/forged, replayed, wrong-target, wrong-session,
  revoked-session, and stale-SHA rejection
- Project Owner stop controls (task-level & global)
- Fail-closed unavailable/unauthenticated relay + idempotent `GitHubPollerFallback`
"""
from __future__ import annotations

from datetime import datetime, timezone
import gc
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.request
import uuid

from a2a_coordinator import (
    A2AControlPlane,
    A2AControlPlaneServer,
    A2ACoordinator,
    AgentIPCClient,
    CONTRACT_VERSION,
    CoordinatorError,
    OwnerAuthenticator,
    OwnerAuthorityIssuer,
    TransportAuthenticator,
    TransportIdentityIssuer,
)
from a2a_wakeup_bridge import (
    AuthenticatedRelayWakeupAdapter,
    GitHubPollerFallback,
    WakeupError,
    WakeupLedger,
    WakeupReceiver,
    _sign_wakeup_hint,
    validate_dedicated_relay_profile,
    validate_target_origin,
)
from task_store import TaskStore

REPO = "MapManZ/WebUI_Control_AI"
SHA_1 = "a" * 40
SHA_2 = "b" * 40
DOC_BINDING = "f" * 48
ALICE_SECRET = "alice_owner_secret_0123456789abcdef"
WORKER_TOKEN = "relay_worker_token_0123456789abcdef012345"
WAKEUP_KEY = "W" * 44
OWNER_KEY = "O" * 44
TRANSPORT_KEY = "T" * 44


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


class _MockAuthenticatedRelay:
    """Loopback HTTP server mirroring `cdp_extension_relay.cjs` auth & status endpoints."""

    def __init__(self, *, worker_token: str = WORKER_TOKEN):
        self.worker_token = worker_token
        self.authentication_required = True
        self.extension_connected = True
        self.tabs: list[dict] = [{"id": "101", "title": "ChatGPT", "url": "https://chatgpt.com/c/demo"}]
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send(self, code: int, obj) -> None:
                data = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/json/version":
                    self._send(
                        200,
                        {
                            "Browser": "WebUI-Control-AI/Extension-Relay-1.0",
                            "authentication_required": outer.authentication_required,
                            "extension_connected": outer.extension_connected,
                        },
                    )
                    return
                if self.headers.get("X-Orchestra-Worker-Token") != outer.worker_token:
                    self._send(403, {"error": "Forbidden"})
                    return
                if self.path == "/json/list":
                    self._send(200, outer.tabs if outer.extension_connected else [])
                    return
                self._send(404, {"error": "not_found"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.httpd.server_port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=2)


class A2AWakeupBridgePhase2Tests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="test-a2a-p2-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.profile_root = self.root / "relay_profiles"
        self.dedicated_profile = self.profile_root / "dedicated_webui_relay"
        self.dedicated_profile.mkdir(parents=True, exist_ok=True)
        self.relay = _MockAuthenticatedRelay()
        self.relay.start()
        self.addCleanup(self.relay.stop)

    def _spawn_isolated_control_plane(self, db_path: Path, endpoint_map: dict[str, str]):
        server_script = Path(__file__).resolve().with_name("a2a_coordinator.py")
        proc = subprocess.Popen(
            [sys.executable, str(server_script), "--serve-ipc"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        bootstrap = {
            "db_path": str(db_path),
            "owner_secret_hashes": {
                "owner.alice": hashlib.sha256(ALICE_SECRET.encode("utf-8")).hexdigest()
            },
            "endpoint_to_agent_id": endpoint_map,
            "wakeup_signing_key": WAKEUP_KEY,
        }
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(json.dumps(bootstrap) + "\n")
        proc.stdin.flush()
        ready_line = proc.stdout.readline()
        self.assertTrue(ready_line.strip(), "Isolated control-plane server failed to start")
        base_url = json.loads(ready_line)["base_url"]

        def _cleanup():
            if proc.stdin:
                try:
                    proc.stdin.close()
                except OSError:
                    pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=5)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        self.addCleanup(_cleanup)
        return base_url

    @staticmethod
    def _owner_post(base_url: str, route: str, body: dict) -> dict:
        req = urllib.request.Request(
            f"{base_url}{route}",
            data=json.dumps(body).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-A2A-Owner-Secret": ALICE_SECRET},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def _setup_ipc_env(self):
        db_path = self.root / f"p2_{uuid.uuid4().hex[:8]}.sqlite3"
        store = TaskStore(db_path)
        enr1 = store.create_pair_enrollment(
            "ep.agy", "local:ep.agy", "ep.webui", "oauth:webui|gatekeeper", session_ttl_seconds=3600
        )
        ca1 = store.confirm_pair_enrollment("ep.agy", "local:ep.agy", enr1["enrollment_id"], enr1["challenge_a"])
        cb1 = store.confirm_pair_enrollment(
            "ep.webui", "oauth:webui|gatekeeper", enr1["enrollment_id"], enr1["challenge_b"]
        )
        base_url = self._spawn_isolated_control_plane(db_path, {"ep.agy": "agy", "ep.webui": "webui"})
        self._owner_post(
            base_url,
            "/a2a/owner/register_agent",
            {"agent_id": "agy", "display_name": "AGY", "transport_ids": ["github"], "capabilities": ["implement"]},
        )
        self._owner_post(
            base_url,
            "/a2a/owner/register_agent",
            {
                "agent_id": "webui",
                "display_name": "WebUI",
                "transport_ids": ["github", "authenticated_cdp_relay"],
                "capabilities": ["review"],
            },
        )
        coord = A2ACoordinator(store, owner_signing_key=OWNER_KEY, transport_signing_key=TRANSPORT_KEY)
        task = coord.create_task(
            task_id="T-P2-1", repo=REPO, owner_agent_id="agy", assignee_agent_id="webui", pr_number=28, exact_sha=SHA_1
        )
        agy_ipc = AgentIPCClient(
            base_url=base_url,
            endpoint="ep.agy",
            principal="local:ep.agy",
            session_id=enr1["session_id"],
            session_binding=ca1["session_binding"],
            transport_id="github",
        )
        webui_ipc = AgentIPCClient(
            base_url=base_url,
            endpoint="ep.webui",
            principal="oauth:webui|gatekeeper",
            session_id=enr1["session_id"],
            session_binding=cb1["session_binding"],
            transport_id="authenticated_cdp_relay",
        )
        now = datetime.now(tz=timezone.utc).timestamp()
        msg_id = str(uuid.uuid4())
        env = {
            "schema_version": CONTRACT_VERSION,
            "message_id": msg_id,
            "correlation_id": task["correlation_id"],
            "task_id": "T-P2-1",
            "sender_id": "agy",
            "target_id": "webui",
            "msg_type": "REVIEW_REQUEST",
            "sequence": 1,
            "created_at": _iso(now),
            "expires_at": _iso(now + 600),
            "repo": REPO,
            "pr_number": 28,
            "exact_sha": SHA_1,
            "payload": {"content_type": "application/json", "body": {"secret_note": "DO_NOT_PUT_IN_WAKEUP_HINT"}},
        }
        agy_ipc.submit_message(env)
        adapter = AuthenticatedRelayWakeupAdapter(
            coord,
            relay_base_url=self.relay.base_url,
            worker_token=WORKER_TOKEN,
            wakeup_signing_key=WAKEUP_KEY,
            dedicated_profile_dir=self.dedicated_profile,
            allowed_profile_root=self.profile_root,
        )
        return store, coord, base_url, enr1, task, msg_id, agy_ipc, webui_ipc, adapter

    def test_01_dedicated_profile_and_origin_boundaries(self):
        # Valid dedicated profile under isolated allowed_root passes
        ok = validate_dedicated_relay_profile(self.dedicated_profile, allowed_root=self.profile_root)
        self.assertEqual(ok, self.dedicated_profile.resolve())

        # Escaping allowed_root or personal browser profiles rejected
        outside = self.root / "outside_profile"
        outside.mkdir()
        chrome_like = self.profile_root / "Google" / "Chrome" / "User Data" / "Default"
        chrome_like.mkdir(parents=True)
        for bad_path in (outside, self.profile_root, chrome_like):
            with self.assertRaises(WakeupError) as err:
                validate_dedicated_relay_profile(bad_path, allowed_root=self.profile_root)
            self.assertEqual(err.exception.code, "profile_boundary_denied")

        # Origin allowlist
        self.assertEqual(validate_target_origin("https://chatgpt.com/c/abc"), "https://chatgpt.com")
        for bad_url in (
            "http://chatgpt.com/c/abc",
            "file:///C:/Windows/win.ini",
            "chrome://settings",
            "https://evil.example.com/phish",
        ):
            with self.assertRaises(WakeupError) as uerr:
                validate_target_origin(bad_url)
            self.assertEqual(uerr.exception.code, "invalid_target_origin")

    def test_02_authenticated_relay_wakeup_and_process_isolated_receiver_revalidation(self):
        _store, _coord, _base_url, _enr1, _task, msg_id, _agy_ipc, webui_ipc, adapter = self._setup_ipc_env()

        dispatched = adapter.dispatch_wakeup(
            message_id=msg_id,
            target_url="https://chatgpt.com/c/demo",
            document_binding_id=DOC_BINDING,
        )
        self.assertEqual(dispatched["status"], "DISPATCHED")
        hint = dispatched["hint"]
        self.assertIsNotNone(hint)
        # Hint MUST be minimal & secret-free (no raw payload body, no worker token)
        hint_json = json.dumps(hint)
        self.assertNotIn("DO_NOT_PUT_IN_WAKEUP_HINT", hint_json)
        self.assertNotIn(WORKER_TOKEN, hint_json)
        self.assertNotIn(ALICE_SECRET, hint_json)

        # Receiver holds ONLY AgentIPCClient (zero coordinator/control-plane/key reachability)
        receiver = WakeupReceiver(ipc_client=webui_ipc)
        visited: set[int] = set()
        queue: list[object] = [receiver]
        forbidden = (
            A2ACoordinator,
            A2AControlPlane,
            A2AControlPlaneServer,
            OwnerAuthorityIssuer,
            TransportIdentityIssuer,
            WakeupLedger,
        )
        while queue:
            obj = queue.pop()
            if id(obj) in visited or isinstance(obj, type):
                continue
            visited.add(id(obj))
            self.assertNotIsInstance(obj, forbidden)
            self.assertFalse(hasattr(obj, "__closure__") and obj.__closure__)
            for slot in getattr(type(obj), "__slots__", ()):
                val = getattr(obj, slot, None)
                if val is not None and not isinstance(val, (str, int, float, bool, bytes)):
                    queue.append(val)
            for ref in gc.get_referents(obj):
                if not isinstance(ref, (type, str, int, float, bool, bytes)):
                    queue.append(ref)

        # Process-isolated receiver revalidates durable message from ledger & acks
        acked = receiver.receive_and_revalidate(hint)
        self.assertEqual(acked["status"], "REVALIDATED_AND_ACKED")
        self.assertFalse(acked["duplicate"])
        self.assertTrue(acked["untrusted_payload"])
        self.assertEqual(acked["message"]["message_id"], msg_id)

        # Replaying exact same wakeup hint fails closed with wakeup_replay
        with self.assertRaises(CoordinatorError) as rep:
            receiver.receive_and_revalidate(hint)
        self.assertEqual(rep.exception.code, "wakeup_replay")

        # Duplicate dispatch for already-acked message is idempotent (no duplicate execution)
        dup_dispatch = adapter.dispatch_wakeup(
            message_id=msg_id,
            target_url="https://chatgpt.com/c/demo",
            document_binding_id=DOC_BINDING,
        )
        self.assertEqual(dup_dispatch["status"], "ALREADY_ACKED")
        self.assertTrue(dup_dispatch["duplicate"])

    def test_03_tampered_expired_wrong_target_wrong_session_revoked_and_stale_sha(self):
        store, coord, base_url, enr1, _task, msg_id, agy_ipc, webui_ipc, adapter = self._setup_ipc_env()
        hint = adapter.dispatch_wakeup(
            message_id=msg_id,
            target_url="https://chatgpt.com/c/demo",
            document_binding_id=DOC_BINDING,
        )["hint"]
        webui_rx = WakeupReceiver(ipc_client=webui_ipc)
        agy_rx = WakeupReceiver(ipc_client=agy_ipc)

        # 1) Tampered hint signature rejected
        tampered = dict(hint, exact_sha=SHA_2)
        with self.assertRaises(CoordinatorError) as e_sig:
            webui_rx.receive_and_revalidate(tampered)
        self.assertEqual(e_sig.exception.code, "invalid_wakeup_signature")

        # 2) Closed-schema extra key rejected
        extra = dict(hint, privilege="owner")
        with self.assertRaises(CoordinatorError) as e_schema:
            webui_rx.receive_and_revalidate(extra)
        self.assertEqual(e_schema.exception.code, "invalid_wakeup_hint")

        # 2b) Delayed/expired wakeup hint rejected with wakeup_expired
        past = datetime.now(tz=timezone.utc).timestamp() - 60
        exp_unsigned = {k: v for k, v in hint.items() if k != "sig"}
        exp_unsigned["created_at"] = _iso(past - 60)
        exp_unsigned["expires_at"] = _iso(past)
        exp_hint = dict(exp_unsigned, sig=_sign_wakeup_hint(exp_unsigned, WAKEUP_KEY))
        with self.assertRaises(CoordinatorError) as e_exp:
            webui_rx.receive_and_revalidate(exp_hint)
        self.assertEqual(e_exp.exception.code, "wakeup_expired")

        # 3) Wrong target receiver (agy trying to consume webui's wakeup) rejected
        with self.assertRaises(CoordinatorError) as e_target:
            agy_rx.receive_and_revalidate(hint)
        self.assertEqual(e_target.exception.code, "wakeup_target_mismatch")

        # 4) Wrong session binding rejected
        bad_session_ipc = AgentIPCClient(
            base_url=base_url,
            endpoint="ep.webui",
            principal="oauth:webui|gatekeeper",
            session_id=enr1["session_id"],
            session_binding="wrong_binding_0123456789abcdef",
            transport_id="authenticated_cdp_relay",
        )
        with self.assertRaises(CoordinatorError) as e_sess:
            WakeupReceiver(ipc_client=bad_session_ipc).receive_and_revalidate(hint)
        self.assertEqual(e_sess.exception.code, "authority_denied")

        # 5) Stale message (PR head moves to SHA_2 -> message marked STALE) rejected
        coord.record_github_snapshot(
            event_key="gh:pr28:sha1", repo=REPO, pr_number=28, event_type="pr_head", head_sha=SHA_1
        )
        coord.record_github_snapshot(
            event_key="gh:pr28:sha2", repo=REPO, pr_number=28, event_type="pr_head", head_sha=SHA_2
        )
        with self.assertRaises(CoordinatorError) as e_stale:
            webui_rx.receive_and_revalidate(hint)
        self.assertEqual(e_stale.exception.code, "message_stale")

        # 6) Revoked TaskStore pair enrollment rejected
        store.revoke_pair_enrollment(enr1["enrollment_id"], reason="revoked_test")
        with self.assertRaises(CoordinatorError) as e_rev:
            webui_rx.receive_and_revalidate(hint)
        self.assertEqual(e_rev.exception.code, "authority_denied")

    def test_04_owner_stop_controls_block_dispatch_and_receiver(self):
        _store, _coord, base_url, _enr1, _task, msg_id, _agy_ipc, webui_ipc, adapter = self._setup_ipc_env()
        hint = adapter.dispatch_wakeup(
            message_id=msg_id,
            target_url="https://chatgpt.com/c/demo",
            document_binding_id=DOC_BINDING,
        )["hint"]
        webui_rx = WakeupReceiver(ipc_client=webui_ipc)

        # Global stop blocks both dispatch and receiver
        self._owner_post(base_url, "/a2a/owner/set_global_stop", {"stopped": True})
        with self.assertRaises(WakeupError) as d_stop:
            adapter.dispatch_wakeup(
                message_id=msg_id, target_url="https://chatgpt.com/c/demo", document_binding_id=DOC_BINDING
            )
        self.assertEqual(d_stop.exception.code, "owner_stopped")
        with self.assertRaises(CoordinatorError) as r_stop:
            webui_rx.receive_and_revalidate(hint)
        self.assertEqual(r_stop.exception.code, "owner_stopped")

        # Resume global stop, then stop specific task
        self._owner_post(base_url, "/a2a/owner/set_global_stop", {"stopped": False})
        self._owner_post(base_url, "/a2a/owner/stop_task", {"task_id": "T-P2-1", "reason": "owner_halt"})
        with self.assertRaises(WakeupError) as dt_stop:
            adapter.dispatch_wakeup(
                message_id=msg_id, target_url="https://chatgpt.com/c/demo", document_binding_id=DOC_BINDING
            )
        self.assertEqual(dt_stop.exception.code, "owner_stopped")
        with self.assertRaises(CoordinatorError) as rt_stop:
            webui_rx.receive_and_revalidate(hint)
        self.assertEqual(rt_stop.exception.code, "owner_stopped")

    def test_05_unavailable_relay_fail_closed_and_github_poller_fallback(self):
        _store, coord, _base_url, _enr1, _task, msg_id, _agy_ipc, _webui_ipc, adapter = self._setup_ipc_env()

        # 1) Unauthenticated relay MUST fail closed (NOT silently fall back!)
        self.relay.authentication_required = False
        with self.assertRaises(WakeupError) as e_unauth:
            adapter.dispatch_wakeup(
                message_id=msg_id, target_url="https://chatgpt.com/c/demo", document_binding_id=DOC_BINDING
            )
        self.assertEqual(e_unauth.exception.code, "relay_unauthenticated")
        self.relay.authentication_required = True

        # 2) Wrong worker token MUST fail closed with relay_unauthorized
        bad_adapter = AuthenticatedRelayWakeupAdapter(
            coord,
            relay_base_url=self.relay.base_url,
            worker_token="wrong_worker_token_0123456789abcdef012345",
            wakeup_signing_key=WAKEUP_KEY,
            dedicated_profile_dir=self.dedicated_profile,
            allowed_profile_root=self.profile_root,
        )
        with self.assertRaises(WakeupError) as e_tok:
            bad_adapter.dispatch_wakeup(
                message_id=msg_id, target_url="https://chatgpt.com/c/demo", document_binding_id=DOC_BINDING
            )
        self.assertEqual(e_tok.exception.code, "relay_unauthorized")

        # 3) Disconnected relay transitions cleanly to FALLBACK_QUEUED with secret-free prompt
        self.relay.extension_connected = False
        fb = adapter.dispatch_wakeup(
            message_id=msg_id, target_url="https://chatgpt.com/c/demo", document_binding_id=DOC_BINDING
        )
        self.assertEqual(fb["status"], "FALLBACK_QUEUED")
        self.assertIn(SHA_1, fb["fallback_prompt"])
        self.assertNotIn("DO_NOT_PUT_IN_WAKEUP_HINT", fb["fallback_prompt"])

        # 4) GitHubPollerFallback syncs exact SHA, emits pending fallback, deduplicates,
        #    and stops emitting stale fallbacks when PR head advances to SHA_2
        current_head = {"head_sha": SHA_1, "ci_conclusion": "success", "run_id": "run-100"}
        poller = GitHubPollerFallback(coord, fetch_pr_snapshot_fn=lambda _r, _p: dict(current_head))

        p1 = poller.poll_pr(repo=REPO, pr_number=28)
        self.assertFalse(p1["sync"]["duplicate"])
        self.assertEqual(len(p1["pending_handoffs"]), 1)
        self.assertEqual(p1["pending_handoffs"][0]["message_id"], msg_id)

        p1_dup = poller.poll_pr(repo=REPO, pr_number=28)
        self.assertTrue(p1_dup["sync"]["duplicate"])

        current_head["head_sha"] = SHA_2
        current_head["run_id"] = "run-101"
        p2 = poller.poll_pr(repo=REPO, pr_number=28)
        self.assertEqual(p2["sync"]["stale_reviews_marked"], 1)
        self.assertEqual(p2["pending_handoffs"], [])


if __name__ == "__main__":
    unittest.main()
