"""Regression and adversarial tests for Phase 2 Authenticated Real-Time Wakeup & Poller Fallback.

Covers all Phase 2 acceptance criteria in `docs/architecture/A2A_COORDINATOR_CONTRACT.md`
(Section 9 & Section 12) plus all findings from Gatekeeper Review #6568047734:
- Strict `urlsplit` loopback relay URL validation (userinfo, suffix-host, malformed port,
  path/query/fragment) + cross-origin redirect rejection (zero worker token leakage)
- Dedicated isolated relay profile boundary & HTTPS target origin allowlist
- Real authenticated relay delivery (`POST /orchestra/wakeup-hint`) with live tab &
  target `document_binding_id` verification (never marks DISPATCHED on preflight alone)
- Process-isolated receiver-side ledger revalidation (`WakeupReceiver` -> `AgentIPCClient`
  -> separate OS process `A2AControlPlaneServer`) with zero object/key reachability
- Deterministic SQLite TOCTOU concurrency tests proving `verify_and_ack_wakeup_for_agent`
  cannot race past concurrent Owner Stop or stale-SHA GitHub snapshot updates
- Duplicate, delayed/expired, tampered/forged, replayed, wrong-target, wrong-session,
  revoked-session, and stale-SHA rejection
- Fail-closed unavailable/unauthenticated relay + idempotent, expiry-filtered `GitHubPollerFallback`
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import datetime, timezone
import gc
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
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
    validate_relay_base_url,
    validate_target_origin,
)
from task_store import TaskStore

REPO = "MapManZ/WebUI_Control_AI"
SHA_1 = "a" * 40
SHA_2 = "b" * 40
DOC_BINDING = "f" * 48
WRONG_BINDING = "0" * 48
TAB_ID = "101"
ALICE_SECRET = "alice_owner_secret_0123456789abcdef"
WORKER_TOKEN = "relay_worker_token_0123456789abcdef012345"
WAKEUP_KEY = "W" * 44
OWNER_KEY = "O" * 44
TRANSPORT_KEY = "T" * 44


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


class _ManualClock:
    def __init__(self, start: float | None = None):
        self.now = start if start is not None else datetime.now(tz=timezone.utc).timestamp()

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _MockAuthenticatedRelay:
    """Loopback HTTP server mirroring `cdp_extension_relay.cjs` auth, tab binding & wakeup delivery."""

    def __init__(self, *, worker_token: str = WORKER_TOKEN):
        self.worker_token = worker_token
        self.authentication_required = True
        self.extension_connected = True
        self.redirect_list_to: str | None = None
        self.force_unconfirmed_delivery = False
        self.bound_tabs: dict[str, dict] = {
            TAB_ID: {
                "id": TAB_ID,
                "title": "ChatGPT",
                "url": "https://chatgpt.com/c/demo",
                "document_binding_id": DOC_BINDING,
            }
        }
        self.delivered_hints: dict[str, list[dict]] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send(self, code: int, obj, extra_headers: dict | None = None) -> None:
                data = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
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
                    if outer.redirect_list_to:
                        self._send(302, {"error": "redirect"}, {"Location": outer.redirect_list_to})
                        return
                    self._send(200, list(outer.bound_tabs.values()) if outer.extension_connected else [])
                    return
                self._send(404, {"error": "not_found"})

            def do_POST(self):
                if self.headers.get("X-Orchestra-Worker-Token") != outer.worker_token:
                    self._send(403, {"error": "Forbidden"})
                    return
                if self.path != "/orchestra/wakeup-hint":
                    self._send(404, {"error": "not_found"})
                    return
                if not outer.extension_connected:
                    self._send(503, {"delivered": False, "error": "Extension disconnected"})
                    return
                length = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                tid = str(body.get("tab_id") or "")
                tab = outer.bound_tabs.get(tid)
                if tab is None:
                    self._send(404, {"delivered": False, "error": "Unknown tab_id"})
                    return
                if body.get("expected_url") != tab["url"]:
                    self._send(403, {"delivered": False, "error": "Target URL mismatch"})
                    return
                if body.get("expected_document_binding") != tab["document_binding_id"]:
                    self._send(403, {"delivered": False, "error": "Target document_binding_id mismatch"})
                    return
                hint = body["wakeup_hint"]
                if outer.force_unconfirmed_delivery:
                    self._send(200, {"delivered": False, "tab_id": tid})
                    return
                outer.delivered_hints.setdefault(tid, []).append(hint)
                self._send(
                    200,
                    {
                        "delivered": True,
                        "tab_id": tid,
                        "document_binding_id": tab["document_binding_id"],
                        "wakeup_id": hint["wakeup_id"],
                    },
                )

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

    def _setup_ipc_env(self, *, clock=None):
        db_path = self.root / f"p2_{uuid.uuid4().hex[:8]}.sqlite3"
        store = TaskStore(db_path, clock=clock) if clock is not None else TaskStore(db_path)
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
        now = float(store.clock())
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

    def test_01_dedicated_profile_origin_and_relay_url_security(self):
        # P1 Review #6568047734: Reject userinfo, suffix-host, malformed port, non-http, path/query/fragment
        for bad_relay in (
            "http://127.0.0.1:9000@attacker.example",
            "http://user:pass@127.0.0.1:9000",
            "http://127.0.0.1.attacker.example:9000",
            "http://localhost:9000",
            "https://127.0.0.1:9000",
            "http://127.0.0.1:abc",
            "http://127.0.0.1:99999",
            "http://127.0.0.1",
            "http://127.0.0.1:9000/extra",
            "http://127.0.0.1:9000?x=1",
            "http://127.0.0.1:9000#frag",
        ):
            with self.assertRaises(WakeupError) as rerr:
                validate_relay_base_url(bad_relay)
            self.assertEqual(rerr.exception.code, "invalid_relay_url", f"Failed to reject {bad_relay!r}")

        self.assertEqual(validate_relay_base_url("http://127.0.0.1:9222/"), "http://127.0.0.1:9222")

        # Dedicated profile boundary
        ok = validate_dedicated_relay_profile(self.dedicated_profile, allowed_root=self.profile_root)
        self.assertEqual(ok, self.dedicated_profile.resolve())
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
            "https://user@chatgpt.com/c/abc",
            "file:///C:/Windows/win.ini",
            "chrome://settings",
            "https://evil.example.com/phish",
        ):
            with self.assertRaises(WakeupError) as uerr:
                validate_target_origin(bad_url)
            self.assertEqual(uerr.exception.code, "invalid_target_origin")

        # Cross-origin redirect on relay MUST fail closed without forwarding worker token
        _store, _coord, _base_url, _enr1, _task, msg_id, _agy_ipc, _webui_ipc, adapter = self._setup_ipc_env()
        self.relay.redirect_list_to = "http://attacker.example/steal"
        try:
            with self.assertRaises(WakeupError) as redir:
                adapter.dispatch_wakeup(
                    message_id=msg_id,
                    target_tab_id=TAB_ID,
                    target_url="https://chatgpt.com/c/demo",
                    document_binding_id=DOC_BINDING,
                )
            self.assertEqual(redir.exception.code, "relay_redirect_denied")
        finally:
            self.relay.redirect_list_to = None

    def test_02_real_authenticated_relay_delivery_binding_and_isolated_receiver(self):
        _store, _coord, _base_url, _enr1, _task, msg_id, _agy_ipc, webui_ipc, adapter = self._setup_ipc_env()

        # P1 Review #6568047734: Absent tab, mismatched URL, mismatched document binding,
        # and unconfirmed delivery MUST fail closed and NOT record DISPATCHED!
        with self.assertRaises(WakeupError) as e_tab:
            adapter.dispatch_wakeup(
                message_id=msg_id,
                target_tab_id="999",
                target_url="https://chatgpt.com/c/demo",
                document_binding_id=DOC_BINDING,
            )
        self.assertEqual(e_tab.exception.code, "target_tab_not_found")

        with self.assertRaises(WakeupError) as e_url:
            adapter.dispatch_wakeup(
                message_id=msg_id,
                target_tab_id=TAB_ID,
                target_url="https://chatgpt.com/c/other",
                document_binding_id=DOC_BINDING,
            )
        self.assertEqual(e_url.exception.code, "target_url_mismatch")

        with self.assertRaises(WakeupError) as e_bind:
            adapter.dispatch_wakeup(
                message_id=msg_id,
                target_tab_id=TAB_ID,
                target_url="https://chatgpt.com/c/demo",
                document_binding_id=WRONG_BINDING,
            )
        self.assertEqual(e_bind.exception.code, "document_binding_mismatch")

        # P1 Review #6569412360: Live tab MISSING document_binding_id MUST fail closed
        saved_binding = self.relay.bound_tabs[TAB_ID].pop("document_binding_id")
        try:
            with self.assertRaises(WakeupError) as e_missing_bind:
                adapter.dispatch_wakeup(
                    message_id=msg_id,
                    target_tab_id=TAB_ID,
                    target_url="https://chatgpt.com/c/demo",
                    document_binding_id=DOC_BINDING,
                )
            self.assertEqual(e_missing_bind.exception.code, "document_binding_mismatch")
        finally:
            self.relay.bound_tabs[TAB_ID]["document_binding_id"] = saved_binding

        self.relay.force_unconfirmed_delivery = True
        try:
            with self.assertRaises(WakeupError) as e_unconf:
                adapter.dispatch_wakeup(
                    message_id=msg_id,
                    target_tab_id=TAB_ID,
                    target_url="https://chatgpt.com/c/demo",
                    document_binding_id=DOC_BINDING,
                )
            self.assertEqual(e_unconf.exception.code, "relay_delivery_failed")
        finally:
            self.relay.force_unconfirmed_delivery = False

        # ZERO DISPATCHED/ACKED wakeups recorded from failed deliveries (only FAILED if delivery rejected)
        active_wakeups = [
            w for w in adapter.ledger.list_wakeups(task_id="T-P2-1") if w["status"] in ("DISPATCHED", "ACKED")
        ]
        self.assertEqual(active_wakeups, [])
        self.assertEqual(self.relay.delivered_hints.get(TAB_ID, []), [])

        # Real authenticated HTTP delivery over POST /orchestra/wakeup-hint succeeds
        dispatched = adapter.dispatch_wakeup(
            message_id=msg_id,
            target_tab_id=TAB_ID,
            target_url="https://chatgpt.com/c/demo",
            document_binding_id=DOC_BINDING,
        )
        self.assertEqual(dispatched["status"], "DISPATCHED")
        self.assertTrue(dispatched["delivery_receipt"]["delivered"])
        # Pull hint directly from the relay's bound tab inbox (proving real HTTP delivery!)
        self.assertEqual(len(self.relay.delivered_hints[TAB_ID]), 1)
        delivered_hint = self.relay.delivered_hints[TAB_ID][0]
        hint_json = json.dumps(delivered_hint)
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

        # Process-isolated receiver revalidates the relay-delivered hint & acks
        acked = receiver.receive_and_revalidate(delivered_hint)
        self.assertEqual(acked["status"], "REVALIDATED_AND_ACKED")
        self.assertFalse(acked["duplicate"])
        self.assertTrue(acked["untrusted_payload"])
        self.assertEqual(acked["message"]["message_id"], msg_id)

        # Replaying exact same wakeup hint fails closed with wakeup_replay
        with self.assertRaises(CoordinatorError) as rep:
            receiver.receive_and_revalidate(delivered_hint)
        self.assertEqual(rep.exception.code, "wakeup_replay")

        # Duplicate dispatch for already-acked message is idempotent
        dup_dispatch = adapter.dispatch_wakeup(
            message_id=msg_id,
            target_tab_id=TAB_ID,
            target_url="https://chatgpt.com/c/demo",
            document_binding_id=DOC_BINDING,
        )
        self.assertEqual(dup_dispatch["status"], "ALREADY_ACKED")
        self.assertTrue(dup_dispatch["duplicate"])

    def test_03_tampered_expired_wrong_target_wrong_session_revoked_and_stale_sha(self):
        store, coord, base_url, enr1, _task, msg_id, agy_ipc, webui_ipc, adapter = self._setup_ipc_env()
        adapter.dispatch_wakeup(
            message_id=msg_id,
            target_tab_id=TAB_ID,
            target_url="https://chatgpt.com/c/demo",
            document_binding_id=DOC_BINDING,
        )
        hint = self.relay.delivered_hints[TAB_ID][-1]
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

        # 3) Wrong target receiver rejected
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
        # 4b) P2 Review #6569412360: Wakeup row NOT in DISPATCHED state (e.g. FAILED) rejected
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_wakeups SET status='FAILED' WHERE wakeup_id=?", (hint["wakeup_id"],))
            raw_db.commit()
        with self.assertRaises(CoordinatorError) as e_state:
            webui_rx.receive_and_revalidate(hint)
        self.assertEqual(e_state.exception.code, "wakeup_invalid_state")
        with closing(sqlite3.connect(store.db_path)) as raw_db:
            raw_db.execute("UPDATE a2a_wakeups SET status='DISPATCHED' WHERE wakeup_id=?", (hint["wakeup_id"],))
            raw_db.commit()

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
        adapter.dispatch_wakeup(
            message_id=msg_id,
            target_tab_id=TAB_ID,
            target_url="https://chatgpt.com/c/demo",
            document_binding_id=DOC_BINDING,
        )
        hint = self.relay.delivered_hints[TAB_ID][-1]
        webui_rx = WakeupReceiver(ipc_client=webui_ipc)

        # Global stop blocks both dispatch and receiver
        self._owner_post(base_url, "/a2a/owner/set_global_stop", {"stopped": True})
        with self.assertRaises(WakeupError) as d_stop:
            adapter.dispatch_wakeup(
                message_id=msg_id,
                target_tab_id=TAB_ID,
                target_url="https://chatgpt.com/c/demo",
                document_binding_id=DOC_BINDING,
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
                message_id=msg_id,
                target_tab_id=TAB_ID,
                target_url="https://chatgpt.com/c/demo",
                document_binding_id=DOC_BINDING,
            )
        self.assertEqual(dt_stop.exception.code, "owner_stopped")
        with self.assertRaises(CoordinatorError) as rt_stop:
            webui_rx.receive_and_revalidate(hint)
        self.assertEqual(rt_stop.exception.code, "owner_stopped")

    def test_05_unavailable_relay_fail_closed_dedup_and_expiry_poller_fallback(self):
        clock = _ManualClock()
        _store, coord, _base_url, _enr1, _task, msg_id, _agy_ipc, _webui_ipc, adapter = self._setup_ipc_env(
            clock=clock
        )

        # 1) Unauthenticated relay MUST fail closed (NOT silently fall back!)
        self.relay.authentication_required = False
        with self.assertRaises(WakeupError) as e_unauth:
            adapter.dispatch_wakeup(
                message_id=msg_id,
                target_tab_id=TAB_ID,
                target_url="https://chatgpt.com/c/demo",
                document_binding_id=DOC_BINDING,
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
                message_id=msg_id,
                target_tab_id=TAB_ID,
                target_url="https://chatgpt.com/c/demo",
                document_binding_id=DOC_BINDING,
            )
        self.assertEqual(e_tok.exception.code, "relay_unauthorized")

        # 3) P2 Review #6568047734: Disconnected relay deduplicates FALLBACK_QUEUED per (message_id, target)
        self.relay.extension_connected = False
        fb1 = adapter.dispatch_wakeup(
            message_id=msg_id,
            target_tab_id=TAB_ID,
            target_url="https://chatgpt.com/c/demo",
            document_binding_id=DOC_BINDING,
            ttl_seconds=60,
        )
        self.assertEqual(fb1["status"], "FALLBACK_QUEUED")
        self.assertFalse(fb1["duplicate"])
        self.assertIn(SHA_1, fb1["fallback_prompt"])
        self.assertNotIn("DO_NOT_PUT_IN_WAKEUP_HINT", fb1["fallback_prompt"])

        fb2 = adapter.dispatch_wakeup(
            message_id=msg_id,
            target_tab_id=TAB_ID,
            target_url="https://chatgpt.com/c/demo",
            document_binding_id=DOC_BINDING,
            ttl_seconds=60,
        )
        self.assertEqual(fb2["status"], "FALLBACK_QUEUED")
        self.assertTrue(fb2["duplicate"])
        self.assertEqual(fb2["wakeup_id"], fb1["wakeup_id"])
        self.assertEqual(len(adapter.ledger.list_wakeups(task_id="T-P2-1")), 1)

        # 4) GitHubPollerFallback emits 1 handoff while active, deduplicates poll, and expires when TTL passes
        current_head = {"head_sha": SHA_1, "ci_conclusion": "success", "run_id": "run-100"}
        poller = GitHubPollerFallback(coord, fetch_pr_snapshot_fn=lambda _r, _p: dict(current_head))

        p1 = poller.poll_pr(repo=REPO, pr_number=28)
        self.assertFalse(p1["sync"]["duplicate"])
        self.assertEqual(len(p1["pending_handoffs"]), 1)
        self.assertEqual(p1["pending_handoffs"][0]["message_id"], msg_id)

        p1_dup = poller.poll_pr(repo=REPO, pr_number=28)
        self.assertTrue(p1_dup["sync"]["duplicate"])

        # Advance clock past fallback TTL (60s) -> poll_pr transitions row to EXPIRED & emits []
        clock.advance(65)
        p_exp = poller.poll_pr(repo=REPO, pr_number=28)
        self.assertEqual(p_exp["pending_handoffs"], [])
        rows = adapter.ledger.list_wakeups(task_id="T-P2-1")
        self.assertEqual(rows[0]["status"], "EXPIRED")

    def test_06_atomic_ack_zero_toctou_race_against_owner_stop_and_stale_sha(self):
        """P1 Review #6568047734 deterministic concurrency regression:
        Proves single-transaction `verify_and_ack_wakeup_for_agent` cannot race past
        concurrent (a) Owner stop_task or (b) GitHub stale-SHA invalidation."""
        for scenario in ("owner_stop", "stale_sha"):
            with self.subTest(scenario=scenario):
                db_path = self.root / f"race_{scenario}_{uuid.uuid4().hex[:6]}.sqlite3"
                store = TaskStore(db_path)
                enr = store.create_pair_enrollment(
                    "ep.agy", "local:ep.agy", "ep.webui", "oauth:webui|gatekeeper", session_ttl_seconds=3600
                )
                ca = store.confirm_pair_enrollment("ep.agy", "local:ep.agy", enr["enrollment_id"], enr["challenge_a"])
                cb = store.confirm_pair_enrollment(
                    "ep.webui", "oauth:webui|gatekeeper", enr["enrollment_id"], enr["challenge_b"]
                )
                coord = A2ACoordinator(store, owner_signing_key=OWNER_KEY, transport_signing_key=TRANSPORT_KEY)
                owner_auth = OwnerAuthenticator.from_plaintext_secrets({"owner.alice": ALICE_SECRET})
                owner_issuer = OwnerAuthorityIssuer(OWNER_KEY, audience=coord.audience, clock=store.clock)
                tr_auth = TransportAuthenticator(store, {"ep.agy": "agy", "ep.webui": "webui"})
                tr_issuer = TransportIdentityIssuer(TRANSPORT_KEY, audience=coord.audience, clock=store.clock)

                def _og(action: str, target: str) -> str:
                    return owner_issuer.issue_owner_grant(
                        owner_auth.authenticate(ALICE_SECRET), action=action, target=target
                    )

                coord.register_agent(
                    agent_id="agy", display_name="AGY", transport_ids=["github"],
                    capabilities=["implement"], owner_grant=_og("register_agent", "agy"),
                )
                coord.register_agent(
                    agent_id="webui", display_name="WebUI", transport_ids=["github", "authenticated_cdp_relay"],
                    capabilities=["review"], owner_grant=_og("register_agent", "webui"),
                )
                task = coord.create_task(
                    task_id="T-RACE-1", repo=REPO, owner_agent_id="agy", assignee_agent_id="webui",
                    pr_number=28, exact_sha=SHA_1,
                )
                now = float(store.clock())
                msg_id = str(uuid.uuid4())
                agy_att = tr_issuer.issue_sender_attestation(
                    tr_auth.authenticate(
                        endpoint="ep.agy", principal="local:ep.agy",
                        session_id=enr["session_id"], session_binding=ca["session_binding"], transport_id="github",
                    )
                )
                webui_att = tr_issuer.issue_sender_attestation(
                    tr_auth.authenticate(
                        endpoint="ep.webui", principal="oauth:webui|gatekeeper",
                        session_id=enr["session_id"], session_binding=cb["session_binding"],
                        transport_id="authenticated_cdp_relay",
                    )
                )
                coord.submit_message(
                    {
                        "schema_version": CONTRACT_VERSION,
                        "message_id": msg_id,
                        "correlation_id": task["correlation_id"],
                        "task_id": "T-RACE-1",
                        "sender_id": "agy",
                        "target_id": "webui",
                        "msg_type": "REVIEW_REQUEST",
                        "sequence": 1,
                        "created_at": _iso(now),
                        "expires_at": _iso(now + 600),
                        "repo": REPO,
                        "pr_number": 28,
                        "exact_sha": SHA_1,
                        "payload": {"content_type": "application/json", "body": {"race": scenario}},
                    },
                    sender_attestation=agy_att,
                )
                adapter = AuthenticatedRelayWakeupAdapter(
                    coord,
                    relay_base_url=self.relay.base_url,
                    worker_token=WORKER_TOKEN,
                    wakeup_signing_key=WAKEUP_KEY,
                    dedicated_profile_dir=self.dedicated_profile,
                    allowed_profile_root=self.profile_root,
                )
                adapter.dispatch_wakeup(
                    message_id=msg_id,
                    target_tab_id=TAB_ID,
                    target_url="https://chatgpt.com/c/demo",
                    document_binding_id=DOC_BINDING,
                )
                hint = self.relay.delivered_hints[TAB_ID][-1]

                # Deterministic interleaving (P2 Review #6569412360): instrument BEGIN IMMEDIATE
                # boundary directly so we prove ACK worker reached BEGIN IMMEDIATE before commit,
                # remained blocked while blocker held the lock, and acquired only after commit.
                begin_attempt_evt = threading.Event()
                begin_acquired_evt = threading.Event()
                timestamps: dict[str, float] = {}
                orig_read = store._read

                class _BeginProbeConn:
                    def __init__(self, inner):
                        self._inner = inner

                    def execute(self, sql, *args, **kwargs):
                        if isinstance(sql, str) and sql.strip().upper() == "BEGIN IMMEDIATE":
                            timestamps["ack_begin_attempt"] = time.monotonic()
                            begin_attempt_evt.set()
                            res = self._inner.execute(sql, *args, **kwargs)
                            timestamps["ack_begin_acquired"] = time.monotonic()
                            begin_acquired_evt.set()
                            return res
                        return self._inner.execute(sql, *args, **kwargs)

                    def __getattr__(self, name):
                        return getattr(self._inner, name)

                @contextmanager
                def _probed_read():
                    with orig_read() as db:
                        yield _BeginProbeConn(db)

                store._read = _probed_read
                ack_result: dict[str, object] = {}

                def _ack_worker():
                    try:
                        ack_result["ok"] = adapter.ledger.verify_and_ack_wakeup_for_agent(
                            hint=hint,
                            verified_agent_id="webui",
                            sender_attestation=webui_att,
                            wakeup_signing_key=WAKEUP_KEY,
                        )
                    except CoordinatorError as exc:
                        ack_result["err"] = exc.code

                try:
                    with closing(sqlite3.connect(db_path, timeout=15.0, isolation_level=None)) as blocker:
                        blocker.execute("BEGIN IMMEDIATE")
                        t = threading.Thread(target=_ack_worker)
                        t.start()
                        self.assertTrue(begin_attempt_evt.wait(timeout=5))
                        self.assertFalse(begin_acquired_evt.wait(timeout=0.05))
                        if scenario == "owner_stop":
                            blocker.execute(
                                "UPDATE a2a_tasks SET stopped=1, status='CANCELLED' WHERE task_id='T-RACE-1'"
                            )
                        else:
                            blocker.execute(
                                "UPDATE a2a_messages SET status='STALE' WHERE message_id=?", (msg_id,)
                            )
                        timestamps["blocker_commit"] = time.monotonic()
                        blocker.execute("COMMIT")
                        t.join(timeout=10)
                        self.assertFalse(t.is_alive())
                finally:
                    store._read = orig_read

                self.assertTrue(begin_acquired_evt.is_set())
                self.assertLess(timestamps["ack_begin_attempt"], timestamps["blocker_commit"])
                self.assertLessEqual(timestamps["blocker_commit"], timestamps["ack_begin_acquired"])

                expected = "owner_stopped" if scenario == "owner_stop" else "message_stale"
                self.assertEqual(ack_result.get("err"), expected)
                self.assertNotIn("ok", ack_result)
                # Wakeup MUST NOT be marked ACKED and nonce MUST NOT be consumed!
                with closing(sqlite3.connect(db_path)) as chk:
                    w_status = chk.execute(
                        "SELECT status FROM a2a_wakeups WHERE wakeup_id=?", (hint["wakeup_id"],)
                    ).fetchone()[0]
                    nonce_cnt = chk.execute(
                        "SELECT COUNT(*) FROM a2a_used_wakeup_nonces WHERE wakeup_nonce=?", (hint["wakeup_nonce"],)
                    ).fetchone()[0]
                self.assertEqual(w_status, "DISPATCHED")
                self.assertEqual(nonce_cnt, 0)

    def test_07_real_cdp_extension_relay_end_to_end_delivery(self):
        """P1 Review #6569626122: Full 4-layer Production E2E test with ZERO mocked handlers.
        Chain: AuthenticatedRelayWakeupAdapter
               -> REAL Node.js `src/workers/cdp_extension_relay.cjs` (`POST /orchestra/wakeup-hint`)
               -> REAL `src/webui/cdp_extension/background.js` (`deliver_wakeup_hint`)
               -> REAL production `src/webui/cdp_extension/wakeup_receiver.js` (loaded in target document)
               -> REAL `background.js` (`chrome.runtime.onMessage` -> `forwardWakeupAckToControlPlane`)
               -> REAL separate OS subprocess `A2AControlPlaneServer` (`POST /a2a/agent/ack_wakeup`).
        Also tests unauthenticated POST /orchestra/wakeup-hint -> HTTP 403 directly on real relay."""
        repo_root = Path(__file__).resolve().parents[2]
        relay_cjs = repo_root / "src" / "workers" / "cdp_extension_relay.cjs"
        bg_js = repo_root / "src" / "webui" / "cdp_extension" / "background.js"
        rx_js = repo_root / "src" / "webui" / "cdp_extension" / "wakeup_receiver.js"
        opt_js = repo_root / "src" / "webui" / "cdp_extension" / "options.js"
        self.assertTrue(relay_cjs.is_file(), f"Missing real relay script: {relay_cjs}")
        self.assertTrue(bg_js.is_file(), f"Missing real extension background.js: {bg_js}")
        self.assertTrue(rx_js.is_file(), f"Missing real production wakeup_receiver.js: {rx_js}")
        self.assertTrue(opt_js.is_file(), f"Missing real production options.js: {opt_js}")
        ext_id = "a" * 32
        bridge_tok = "bridge_tok_0123456789abcdef0123456789abcd"
        worker_tok = "worker_tok_0123456789abcdef0123456789abcd"

        # Spin up real separate OS subprocess A2AControlPlaneServer FIRST
        store, coord, cp_base_url, enr1, task, msg_id, agy_ipc, webui_ipc, _mock_adapter = self._setup_ipc_env()

        harness_js = r"""
const http = require("node:http");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const repoRoot = process.argv[1];
const extId = process.env.ORCHESTRA_CDP_EXTENSION_ID;
const bridgeToken = process.env.ORCHESTRA_CDP_BRIDGE_TOKEN;
const workerToken = process.env.ORCHESTRA_CDP_WORKER_TOKEN;

const { createRelayServer } = require(path.join(repoRoot, "src", "workers", "cdp_extension_relay.cjs"));
const extDir = path.join(repoRoot, "src", "webui", "cdp_extension");
const actions = require(path.join(extDir, "browser_actions.js"));
const optionsMod = require(path.join(extDir, "options.js"));
const wakeupReceiverSrc = fs.readFileSync(path.join(extDir, "wakeup_receiver.js"), "utf8");

const ev = () => {
  const fns = [];
  return { addListener(f) { fns.push(f); }, emit(...a) { for (const f of fns) f(...a); } };
};
const dbgEvents = ev(), dbgDetach = ev(), tabRemoved = ev(), noop = { addListener() {} };
const runtimeMessageListeners = [];

// Real in-memory chrome.storage.local backing store (starts EMPTY — zero pre-injected config!)
const storageBacking = new Map();
let storageAccessLevel = "";
const storageLocal = {
  async get(keys) {
    const out = {};
    const list = Array.isArray(keys) ? keys : [keys];
    for (const k of list) {
      if (storageBacking.has(k)) out[k] = storageBacking.get(k);
    }
    return out;
  },
  async set(obj) {
    for (const [k, v] of Object.entries(obj || {})) storageBacking.set(k, v);
  },
  async remove(keys) {
    const list = Array.isArray(keys) ? keys : [keys];
    for (const k of list) storageBacking.delete(k);
  },
  async setAccessLevel({ accessLevel }) {
    storageAccessLevel = String(accessLevel || "");
  },
};

let nextTabId = 300;
const tabs = new Map();
tabs.set(202, {
  id: 202, title: "Unbound", url: "https://chatgpt.com/c/unbound", status: "complete",
  loaderId: "loader-202", uniqueId: "ctx-202-1", attached: false,
});

function emitContext(tabId, uniqueId) {
  dbgEvents.emit({ tabId }, "Runtime.executionContextCreated", {
    context: { id: 1, uniqueId, auxData: { isDefault: true, frameId: "main-frame" } },
  });
}

let runtimeEvaluateCalls = 0;

function createDocumentContext(tab) {
  // Faithful MV3 separation: wakeup_receiver.js runs in an ISOLATED content-script world
  // (`tab.contentScriptListeners`), NOT in the page MAIN world seen by Runtime.evaluate.
  const csWin = {};
  const csListeners = [];
  const docChrome = {
    runtime: {
      lastError: null,
      onMessage: { addListener(fn) { csListeners.push(fn); } },
      sendMessage(msg, cb) {
        const sender = { tab: { id: tab.id, url: tab.url } };
        for (const fn of runtimeMessageListeners) {
          fn(msg, sender, (resp) => cb(resp));
        }
      },
    },
  };
  const docCtx = vm.createContext({
    window: csWin,
    chrome: docChrome,
    location: { href: tab.url },
    Set, Promise, JSON, Error, String, Boolean, Object, Array,
  });
  docCtx.globalThis = docCtx;
  // Load REAL production content script src/webui/cdp_extension/wakeup_receiver.js
  vm.runInContext(wakeupReceiverSrc, docCtx, { filename: "wakeup_receiver.js" });
  tab.contentScriptListeners = csListeners;
  // Separate empty MAIN world (cannot see content-script globals like real Chrome/Edge!)
  const mainCtx = vm.createContext({
    window: {},
    location: { href: tab.url },
    Set, Promise, JSON, Error, String, Boolean, Object, Array,
  });
  mainCtx.globalThis = mainCtx;
  tab.mainCtx = mainCtx;
  return docCtx;
}

const chrome = {
  debugger: {
    onEvent: dbgEvents,
    onDetach: dbgDetach,
    async attach({ tabId }) {
      const t = tabs.get(tabId);
      if (!t) throw new Error("No such tab " + tabId);
      t.attached = true;
    },
    async detach({ tabId }) {
      const t = tabs.get(tabId);
      if (t) t.attached = false;
      dbgDetach.emit({ tabId });
    },
    async sendCommand({ tabId }, method, params) {
      const t = tabs.get(tabId);
      if (!t) throw new Error("No such tab " + tabId);
      if (method === "Runtime.enable") {
        emitContext(tabId, t.uniqueId);
        return {};
      }
      if (method === "Page.getFrameTree") {
        return { frameTree: { frame: { id: "main-frame", url: t.url, loaderId: t.loaderId } } };
      }
      if (method === "Runtime.evaluate") {
        runtimeEvaluateCalls += 1;
        if (params.uniqueContextId && params.uniqueContextId !== t.uniqueId) {
          throw new Error("Execution context with uniqueId not found (stale document)");
        }
        if (!t.docCtx) t.docCtx = createDocumentContext(t);
        t.mainCtx.location.href = t.url;
        const val = await vm.runInContext(params.expression, t.mainCtx);
        return { result: { value: val } };
      }
      throw new Error("Unsupported CDP method in harness: " + method);
    },
  },
  tabs: {
    onRemoved: tabRemoved,
    async query() { return Array.from(tabs.values()).map((t) => ({ id: t.id, title: t.title, url: t.url, status: t.status })); },
    async get(id) {
      const t = tabs.get(id);
      if (!t) throw new Error("No tab " + id);
      return { id: t.id, title: t.title, url: t.url, status: t.status, pendingUrl: t.pendingUrl };
    },
    async create({ url }) {
      const id = ++nextTabId;
      const t = { id, title: "Bound", url, status: "complete", loaderId: "loader-" + id + "-v1", uniqueId: "ctx-" + id + "-v1", attached: false, docCtx: null };
      t.docCtx = createDocumentContext(t);
      tabs.set(id, t);
      return { id: t.id, title: t.title, url: t.url, status: t.status };
    },
    async remove(id) { tabs.delete(id); tabRemoved.emit(id); },
    async sendMessage(tabId, msg, opts) {
      const t = tabs.get(tabId);
      if (!t || !t.contentScriptListeners || t.contentScriptListeners.length === 0) {
        throw new Error("receiver_not_installed");
      }
      if (!opts || opts.frameId !== 0) {
        throw new Error("missing_top_frame_binding");
      }
      if (t.docCtx) t.docCtx.location.href = t.url;
      return await new Promise((resolve, reject) => {
        let responded = false;
        const sendResponse = (resp) => {
          if (!responded) {
            responded = true;
            resolve(resp);
          }
        };
        let keepOpen = false;
        for (const fn of t.contentScriptListeners) {
          // Empty sender (no sender.tab) represents trusted extension service worker
          if (fn(msg, {}, sendResponse) === true) keepOpen = true;
        }
        if (!keepOpen && !responded) reject(new Error("no_receiver_response"));
      });
    },
  },
  storage: {
    local: storageLocal,
    onChanged: noop,
  },
  alarms: { create() {}, onAlarm: noop },
  runtime: {
    onInstalled: noop,
    onStartup: noop,
    onMessage: { addListener(fn) { runtimeMessageListeners.push(fn); } },
  },
};

// Load REAL src/webui/cdp_extension/background.js into VM context (with real Node fetch!)
const bgCtx = vm.createContext({
  chrome,
  fetch,
  URL,
  Set, Map, Date, Promise, JSON, Error, Number, String, Boolean, Object, Array, Math,
  setTimeout, clearTimeout,
  WebSocket: function DummyWS() {},
  OrchestraBrowserActions: actions,
  globalThis: null,
});
bgCtx.globalThis = bgCtx;
vm.runInContext(fs.readFileSync(path.join(extDir, "background.js"), "utf8"), bgCtx, { filename: "background.js" });

function encodeClientText(text) {
  const payload = Buffer.from(text, "utf8");
  const mask = crypto.randomBytes(4);
  let header;
  if (payload.length < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x81;
    header[1] = 0x80 | payload.length;
  } else {
    header = Buffer.alloc(4);
    header[0] = 0x81;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(payload.length, 2);
  }
  const masked = Buffer.from(payload);
  for (let i = 0; i < masked.length; i++) masked[i] ^= mask[i & 3];
  return Buffer.concat([header, mask, masked]);
}

const relayServer = createRelayServer({ host: "127.0.0.1", port: 0, extensionId: extId, bridgeToken, workerToken });
relayServer.listen(0, "127.0.0.1", () => {
  const port = relayServer.address().port;
  const req = http.request({
    host: "127.0.0.1",
    port,
    path: "/__extension_bridge",
    headers: {
      Host: "127.0.0.1:" + port,
      Upgrade: "websocket",
      Connection: "Upgrade",
      Origin: "chrome-extension://" + extId,
      "Sec-Fetch-Site": "none",
      "Sec-WebSocket-Key": crypto.randomBytes(16).toString("base64"),
      "Sec-WebSocket-Version": "13",
      "Sec-WebSocket-Protocol": "orchestra-cdp-v2, auth." + bridgeToken,
    },
  });
  req.on("upgrade", (_res, socket) => {
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        let len = buf[1] & 0x7f;
        let off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; }
        else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        if (buf.length < off + len) return;
        const msg = JSON.parse(buf.subarray(off, off + len).toString("utf8"));
        buf = buf.subarray(off + len);
        Promise.resolve(bgCtx.handleAction(msg.action, msg.payload || {}))
          .then((data) => socket.write(encodeClientText(JSON.stringify({ reqId: msg.reqId, ok: true, data }))))
          .catch((err) => socket.write(encodeClientText(JSON.stringify({ reqId: msg.reqId, ok: false, error: (err && err.message) || "Extension error" }))));
      }
    });
    process.stdout.write(JSON.stringify({ event: "ready", base_url: "http://127.0.0.1:" + port }) + "\n");
  });
  req.end();
});

let inBuf = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  inBuf += chunk;
  let nl;
  while ((nl = inBuf.indexOf("\n")) >= 0) {
    const line = inBuf.slice(0, nl).trim();
    inBuf = inBuf.slice(nl + 1);
    if (!line) continue;
    const cmd = JSON.parse(line);
    if (cmd.cmd === "reload_tab") {
      const t = tabs.get(Number(cmd.tab_id));
      if (t) {
        t.loaderId = t.loaderId + "-reloaded";
        t.uniqueId = t.uniqueId + "-reloaded";
        emitContext(t.id, t.uniqueId);
      }
      process.stdout.write(JSON.stringify({ event: "reloaded", tab_id: String(cmd.tab_id) }) + "\n");
    } else if (cmd.cmd === "provision_ipc") {
      optionsMod.provisionA2AIpcConfig(cmd.config, storageLocal)
        .then((res) => process.stdout.write(JSON.stringify({ event: "provisioned", ok: true, access_level: storageAccessLevel, result: res }) + "\n"))
        .catch((err) => process.stdout.write(JSON.stringify({ event: "provisioned", ok: false, error: (err && err.message) || "rejected" }) + "\n"));
    } else if (cmd.cmd === "get_eval_count") {
      process.stdout.write(JSON.stringify({ event: "eval_count", count: runtimeEvaluateCalls }) + "\n");
    } else if (cmd.cmd === "spoof_tab_sender") {
      const t = tabs.get(Number(cmd.tab_id));
      if (!t || !t.contentScriptListeners) {
        process.stdout.write(JSON.stringify({ event: "spoof_result", resp: { delivered: false, error: "missing" } }) + "\n");
      } else {
        let captured = null;
        t.contentScriptListeners[0](
          { type: "orchestra:deliver_wakeup_hint", wakeup_hint: cmd.hint, expected_url: t.url },
          { tab: { id: 999, url: "https://evil.example/" } },
          (r) => { captured = r; }
        );
        process.stdout.write(JSON.stringify({ event: "spoof_result", resp: captured }) + "\n");
      }
    }
  }
});
process.stdin.on("end", () => { try { relayServer.close(); } catch (_) {} process.exit(0); });
"""
        env = dict(os.environ)
        env.update(
            ORCHESTRA_CDP_EXTENSION_ID=ext_id,
            ORCHESTRA_CDP_BRIDGE_TOKEN=bridge_tok,
            ORCHESTRA_CDP_WORKER_TOKEN=worker_tok,
        )
        node_proc = subprocess.Popen(
            ["node", "-e", harness_js, str(repo_root)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )

        def _stop_node():
            if node_proc.stdin:
                try:
                    node_proc.stdin.close()
                except OSError:
                    pass
            try:
                node_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                node_proc.terminate()
                node_proc.wait(timeout=5)
            if node_proc.stdout:
                node_proc.stdout.close()
            if node_proc.stderr:
                node_proc.stderr.close()

        self.addCleanup(_stop_node)
        assert node_proc.stdout is not None and node_proc.stdin is not None
        ready = json.loads(node_proc.stdout.readline())
        self.assertEqual(ready["event"], "ready")
        real_relay_url = ready["base_url"]

        def _provision_via_options(cfg: dict) -> dict:
            node_proc.stdin.write(json.dumps({"cmd": "provision_ipc", "config": cfg}) + "\n")
            node_proc.stdin.flush()
            return json.loads(node_proc.stdout.readline())

        # 0) Unauthenticated POST /orchestra/wakeup-hint directly against REAL cdp_extension_relay.cjs -> HTTP 403
        unauth_req = urllib.request.Request(
            f"{real_relay_url}/orchestra/wakeup-hint",
            data=json.dumps({"tab_id": "301", "expected_url": "https://chatgpt.com/c/x"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as unauth_err:
            urllib.request.urlopen(unauth_req, timeout=5)
        self.assertEqual(unauth_err.exception.code, 403)
        unauth_err.exception.close()

        def _open_bound_tab(url: str) -> tuple[str, str]:
            open_req = urllib.request.Request(
                f"{real_relay_url}/json/new?{urllib.parse.quote(url, safe='')}",
                headers={"X-Orchestra-Worker-Token": worker_tok},
                method="PUT",
            )
            with urllib.request.urlopen(open_req, timeout=10) as resp:
                opened = json.loads(resp.read().decode("utf-8"))
            return str(opened["id"]), str(opened["document_binding_id"])

        real_adapter = AuthenticatedRelayWakeupAdapter(
            coord,
            relay_base_url=real_relay_url,
            worker_token=worker_tok,
            wakeup_signing_key=WAKEUP_KEY,
            dedicated_profile_dir=self.dedicated_profile,
            allowed_profile_root=self.profile_root,
        )

        # 1) Unbound tab (202) MUST fail closed with document_binding_mismatch
        stale_tab_id, stale_binding = _open_bound_tab("https://chatgpt.com/c/stale-check")
        self.assertEqual(len(stale_binding), 48)
        with self.assertRaises(WakeupError) as e_unbound:
            real_adapter.dispatch_wakeup(
                message_id=msg_id,
                target_tab_id="202",
                target_url="https://chatgpt.com/c/unbound",
                document_binding_id=stale_binding,
            )
        self.assertEqual(e_unbound.exception.code, "document_binding_mismatch")

        # 2) Stale navigation / reload on stale_tab_id -> REAL background.js MUST reject
        node_proc.stdin.write(json.dumps({"cmd": "reload_tab", "tab_id": stale_tab_id}) + "\n")
        node_proc.stdin.flush()
        reloaded = json.loads(node_proc.stdout.readline())
        self.assertEqual(reloaded["event"], "reloaded")
        with self.assertRaises(WakeupError) as e_stale_doc:
            real_adapter.dispatch_wakeup(
                message_id=msg_id,
                target_tab_id=stale_tab_id,
                target_url="https://chatgpt.com/c/stale-check",
                document_binding_id=stale_binding,
            )
        self.assertEqual(e_stale_doc.exception.code, "relay_error")

        # 3a) P1 Review #6569783425 — Missing a2aIpcConfig MUST fail closed before provisioning
        target_url = "https://chatgpt.com/c/real-e2e"
        real_tab_id, real_binding = _open_bound_tab(target_url)
        with self.assertRaises(WakeupError) as e_missing_cfg:
            real_adapter.dispatch_wakeup(
                message_id=msg_id,
                target_tab_id=real_tab_id,
                target_url=target_url,
                document_binding_id=real_binding,
            )
        self.assertEqual(e_missing_cfg.exception.code, "relay_error")
        self.assertIn("missing_a2a_ipc_config", str(e_missing_cfg.exception))

        # 3b) P1 Review #6569783425 — Malformed a2aIpcConfig rejected by REAL options.js
        for bad_cfg in (
            {
                "base_url": "http://127.0.0.1:9000@attacker.example",
                "endpoint": webui_ipc.endpoint,
                "principal": webui_ipc.principal,
                "session_id": webui_ipc.session_id,
                "session_binding": webui_ipc.session_binding,
            },
            {
                "base_url": cp_base_url,
                "endpoint": webui_ipc.endpoint,
                "principal": webui_ipc.principal,
                "session_id": "",
                "session_binding": webui_ipc.session_binding,
            },
            {
                "base_url": cp_base_url,
                "endpoint": webui_ipc.endpoint,
                "principal": webui_ipc.principal,
                "session_id": webui_ipc.session_id,
                "session_binding": "too_short",
            },
        ):
            bad_res = _provision_via_options(bad_cfg)
            self.assertFalse(bad_res["ok"])

        # 3c) Provision valid enrolled session via REAL options.js (TRUSTED_CONTEXTS)
        prov = _provision_via_options(
            {
                "base_url": cp_base_url,
                "endpoint": webui_ipc.endpoint,
                "principal": webui_ipc.principal,
                "session_id": webui_ipc.session_id,
                "session_binding": webui_ipc.session_binding,
                "transport_id": webui_ipc.transport_id,
            }
        )
        self.assertTrue(prov["ok"])
        self.assertEqual(prov["access_level"], "TRUSTED_CONTEXTS")

        # 4) FULL 4-LAYER PRODUCTION E2E using REAL options.js-provisioned session!
        # Delivered strictly via MV3 isolated-world chrome.tabs.sendMessage({ frameId: 0 }) — ZERO Runtime.evaluate!
        dispatched = real_adapter.dispatch_wakeup(
            message_id=msg_id,
            target_tab_id=real_tab_id,
            target_url=target_url,
            document_binding_id=real_binding,
        )
        self.assertEqual(dispatched["status"], "DISPATCHED")
        node_proc.stdin.write(json.dumps({"cmd": "get_eval_count"}) + "\n")
        node_proc.stdin.flush()
        self.assertEqual(json.loads(node_proc.stdout.readline())["count"], 0)
        node_proc.stdin.write(
            json.dumps({"cmd": "spoof_tab_sender", "tab_id": real_tab_id, "hint": dispatched["hint"]}) + "\n"
        )
        node_proc.stdin.flush()
        spoof_resp = json.loads(node_proc.stdout.readline())["resp"]
        self.assertFalse(spoof_resp["delivered"])
        self.assertEqual(spoof_resp["error"], "untrusted_sender")
        receipt = dispatched["delivery_receipt"]
        self.assertTrue(receipt["delivered"])
        self.assertEqual(receipt["receiver_agent_id"], "webui")
        self.assertEqual(receipt["control_plane_status"], "REVALIDATED_AND_ACKED")

        acked_row = real_adapter.ledger.get_acked_delivery(message_id=msg_id, target_agent_id="webui")
        self.assertIsNotNone(acked_row)
        self.assertEqual(acked_row["wakeup_id"], dispatched["wakeup_id"])
        with closing(sqlite3.connect(store.db_path)) as chk:
            nonce_cnt = chk.execute(
                "SELECT COUNT(*) FROM a2a_used_wakeup_nonces WHERE message_id=?", (msg_id,)
            ).fetchone()[0]
        self.assertEqual(nonce_cnt, 1)

        # 5) P1 Review #6569783425 — Revoked enrollment after provisioning MUST fail closed!
        now2 = float(store.clock())
        msg_id_2 = str(uuid.uuid4())
        agy_ipc.submit_message(
            {
                "schema_version": CONTRACT_VERSION,
                "message_id": msg_id_2,
                "correlation_id": task["correlation_id"],
                "task_id": "T-P2-1",
                "sender_id": "agy",
                "target_id": "webui",
                "msg_type": "PROGRESS",
                "sequence": 2,
                "created_at": _iso(now2),
                "expires_at": _iso(now2 + 600),
                "repo": REPO,
                "pr_number": 28,
                "exact_sha": SHA_1,
                "payload": {"content_type": "application/json", "body": {"step": 2}},
            }
        )
        store.revoke_pair_enrollment(enr1["enrollment_id"], reason="revoked_after_provisioning")
        with self.assertRaises(WakeupError) as e_rev_sess:
            real_adapter.dispatch_wakeup(
                message_id=msg_id_2,
                target_tab_id=real_tab_id,
                target_url=target_url,
                document_binding_id=real_binding,
            )
        self.assertEqual(e_rev_sess.exception.code, "relay_error")
        self.assertIn("authority_denied", str(e_rev_sess.exception))
        self.assertIsNone(real_adapter.ledger.get_acked_delivery(message_id=msg_id_2, target_agent_id="webui"))


if __name__ == "__main__":
    unittest.main()
