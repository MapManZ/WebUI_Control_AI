"""Regression, adversarial, concurrency, persistence, CLI, and cross-transport tests
for explicit conversation-pair enrollment and session binding (Issue #5).

Stdlib tests run under Python 3.14 (zero pip dependencies).
The cross-transport signed HTTP + stdio test runs automatically when optional
HTTP dependencies (mcp, PyJWT, cryptography) are installed (e.g. .runtime/mcp-venv).
"""
from __future__ import annotations

import asyncio
import concurrent.futures
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from task_store import TaskError, TaskStore
import enroll_pair


ROOT = Path(__file__).resolve().parent
MCP_SCRIPT = ROOT / "cross_context_mcp.py"
HAS_HTTP_DEPS = all(
    importlib.util.find_spec(mod) is not None for mod in ("mcp", "jwt", "cryptography")
)


class Clock:
    def __init__(self, start: float = 1_700_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def enroll_active_pair(
    store: TaskStore,
    endpoint_a: str = "chat.parent",
    principal_a: str = "oauth:parent-client|alice",
    endpoint_b: str = "chat.child",
    principal_b: str = "oauth:child-client|bob",
    *,
    challenge_ttl_seconds: int = 300,
    session_ttl_seconds: int = 3600,
    label: str = "pair-test",
) -> dict:
    created = store.create_pair_enrollment(
        endpoint_a,
        principal_a,
        endpoint_b,
        principal_b,
        challenge_ttl_seconds=challenge_ttl_seconds,
        session_ttl_seconds=session_ttl_seconds,
        label=label,
    )
    conf_a = store.confirm_pair_enrollment(
        endpoint_a, principal_a, created["enrollment_id"], created["challenge_a"]
    )
    conf_b = store.confirm_pair_enrollment(
        endpoint_b, principal_b, created["enrollment_id"], created["challenge_b"]
    )
    return {
        "enrollment_id": created["enrollment_id"],
        "session_id": created["session_id"],
        "challenge_a": created["challenge_a"],
        "challenge_b": created["challenge_b"],
        "binding_a": conf_a["session_binding"],
        "binding_b": conf_b["session_binding"],
        "endpoint_a": endpoint_a,
        "principal_a": principal_a,
        "endpoint_b": endpoint_b,
        "principal_b": principal_b,
        "activated": conf_b,
    }


class PairEnrollmentCoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "enroll.sqlite3"
        self.clock = Clock()
        self.store = TaskStore(
            self.path,
            clock=self.clock,
            task_ttl_seconds=1000,
            lease_seconds=60,
            max_pending_per_owner=10,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def assert_err(self, code: str, fn, *args, **kwargs):
        with self.assertRaises(TaskError) as ctx:
            fn(*args, **kwargs)
        self.assertEqual(ctx.exception.code, code)

    def test_01_bilateral_enrollment_and_bound_exchange_lifecycle(self):
        created = self.store.create_pair_enrollment(
            "chat.parent", "oauth:parent-client|alice",
            "chat.child", "oauth:child-client|bob",
            label="review-pair",
        )
        self.assertEqual(created["status"], "pending")
        self.assertNotEqual(created["challenge_a"], created["challenge_b"])

        # Side A confirms -> pending_peer (NOT active yet)
        conf_a = self.store.confirm_pair_enrollment(
            "chat.parent", "oauth:parent-client|alice",
            created["enrollment_id"], created["challenge_a"],
        )
        self.assertEqual(conf_a["status"], "pending_peer")
        self.assertTrue(conf_a["side_a_confirmed"])
        self.assertFalse(conf_a["side_b_confirmed"])
        binding_a = conf_a["session_binding"]

        # Unilateral confirmation MUST fail closed for task exchange
        self.assert_err(
            "enrollment_not_active",
            self.store.submit_task,
            "chat.parent", "chat.child", "too early", "k-early",
            principal="oauth:parent-client|alice",
            session_id=created["session_id"],
            session_binding=binding_a,
        )

        # Side B confirms -> active
        conf_b = self.store.confirm_pair_enrollment(
            "chat.child", "oauth:child-client|bob",
            created["enrollment_id"], created["challenge_b"],
        )
        self.assertEqual(conf_b["status"], "active")
        self.assertTrue(conf_b["side_a_confirmed"])
        self.assertTrue(conf_b["side_b_confirmed"])
        binding_b = conf_b["session_binding"]
        self.assertNotEqual(binding_a, binding_b)

        # Status check returns metadata only (no secrets/hashes)
        status_a = self.store.get_enrollment_status(
            "chat.parent", "oauth:parent-client|alice", created["enrollment_id"]
        )
        self.assertEqual(status_a["status"], "active")
        for forbidden in ("challenge_a", "challenge_b", "challenge_a_hash", "binding_a_hash", "session_binding"):
            self.assertNotIn(forbidden, status_a)

        # Bound roundtrip: submit -> list -> claim -> publish -> read
        auth_a = {
            "principal": "oauth:parent-client|alice",
            "session_id": created["session_id"],
            "session_binding": binding_a,
        }
        auth_b = {
            "principal": "oauth:child-client|bob",
            "session_id": created["session_id"],
            "session_binding": binding_b,
        }
        task = self.store.submit_task("chat.parent", "chat.child", "Analyze PR", "k1", **auth_a)
        self.assertEqual(task["enrollment_id"], created["enrollment_id"])
        self.assertEqual(task["session_id"], created["session_id"])

        inbox = self.store.list_pending("chat.child", **auth_b)
        self.assertEqual([t["task_id"] for t in inbox], [task["task_id"]])
        claimed = self.store.claim_task("chat.child", task["task_id"], 0, **auth_b)
        published = self.store.publish_result("chat.child", task["task_id"], "Untrusted text reply", 1, **auth_b)
        self.assertEqual(published["status"], "completed")
        read = self.store.read_task("chat.parent", task["task_id"], **auth_a)
        self.assertEqual(read["result"], "Untrusted text reply")

        # Bound fail_task and cancel_task also work
        t2 = self.store.submit_task("chat.parent", "chat.child", "Task 2", "k2", **auth_a)
        self.store.claim_task("chat.child", t2["task_id"], 0, **auth_b)
        failed = self.store.fail_task("chat.child", t2["task_id"], "context_limit", 1, **auth_b)
        self.assertEqual(failed["status"], "failed")

        t3 = self.store.submit_task("chat.parent", "chat.child", "Task 3", "k3", **auth_a)
        cancelled = self.store.cancel_task("chat.parent", t3["task_id"], 0, **auth_a)
        self.assertEqual(cancelled["status"], "cancelled")

        # Ledger secret hygiene: raw SQLite must NEVER contain plaintext challenges or binding tokens
        con = sqlite3.connect(self.path)
        try:
            dump = "\n".join(con.iterdump())
        finally:
            con.close()
        for secret in (created["challenge_a"], created["challenge_b"], binding_a, binding_b):
            self.assertNotIn(secret, dump)

    def test_02_negative_principal_endpoint_replay_expiry_revocation_and_mismatch(self):
        # Un-enrolled / missing session binding fails closed by default
        self.assert_err(
            "session_binding_required",
            self.store.submit_task,
            "chat.parent", "chat.child", "unbound", "k-unbound",
        )
        self.assert_err(
            "session_binding_required",
            self.store.list_pending,
            "chat.child",
        )

        # Create pending enrollment and test wrong principal / wrong endpoint / wrong challenge
        pending = self.store.create_pair_enrollment(
            "chat.parent", "oauth:parent-client|alice",
            "chat.child", "oauth:child-client|bob",
            challenge_ttl_seconds=120,
            session_ttl_seconds=300,
        )
        self.assert_err(
            "principal_mismatch",
            self.store.confirm_pair_enrollment,
            "chat.parent", "oauth:parent-client|mallory",
            pending["enrollment_id"], pending["challenge_a"],
        )
        self.assert_err(
            "principal_mismatch",
            self.store.confirm_pair_enrollment,
            "chat.parent", "local:chat.parent",
            pending["enrollment_id"], pending["challenge_a"],
        )
        self.assert_err(
            "enrollment_denied",
            self.store.confirm_pair_enrollment,
            "chat.outsider", "oauth:parent-client|alice",
            pending["enrollment_id"], pending["challenge_a"],
        )
        # Side A presenting Side B's challenge fails closed
        self.assert_err(
            "invalid_challenge",
            self.store.confirm_pair_enrollment,
            "chat.parent", "oauth:parent-client|alice",
            pending["enrollment_id"], pending["challenge_b"],
        )

        # Confirm Side A once, then replay challenge_a -> rejected
        conf_a = self.store.confirm_pair_enrollment(
            "chat.parent", "oauth:parent-client|alice",
            pending["enrollment_id"], pending["challenge_a"],
        )
        self.assert_err(
            "challenge_replayed",
            self.store.confirm_pair_enrollment,
            "chat.parent", "oauth:parent-client|alice",
            pending["enrollment_id"], pending["challenge_a"],
        )

        # Expired challenge cannot confirm Side B
        self.clock.advance(121)
        self.assert_err(
            "challenge_expired",
            self.store.confirm_pair_enrollment,
            "chat.child", "oauth:child-client|bob",
            pending["enrollment_id"], pending["challenge_b"],
        )
        self.assertEqual(
            self.store.get_enrollment_status(
                "chat.parent", "oauth:parent-client|alice", pending["enrollment_id"]
            )["status"],
            "expired",
        )

        # Fresh active enrollment for runtime boundary checks
        pair = enroll_active_pair(self.store, session_ttl_seconds=300)
        auth_a = {"principal": pair["principal_a"], "session_id": pair["session_id"], "session_binding": pair["binding_a"]}
        auth_b = {"principal": pair["principal_b"], "session_id": pair["session_id"], "session_binding": pair["binding_b"]}

        # Wrong principal with valid session_binding -> rejected
        self.assert_err(
            "principal_mismatch",
            self.store.submit_task,
            "chat.parent", "chat.child", "spoof", "k-spoof-p",
            principal="oauth:other-client|alice",
            session_id=pair["session_id"],
            session_binding=pair["binding_a"],
        )
        # Wrong target endpoint (not enrolled peer) -> rejected
        self.assert_err(
            "endpoint_mismatch",
            self.store.submit_task,
            "chat.parent", "chat.other", "wrong peer", "k-wrong-peer",
            **auth_a,
        )
        # Un-enrolled endpoint with valid session_id -> rejected
        self.assert_err(
            "endpoint_mismatch",
            self.store.list_pending,
            "chat.other",
            principal=pair["principal_b"],
            session_id=pair["session_id"],
            session_binding=pair["binding_b"],
        )
        # Swapped endpoint binding (Side B presenting Side A's binding) -> rejected
        self.assert_err(
            "invalid_session_binding",
            self.store.list_pending,
            "chat.child",
            principal=pair["principal_b"],
            session_id=pair["session_id"],
            session_binding=pair["binding_a"],
        )
        # Outsider inspecting enrollment status -> not_found (zero leak)
        self.assert_err(
            "enrollment_not_found",
            self.store.get_enrollment_status,
            "chat.parent", "oauth:evil|alice", pair["enrollment_id"],
        )

        # Submit & claim task in Session 1, then REVOKE enrollment mid-flight
        task1 = self.store.submit_task("chat.parent", "chat.child", "Active task", "k-s1", **auth_a)
        self.store.claim_task("chat.child", task1["task_id"], 0, **auth_b)
        revoked = self.store.revoke_pair_enrollment(pair["enrollment_id"], reason="operator_stop")
        self.assertEqual(revoked["status"], "revoked")

        # Post-revocation: every operation fails closed immediately
        self.assert_err("enrollment_revoked", self.store.submit_task, "chat.parent", "chat.child", "after", "k-after", **auth_a)
        self.assert_err("enrollment_revoked", self.store.list_pending, "chat.child", **auth_b)
        self.assert_err("enrollment_revoked", self.store.read_task, "chat.parent", task1["task_id"], **auth_a)
        self.assert_err("enrollment_revoked", self.store.publish_result, "chat.child", task1["task_id"], "late", 1, **auth_b)
        self.assert_err("enrollment_revoked", self.store.fail_task, "chat.child", task1["task_id"], "late_err", 1, **auth_b)
        self.assert_err("enrollment_revoked", self.store.cancel_task, "chat.parent", task1["task_id"], 1, **auth_a)

        # Re-enroll fresh Session 2 for the same endpoint pair: MUST NOT access Session 1's tasks!
        pair2 = enroll_active_pair(self.store, session_ttl_seconds=120)
        auth_a2 = {"principal": pair2["principal_a"], "session_id": pair2["session_id"], "session_binding": pair2["binding_a"]}
        auth_b2 = {"principal": pair2["principal_b"], "session_id": pair2["session_id"], "session_binding": pair2["binding_b"]}
        self.assertEqual(self.store.list_pending("chat.child", **auth_b2), [])
        self.assert_err("session_binding_mismatch", self.store.read_task, "chat.parent", task1["task_id"], **auth_a2)
        self.assert_err("session_binding_mismatch", self.store.publish_result, "chat.child", task1["task_id"], "hijack", 1, **auth_b2)
        self.assert_err("session_binding_mismatch", self.store.cancel_task, "chat.parent", task1["task_id"], 1, **auth_a2)
        # Replaying Session 1's idempotency key in Session 2 must conflict, NOT leak task1
        self.assert_err("idempotency_conflict", self.store.submit_task, "chat.parent", "chat.child", "Active task", "k-s1", **auth_a2)

        # Session 2 expiry fails closed
        self.clock.advance(121)
        self.assert_err("session_expired", self.store.submit_task, "chat.parent", "chat.child", "expired", "k-exp", **auth_a2)
        self.assert_err("session_expired", self.store.list_pending, "chat.child", **auth_b2)

    def test_03_concurrent_enrollment_races_and_challenge_replay(self):
        # 1) Concurrent replay of the exact same challenge_a -> exactly 1 winner
        enr = self.store.create_pair_enrollment(
            "chat.parent", "oauth:parent-client|alice",
            "chat.child", "oauth:child-client|bob",
        )
        barrier = threading.Barrier(6)

        def confirm_a(_):
            s = TaskStore(self.path, clock=self.clock)
            barrier.wait(timeout=5)
            try:
                res = s.confirm_pair_enrollment(
                    "chat.parent", "oauth:parent-client|alice",
                    enr["enrollment_id"], enr["challenge_a"],
                )
                return ("ok", res["status"])
            except TaskError as exc:
                return ("err", exc.code)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            outcomes = list(pool.map(confirm_a, range(6)))
        self.assertEqual(outcomes.count(("ok", "pending_peer")), 1)
        self.assertEqual(outcomes.count(("err", "challenge_replayed")), 5)

        # 2) Competing pending enrollments (including reversed endpoint ordering B, A)
        #    confirming concurrently -> at most ONE active binding exists in SQLite!
        enr2 = self.store.create_pair_enrollment(
            "chat.child", "oauth:child-client|bob",
            "chat.parent", "oauth:parent-client|alice",
        )
        enr3 = self.store.create_pair_enrollment(
            "chat.parent", "oauth:parent-client|alice",
            "chat.child", "oauth:child-client|bob",
        )
        # Pre-confirm one side of enr2 and enr3 so all 3 race on the final confirmation
        self.store.confirm_pair_enrollment(
            "chat.child", "oauth:child-client|bob", enr2["enrollment_id"], enr2["challenge_a"]
        )
        self.store.confirm_pair_enrollment(
            "chat.parent", "oauth:parent-client|alice", enr3["enrollment_id"], enr3["challenge_a"]
        )

        race_barrier = threading.Barrier(3)
        final_confirmations = [
            ("chat.child", "oauth:child-client|bob", enr["enrollment_id"], enr["challenge_b"]),
            ("chat.parent", "oauth:parent-client|alice", enr2["enrollment_id"], enr2["challenge_b"]),
            ("chat.child", "oauth:child-client|bob", enr3["enrollment_id"], enr3["challenge_b"]),
        ]

        def race_activate(spec):
            ep, pr, eid, ch = spec
            s = TaskStore(self.path, clock=self.clock)
            race_barrier.wait(timeout=5)
            try:
                res = s.confirm_pair_enrollment(ep, pr, eid, ch)
                return ("active", res["enrollment_id"])
            except TaskError as exc:
                return ("err", exc.code)

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            race_results = list(pool.map(race_activate, final_confirmations))
        winners = [r for r in race_results if r[0] == "active"]
        losers = [r for r in race_results if r[0] == "err"]
        self.assertEqual(len(winners), 1, race_results)
        self.assertEqual(len(losers), 2, race_results)
        self.assertTrue(all(code == "enrollment_conflict" for _, code in losers), losers)

        active_rows = self.store.list_enrollments(status="active")
        self.assertEqual(len(active_rows), 1)
        self.assertEqual(active_rows[0]["enrollment_id"], winners[0][1])

        # Creating a new enrollment while one is active is rejected
        self.assert_err(
            "enrollment_conflict",
            self.store.create_pair_enrollment,
            "chat.parent", "oauth:parent-client|alice",
            "chat.child", "oauth:child-client|bob",
        )

    def test_04_restart_persistence_and_legacy_migration_no_silent_trust(self):
        # Create a legacy unbound task via explicit legacy rollback mode
        legacy_store = TaskStore(self.path, clock=self.clock, require_session_binding=False)
        legacy_task = legacy_store.submit_task("chat.parent", "chat.child", "legacy msg", "k-legacy")
        self.assertIsNone(legacy_task["enrollment_id"])
        self.assertIsNone(legacy_task["session_id"])

        # Reopen in default fail-closed bound mode and enroll the same pair
        bound_store = TaskStore(self.path, clock=self.clock)
        pair = enroll_active_pair(bound_store)
        auth_a = {"principal": pair["principal_a"], "session_id": pair["session_id"], "session_binding": pair["binding_a"]}
        auth_b = {"principal": pair["principal_b"], "session_id": pair["session_id"], "session_binding": pair["binding_b"]}

        # Legacy unbound task MUST NOT be silently trusted or visible in bound session
        self.assertEqual(bound_store.list_pending("chat.child", **auth_b), [])
        self.assert_err("session_binding_mismatch", bound_store.read_task, "chat.parent", legacy_task["task_id"], **auth_a)
        self.assert_err("session_binding_mismatch", bound_store.claim_task, "chat.child", legacy_task["task_id"], 0, **auth_b)

        # Bound task survives restart AND cannot be read even if legacy rollback mode is turned on
        bound_task = bound_store.submit_task("chat.parent", "chat.child", "bound msg", "k-bound", **auth_a)
        restarted = TaskStore(self.path, clock=self.clock)
        self.assertEqual(restarted.read_task("chat.parent", bound_task["task_id"], **auth_a)["message"], "bound msg")

        rollback_store = TaskStore(self.path, clock=self.clock, require_session_binding=False)
        self.assert_err("session_binding_required", rollback_store.read_task, "chat.parent", bound_task["task_id"])
        self.assertEqual(
            [t["task_id"] for t in rollback_store.list_pending("chat.child")],
            [legacy_task["task_id"]],
        )

        # Revoke and verify revocation persists across restart
        restarted.revoke_pair_enrollment(pair["enrollment_id"], reason="restart_test")
        restarted2 = TaskStore(self.path, clock=self.clock)
        self.assert_err("enrollment_revoked", restarted2.read_task, "chat.parent", bound_task["task_id"], **auth_a)
        with restarted2._read() as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_05_operator_cli_create_confirm_binding_file_status_list_revoke(self):
        binding_file = Path(self.tmp.name) / "parent.binding"
        # Create via CLI subprocess
        p_create = subprocess.run(
            [
                sys.executable, str(ROOT / "enroll_pair.py"), "create",
                "--db", str(self.path),
                "--endpoint-a", "chat.parent", "--principal-a", "local:chat.parent",
                "--endpoint-b", "chat.child", "--principal-b", "local:chat.child",
                "--label", "cli-test",
            ],
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(p_create.returncode, 0, p_create.stderr)
        created = json.loads(p_create.stdout)

        # Pre-existing file must fail BEFORE consuming the single-use challenge
        existing_file = Path(self.tmp.name) / "already.exists"
        existing_file.write_text("do-not-overwrite", encoding="utf-8")
        p_fail = subprocess.run(
            [
                sys.executable, str(ROOT / "enroll_pair.py"), "confirm",
                "--db", str(self.path),
                "--enrollment-id", created["enrollment_id"],
                "--endpoint", "chat.parent", "--principal", "local:chat.parent",
                "--challenge-stdin", "--write-binding-file", str(existing_file),
            ],
            input=created["challenge_a"] + "\n",
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(p_fail.returncode, 2)
        self.assertEqual(existing_file.read_text(encoding="utf-8"), "do-not-overwrite")

        # Valid confirm via stdin writes binding file and omits secret from stdout
        p_conf_a = subprocess.run(
            [
                sys.executable, str(ROOT / "enroll_pair.py"), "confirm",
                "--db", str(self.path),
                "--enrollment-id", created["enrollment_id"],
                "--endpoint", "chat.parent", "--principal", "local:chat.parent",
                "--challenge-stdin", "--write-binding-file", str(binding_file),
            ],
            input=created["challenge_a"] + "\n",
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(p_conf_a.returncode, 0, p_conf_a.stderr)
        conf_a = json.loads(p_conf_a.stdout)
        self.assertNotIn("session_binding", conf_a)
        self.assertTrue(binding_file.is_file())
        self.assertGreaterEqual(len(binding_file.read_text(encoding="utf-8").strip()), 32)

        # Confirm Side B -> active
        p_conf_b = subprocess.run(
            [
                sys.executable, str(ROOT / "enroll_pair.py"), "confirm",
                "--db", str(self.path),
                "--enrollment-id", created["enrollment_id"],
                "--endpoint", "chat.child", "--principal", "local:chat.child",
                "--challenge-stdin",
            ],
            input=created["challenge_b"] + "\n",
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(p_conf_b.returncode, 0, p_conf_b.stderr)
        self.assertEqual(json.loads(p_conf_b.stdout)["status"], "active")

        # List & revoke via CLI
        p_list = subprocess.run(
            [sys.executable, str(ROOT / "enroll_pair.py"), "list", "--db", str(self.path), "--status", "active"],
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(p_list.returncode, 0, p_list.stderr)
        self.assertEqual(len(json.loads(p_list.stdout)), 1)

        p_rev = subprocess.run(
            [
                sys.executable, str(ROOT / "enroll_pair.py"), "revoke",
                "--db", str(self.path),
                "--enrollment-id", created["enrollment_id"],
                "--reason", "cli_done",
            ],
            capture_output=True, text=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(p_rev.returncode, 0, p_rev.stderr)
        self.assertEqual(json.loads(p_rev.stdout)["status"], "revoked")

    def test_06_read_paths_atomic_with_revocation_both_directions(self):
        """Deterministic P1 regression: list_pending(), read_task(), and multi-statement
        read paths must linearize atomically with revoke_pair_enrollment() in BOTH orders.

        - Direction 1 (read-first): pause reader strictly between _verify_bound_session()
          and the subsequent task SELECT while a concurrent thread invokes
          revoke_pair_enrollment(). Under _serialized_read() (BEGIN IMMEDIATE), revocation
          MUST block until the read completes and releases its transaction (it cannot commit
          mid-read), and any subsequent read immediately fails with enrollment_revoked.
        - Direction 2 (revoke-first): pause revoke_pair_enrollment() inside its BEGIN
          IMMEDIATE transaction (after UPDATE status='revoked', before COMMIT) while
          concurrent read_task(), list_pending(), and enrollment_event_types() start.
          All readers MUST block until revocation commits; read_task() and list_pending()
          MUST fail closed with enrollment_revoked and return zero task data, while
          enrollment_event_types() observes the committed 'revoked' event atomically.
        """
        # --- Direction 1: read-first blocks concurrent revocation from committing mid-read ---
        for mode in ("read_task", "list_pending"):
            with self.subTest(direction="read_first", mode=mode):
                pair = enroll_active_pair(self.store, label=f"d1-{mode}")
                auth_a = {
                    "principal": pair["principal_a"],
                    "session_id": pair["session_id"],
                    "session_binding": pair["binding_a"],
                }
                auth_b = {
                    "principal": pair["principal_b"],
                    "session_id": pair["session_id"],
                    "session_binding": pair["binding_b"],
                }
                task = self.store.submit_task(
                    "chat.parent", "chat.child", f"payload-{mode}", f"k-d1-{mode}", **auth_a
                )

                reader_store = TaskStore(self.path, clock=self.clock)
                revoker_store = TaskStore(self.path, clock=self.clock)

                validated = threading.Event()
                allow_task_select = threading.Event()
                revoker_started = threading.Event()
                revoker_done = threading.Event()
                revoker_committed_before_select = []
                revoker_error = []

                orig_verify = reader_store._verify_bound_session
                orig_visible = reader_store._visible

                def hooked_verify(*args, **kwargs):
                    res = orig_verify(*args, **kwargs)
                    validated.set()
                    self.assertTrue(
                        allow_task_select.wait(timeout=5),
                        "Timed out waiting to resume task SELECT",
                    )
                    return res

                def hooked_visible(row):
                    # Runs AFTER task SELECT and STILL INSIDE _serialized_read() BEFORE ROLLBACK.
                    revoker_committed_before_select.append(revoker_done.is_set())
                    return orig_visible(row)

                reader_store._verify_bound_session = hooked_verify
                reader_store._visible = hooked_visible

                def run_revoke():
                    self.assertTrue(validated.wait(timeout=5))
                    revoker_started.set()
                    try:
                        revoker_store.revoke_pair_enrollment(
                            pair["enrollment_id"], reason="concurrent_d1"
                        )
                    except BaseException as exc:  # pragma: no cover - assertion path
                        revoker_error.append(exc)
                    finally:
                        revoker_done.set()

                revoker_thread = threading.Thread(target=run_revoke, daemon=True)
                revoker_thread.start()

                reader_result = {}

                def run_reader():
                    try:
                        if mode == "read_task":
                            reader_result["value"] = reader_store.read_task(
                                "chat.parent", task["task_id"], **auth_a
                            )
                        else:
                            reader_result["value"] = reader_store.list_pending(
                                "chat.child", **auth_b
                            )
                    except BaseException as exc:  # pragma: no cover - assertion path
                        reader_result["error"] = exc

                reader_thread = threading.Thread(target=run_reader, daemon=True)
                reader_thread.start()

                self.assertTrue(validated.wait(timeout=5))
                self.assertTrue(revoker_started.wait(timeout=5))
                # While reader is paused right between validation and task SELECT,
                # revocation MUST remain blocked by BEGIN IMMEDIATE and NOT commit.
                self.assertFalse(
                    revoker_done.wait(timeout=0.25),
                    f"revoke_pair_enrollment() committed mid-{mode} between validation and task SELECT!",
                )

                # Resume reader -> completes task SELECT before revocation commits.
                allow_task_select.set()
                reader_thread.join(timeout=5)
                revoker_thread.join(timeout=5)
                self.assertFalse(reader_thread.is_alive())
                self.assertFalse(revoker_thread.is_alive())
                self.assertEqual(revoker_error, [])
                self.assertNotIn("error", reader_result)

                # Confirm reader completed BEFORE revocation committed, and returned valid pre-revoke data.
                self.assertEqual(revoker_committed_before_select, [False])
                if mode == "read_task":
                    self.assertEqual(reader_result["value"]["task_id"], task["task_id"])
                else:
                    self.assertEqual([t["task_id"] for t in reader_result["value"]], [task["task_id"]])

                # Immediately after revocation linearized, every read fails closed.
                self.assert_err("enrollment_revoked", self.store.read_task, "chat.parent", task["task_id"], **auth_a)
                self.assert_err("enrollment_revoked", self.store.list_pending, "chat.child", **auth_b)

        # --- Direction 2: revoke-first blocks concurrent read_task(), list_pending(), and event reads ---
        pair2 = enroll_active_pair(self.store, label="d2-revoke-first")
        auth_a2 = {
            "principal": pair2["principal_a"],
            "session_id": pair2["session_id"],
            "session_binding": pair2["binding_a"],
        }
        auth_b2 = {
            "principal": pair2["principal_b"],
            "session_id": pair2["session_id"],
            "session_binding": pair2["binding_b"],
        }
        task2 = self.store.submit_task(
            "chat.parent", "chat.child", "payload-d2", "k-d2", **auth_a2
        )

        revoker_store2 = TaskStore(self.path, clock=self.clock)
        reader_read_store = TaskStore(self.path, clock=self.clock)
        reader_list_store = TaskStore(self.path, clock=self.clock)
        reader_status_store = TaskStore(self.path, clock=self.clock)
        reader_events_store = TaskStore(self.path, clock=self.clock)

        revoke_in_tx = threading.Event()
        allow_revoke_commit = threading.Event()
        orig_enr_event = revoker_store2._enrollment_event

        def hooked_enr_event(*args, **kwargs):
            orig_enr_event(*args, **kwargs)
            revoke_in_tx.set()
            self.assertTrue(
                allow_revoke_commit.wait(timeout=5),
                "Timed out waiting to commit revocation",
            )

        revoker_store2._enrollment_event = hooked_enr_event

        revoke_outcome = {}

        def run_revoke2():
            try:
                revoke_outcome["value"] = revoker_store2.revoke_pair_enrollment(
                    pair2["enrollment_id"], reason="concurrent_d2"
                )
            except BaseException as exc:  # pragma: no cover - assertion path
                revoke_outcome["error"] = exc

        revoker_t2 = threading.Thread(target=run_revoke2, daemon=True)
        revoker_t2.start()
        self.assertTrue(revoke_in_tx.wait(timeout=5))

        started_events = {
            "read_task": threading.Event(),
            "list_pending": threading.Event(),
            "enrollment_status": threading.Event(),
            "enrollment_events": threading.Event(),
        }
        done_events = {
            "read_task": threading.Event(),
            "list_pending": threading.Event(),
            "enrollment_status": threading.Event(),
            "enrollment_events": threading.Event(),
        }
        outcomes = {}

        def run_concurrent_read_task():
            started_events["read_task"].set()
            try:
                outcomes["read_task"] = (
                    "ok",
                    reader_read_store.read_task("chat.parent", task2["task_id"], **auth_a2),
                )
            except TaskError as exc:
                outcomes["read_task"] = ("err", exc.code)
            finally:
                done_events["read_task"].set()

        def run_concurrent_list_pending():
            started_events["list_pending"].set()
            try:
                outcomes["list_pending"] = (
                    "ok",
                    reader_list_store.list_pending("chat.child", **auth_b2),
                )
            except TaskError as exc:
                outcomes["list_pending"] = ("err", exc.code)
            finally:
                done_events["list_pending"].set()

        def run_concurrent_enr_status():
            started_events["enrollment_status"].set()
            try:
                outcomes["enrollment_status"] = (
                    "ok",
                    reader_status_store.get_enrollment_status(
                        "chat.parent", pair2["principal_a"], pair2["enrollment_id"]
                    )["status"],
                )
            except TaskError as exc:  # pragma: no cover - assertion path
                outcomes["enrollment_status"] = ("err", exc.code)
            finally:
                done_events["enrollment_status"].set()

        def run_concurrent_enr_events():
            started_events["enrollment_events"].set()
            try:
                outcomes["enrollment_events"] = (
                    "ok",
                    reader_events_store.enrollment_event_types(pair2["enrollment_id"]),
                )
            except TaskError as exc:  # pragma: no cover - assertion path
                outcomes["enrollment_events"] = ("err", exc.code)
            finally:
                done_events["enrollment_events"].set()

        threads = [
            threading.Thread(target=run_concurrent_read_task, daemon=True),
            threading.Thread(target=run_concurrent_list_pending, daemon=True),
            threading.Thread(target=run_concurrent_enr_status, daemon=True),
            threading.Thread(target=run_concurrent_enr_events, daemon=True),
        ]
        for t in threads:
            t.start()
        for ev in started_events.values():
            self.assertTrue(ev.wait(timeout=5))

        # While revoke_pair_enrollment holds BEGIN IMMEDIATE, NONE of the serialized
        # readers may bypass it via a pre-revocation WAL snapshot!
        self.assertFalse(done_events["read_task"].wait(timeout=0.2))
        self.assertFalse(done_events["list_pending"].is_set())
        self.assertFalse(done_events["enrollment_status"].is_set())
        self.assertFalse(done_events["enrollment_events"].is_set())

        # Let revocation commit -> all readers unblock and observe the revoked state atomically.
        allow_revoke_commit.set()
        revoker_t2.join(timeout=5)
        for t in threads:
            t.join(timeout=5)
            self.assertFalse(t.is_alive())

        self.assertNotIn("error", revoke_outcome)
        self.assertEqual(revoke_outcome["value"]["status"], "revoked")
        self.assertEqual(outcomes["read_task"], ("err", "enrollment_revoked"))
        self.assertEqual(outcomes["list_pending"], ("err", "enrollment_revoked"))
        self.assertEqual(outcomes["enrollment_status"], ("ok", "revoked"))
        self.assertEqual(outcomes["enrollment_events"][0], "ok")
        self.assertEqual(outcomes["enrollment_events"][1][-1], "revoked")

        # Multi-statement task event_types() also runs cleanly inside _serialized_read()
        self.assertEqual(
            self.store.event_types("chat.parent", task2["task_id"]),
            ["submitted"],
        )


@unittest.skipUnless(HAS_HTTP_DEPS, "Optional HTTP MCP/JWT dependencies not installed in this interpreter")
class CrossTransportEnrollmentTests(unittest.IsolatedAsyncioTestCase):
    """Real stdio (local:chat.parent) <-> real signed HTTP OAuth (oauth:child-client|bob)."""

    @classmethod
    def setUpClass(cls):
        import jwt
        from cryptography.hazmat.primitives.asymmetric import rsa

        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(cls.key.public_key()))
        jwk.update(kid="enroll-key", alg="RS256", use="sig")
        body = json.dumps({"keys": [jwk]}).encode("utf-8")

        class JWKSHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/jwks":
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        cls.jwks = ThreadingHTTPServer(("127.0.0.1", 0), JWKSHandler)
        cls.addClassCleanup(cls.jwks.server_close)
        cls.jwks_thread = threading.Thread(target=cls.jwks.serve_forever, daemon=True)
        cls.jwks_thread.start()
        cls.addClassCleanup(cls.jwks_thread.join, 5)
        cls.addClassCleanup(cls.jwks.shutdown)

        runtime = ROOT / ".runtime"
        runtime.mkdir(exist_ok=True)
        cls.tmp = tempfile.TemporaryDirectory(prefix="xtransport-enroll-", dir=runtime)
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.db = str(Path(cls.tmp.name) / "shared.sqlite3")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            cls.port = sock.getsockname()[1]
        cls.url = f"http://127.0.0.1:{cls.port}/mcp"
        env = os.environ.copy()
        env.update(
            CROSS_CONTEXT_TEST_FIXTURE="1",
            CROSS_CONTEXT_TEST_DB=cls.db,
            CROSS_CONTEXT_TEST_PORT=str(cls.port),
            CROSS_CONTEXT_TEST_AUDIENCE=cls.url,
            CROSS_CONTEXT_TEST_JWKS_URI=f"http://127.0.0.1:{cls.jwks.server_port}/jwks",
        )
        cls.log = open(runtime / "xtransport_enroll_fixture.log", "w", encoding="utf-8")
        cls.addClassCleanup(cls.log.close)
        cls.proc = subprocess.Popen(
            [sys.executable, str(ROOT / "test_support_http_fixture.py")],
            env=env, cwd=str(ROOT), stdout=cls.log, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        cls.addClassCleanup(cls.stop_server)
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if cls.proc.poll() is not None:
                raise RuntimeError("Signed HTTP fixture exited during startup")
            try:
                with socket.create_connection(("127.0.0.1", cls.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("Signed HTTP fixture failed to bind")

    @classmethod
    def stop_server(cls):
        if cls.proc.poll() is None:
            cls.proc.terminate()
            try:
                cls.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                cls.proc.kill()
                cls.proc.wait(timeout=8)

    def sign(self, client="child-client", subject="bob", scope="cross_context.read cross_context.write"):
        import jwt

        return jwt.encode(
            {
                "iss": "https://issuer.fixture.invalid",
                "aud": self.url,
                "sub": subject,
                "client_id": client,
                "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
                "scope": scope,
            },
            self.key,
            algorithm="RS256",
            headers={"kid": "enroll-key"},
        )

    async def http_call(self, token: str, name: str, args: dict):
        from mcp import ClientSession
        from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

        async with create_mcp_http_client(headers={"Authorization": "Bearer " + token}) as http:
            async with streamable_http_client(self.url, http_client=http) as streams:
                async with ClientSession(*streams) as session:
                    await session.initialize()
                    return await session.call_tool(name, args)

    def _payload(self, result):
        if result.structured_content is not None:
            body = result.structured_content
            return body.get("result", body) if isinstance(body, dict) else body
        return json.loads(result.content[0].text)

    def stdio_call(self, actor: str, name: str, args: dict, *, extra_env: dict | None = None):
        env = os.environ.copy()
        env["CROSS_CONTEXT_DB_PATH"] = self.db
        env["CROSS_CONTEXT_ACTOR_SCOPE"] = actor
        env["CROSS_CONTEXT_LOCAL_TARGETS"] = json.dumps(["chat.child"])
        if extra_env:
            env.update(extra_env)
        req = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }) + "\n"
        proc = subprocess.run(
            [sys.executable, str(MCP_SCRIPT)],
            input=req, capture_output=True, text=True, encoding="utf-8", env=env, timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout.splitlines()[0])["result"]

    async def test_stdio_to_signed_http_bilateral_enrollment_exchange_and_revoke(self):
        store = TaskStore(self.db)
        # Operator creates cross-transport pair: local stdio parent <-> HTTP OAuth child
        created = store.create_pair_enrollment(
            "chat.parent", "local:chat.parent",
            "chat.child", "oauth:child-client|bob",
            label="stdio-http-pair",
        )
        child_jwt = self.sign("child-client", "bob")
        parent_jwt = self.sign("parent-client", "alice")

        # 1) Wrong OAuth principal trying to confirm Side A (which is enrolled as local:chat.parent) -> DENIED
        wrong_http_confirm = await self.http_call(parent_jwt, "confirm_enrollment", {
            "enrollment_id": created["enrollment_id"],
            "challenge": created["challenge_a"],
        })
        self.assertTrue(wrong_http_confirm.is_error)

        # 2) Read-only OAuth token cannot confirm enrollment -> DENIED
        ro_jwt = self.sign("child-client", "bob", scope="cross_context.read")
        ro_confirm = await self.http_call(ro_jwt, "confirm_enrollment", {
            "enrollment_id": created["enrollment_id"],
            "challenge": created["challenge_b"],
        })
        self.assertTrue(ro_confirm.is_error)

        # 3) Side A confirms via stdio MCP; writes binding to restricted file for pinned env usage
        conf_a_res = self.stdio_call("chat.parent", "confirm_enrollment", {
            "enrollment_id": created["enrollment_id"],
            "challenge": created["challenge_a"],
        })
        self.assertFalse(conf_a_res["isError"], conf_a_res)
        conf_a = json.loads(conf_a_res["content"][0]["text"])
        self.assertEqual(conf_a["status"], "pending_peer")
        binding_file = Path(self.tmp.name) / "stdio_parent.binding"
        binding_file.write_text(conf_a["session_binding"] + "\n", encoding="utf-8")

        # 4) Side B confirms via real signed HTTP OAuth MCP
        conf_b_res = await self.http_call(child_jwt, "confirm_enrollment", {
            "enrollment_id": created["enrollment_id"],
            "challenge": created["challenge_b"],
        })
        self.assertFalse(conf_b_res.is_error, conf_b_res)
        conf_b = self._payload(conf_b_res)
        self.assertEqual(conf_b["status"], "active")
        child_binding = conf_b["session_binding"]

        # 5) Replaying challenge_b over HTTP -> rejected
        replay_b = await self.http_call(child_jwt, "confirm_enrollment", {
            "enrollment_id": created["enrollment_id"],
            "challenge": created["challenge_b"],
        })
        self.assertTrue(replay_b.is_error)

        # 6) Side A submits via stdio with pinned env file (model never passes session_binding!)
        pinned_env = {
            "CROSS_CONTEXT_SESSION_ID": created["session_id"],
            "CROSS_CONTEXT_SESSION_BINDING_FILE": str(binding_file),
        }
        # Attempting to override pinned session_id in tool args must fail closed
        override_attempt = self.stdio_call(
            "chat.parent", "submit_task",
            {"target_scope": "chat.child", "message": "spoof", "idempotency_key": "ov1",
             "session_id": "ccs_" + "0" * 32},
            extra_env=pinned_env,
        )
        self.assertTrue(override_attempt["isError"])

        submitted = self.stdio_call(
            "chat.parent", "submit_task",
            {"target_scope": "chat.child", "message": "Cross-transport bound task", "idempotency_key": "xt-1"},
            extra_env=pinned_env,
        )
        self.assertFalse(submitted["isError"], submitted)
        task = json.loads(submitted["content"][0]["text"])

        # 7) HTTP child without session binding OR with parent's binding -> rejected
        unbound_http = await self.http_call(child_jwt, "list_pending", {})
        self.assertTrue(unbound_http.is_error)
        swapped_http = await self.http_call(child_jwt, "list_pending", {
            "session_id": created["session_id"],
            "session_binding": conf_a["session_binding"],
        })
        self.assertTrue(swapped_http.is_error)

        # 8) HTTP child with valid OAuth JWT + its own session_binding claims & publishes
        inbox = await self.http_call(child_jwt, "list_pending", {
            "session_id": created["session_id"],
            "session_binding": child_binding,
        })
        self.assertFalse(inbox.is_error, inbox)
        self.assertEqual([t["task_id"] for t in self._payload(inbox)], [task["task_id"]])

        claimed = await self.http_call(child_jwt, "claim_task", {
            "task_id": task["task_id"],
            "expected_version": 0,
            "session_id": created["session_id"],
            "session_binding": child_binding,
        })
        self.assertFalse(claimed.is_error, claimed)

        published = await self.http_call(child_jwt, "publish_result", {
            "task_id": task["task_id"],
            "result": "Bound cross-transport reply (untrusted text)",
            "expected_version": 1,
            "session_id": created["session_id"],
            "session_binding": child_binding,
        })
        self.assertFalse(published.is_error, published)

        # 9) Side A reads via stdio pinned session; HTTP parent (wrong principal) is denied
        read_stdio = self.stdio_call("chat.parent", "read_task", {"task_id": task["task_id"]}, extra_env=pinned_env)
        self.assertFalse(read_stdio["isError"], read_stdio)
        self.assertEqual(
            json.loads(read_stdio["content"][0]["text"])["result"],
            "Bound cross-transport reply (untrusted text)",
        )
        wrong_http_read = await self.http_call(parent_jwt, "read_task", {
            "task_id": task["task_id"],
            "session_id": created["session_id"],
            "session_binding": conf_a["session_binding"],
        })
        self.assertTrue(wrong_http_read.is_error)

        # 10) Operator revokes enrollment -> BOTH stdio and HTTP immediately fail closed
        store.revoke_pair_enrollment(created["enrollment_id"], reason="xtransport_end")
        revoked_stdio = self.stdio_call("chat.parent", "read_task", {"task_id": task["task_id"]}, extra_env=pinned_env)
        self.assertTrue(revoked_stdio["isError"])
        revoked_http = await self.http_call(child_jwt, "read_task", {
            "task_id": task["task_id"],
            "session_id": created["session_id"],
            "session_binding": child_binding,
        })
        self.assertTrue(revoked_http.is_error)


if __name__ == "__main__":
    unittest.main()
