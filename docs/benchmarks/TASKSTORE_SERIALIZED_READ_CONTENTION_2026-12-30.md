# TaskStore SQLite Serialized-Read Contention Characterization (Workstream F)

- **Workstream:** F — Performance and Contention Characterization (`docs/architecture/PARALLEL_DEVELOPMENT_PLAN_2026-12-30.md`)
- **Target Implementation Ref:** `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd` (`feat/cross-context-pair-enrollment`, PR #7)
- **Benchmark Script:** [`extensions/cross_context/benchmark_contention.py`](../../extensions/cross_context/benchmark_contention.py) (stdlib-only; zero edits to `task_store.py`)
- **Regression Test:** [`extensions/cross_context/test_benchmark_contention.py`](../../extensions/cross_context/test_benchmark_contention.py)
- **Executed By:** AGY Develop (local Windows workstation run; **NOT CI**, **NOT Gatekeeper-executed**, **NOT live provider/network SLA**)
- **Executed At:** `2026-12-30 18:45:15 ICT` (`2026-12-30T11:45:15Z`, `total_duration_seconds: 56.301s`)

---

## 1. Environment & Methodology

- **OS:** `Windows-10-10.0.19045-SP0` (NTFS)
- **CPU Cores:** `12`
- **Python:** `3.14.3` (stdlib-only)
- **SQLite:** `3.50.4` (`PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`, `PRAGMA foreign_keys=ON`)
- **Percentile Convention:** Standard **nearest-rank** (`index = ceil(p * n) - 1`, clamped to `[0, n - 1]`, labeled `"method": "nearest_rank"` in JSON output) — avoids floor-based understatement on small sample sizes.
- **Command:**
  ```powershell
  py -3.14 -u extensions/cross_context/benchmark_contention.py --json-out <path>
  ```
- **Invariant Preserved:** Zero changes to `extensions/cross_context/task_store.py`. All measurements exercise PR #7's exact `_serialized_read()` (`BEGIN IMMEDIATE` + read-only `ROLLBACK`) and `_write()` (`BEGIN IMMEDIATE` + `COMMIT`) implementation.

---

## 2. Summary of Measured Results (`standard` profile, nearest-rank)

### Scenario 1 — Read-Only Throughput Without Concurrent Writers
Workload: alternating `read_task()` and `list_pending(limit=10)` across 1, 4, and 8 concurrent threads (`120 ops/reader`, fresh `TaskStore` per thread).

| Readers | Total Ops | Wall (s) | Throughput (ops/s) | `read_task` p50 / p95 / p99 / max (ms) | `list_pending` p50 / p95 / p99 / max (ms) | Errors |
|---:|---:|---:|---:|---|---|---:|
| 1 | 120 | 0.118 | **1,020.45** | `0.811 / 1.046 / 1.198 / 1.198` | `0.986 / 1.042 / 1.194 / 1.194` | 0 |
| 4 | 480 | 0.278 | **1,725.44** | `0.395 / 0.765 / 61.991 / 173.104` | `0.579 / 0.941 / 16.551 / 16.964` | 0 |
| 8 | 960 | 0.676 | **1,419.86** | `0.392 / 0.775 / 175.064 / 554.259` | `0.567 / 0.938 / 1.214 / 64.716` | 0 |

### Scenario 2 — Read Latency With Concurrent Task Writers
Workload: 4 tight-loop reader threads (`read_task` / `list_pending`) running concurrently with 2 writer threads × 40 full 3-op cycles (`submit_task` → `claim_task` → `publish_result`), total `10.478s`.

| Metric | Count | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `read_task` | 222 | 69.632 | 0.391 | 0.500 | **3,104.992** | **4,710.828** |
| `list_pending` | 220 | 16.944 | 0.532 | 0.672 | **327.345** | **1,774.305** |
| Write cycle (3 ops) | 79 | 130.046 | 126.189 | 232.566 | 313.668 | 313.668 |

- **Read throughput:** `42.18 ops/s` (`442` completed reads); **Write throughput:** `22.62 write ops/s` (`79/80` completed 3-op cycles).
- **Lock timeout errors (`OperationalError: database is locked`):** **`5`** (1 writer + 4 readers exceeded `busy_timeout=5000ms` under unthrottled 6-thread saturation).

### Scenario 3 — Revocation Latency Under Active Readers
Workload: 6 continuous reader threads hammering `read_task` / `list_pending` across 15 enrollment-and-revocation repetitions.

- **Exact Leak Classification Rule:** Each read records three timestamps: (1) `started_mono` before entering `TaskStore`, (2) `linearized_mono` inside `TaskStore._visible()` while `_serialized_read()` still holds SQLite's `BEGIN IMMEDIATE` lock (strictly before `ROLLBACK`), and (3) `completed_mono` upon return. Any successful read with `started_mono >= revoke_completed_mono` OR `linearized_mono >= revoke_completed_mono` is classified as a **post-revocation leak**. Reads linearized strictly before revocation (`linearized_mono < revoke_completed_mono`) whose Python thread return was scheduled after revocation returned are tracked separately in `pre_revoke_linearized_returned_after_revoke`.

| Metric | Value |
|---|---|
| `revoke_pair_enrollment()` latency (15 reps, nearest-rank) | `mean 481.091ms` · `p50 90.710ms` · `p95 5,304.773ms` · `p99 5,304.773ms` · `max 5,304.773ms` |
| Pre-revocation successful reads | `13,629` |
| Pre-revoke linearized, returned after revoke return | `0` |
| Post-revocation rejected reads (`enrollment_revoked`) | `679` |
| Post-revocation leaks | **`0`** |
| Unexpected errors | **`0`** |

### Scenario 4 — Multi-Process Contention, Lock Wait & Timeout Behavior
Workload: 3 OS reader processes (`60 ops` each) + 2 OS writer processes (`25` 3-op write cycles each) synchronized via start epoch (`active_window: 5.258s`).

| Metric | Count | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Reader process ops | 180 | 71.652 | 0.557 | 0.817 | **5,055.577** | **5,210.459** |
| Writer process 3-op cycles | 50 | 147.925 | 88.436 | 178.762 | **2,488.522** | **2,488.522** |

- **Lock timeout errors:** `0` in this run (`other_error_count = 0`; note reader max reached `5,210.459ms`, right at the `5000ms` busy-timeout boundary — confirming tail contention under 5-process saturation).
- **Deterministic `busy_timeout` probe:**
  - Short `~180ms` external `BEGIN IMMEDIATE` hold → `read_task()` waited **`191.62ms`** and **succeeded** (`short_lock_hold_wait_succeeded = true`).
  - Exceeding `busy_timeout=150ms` probe → failed closed cleanly with `sqlite3.OperationalError: database is locked` in **`236.73ms`** (TaskStore default `busy_timeout` is `5000ms`).

### Scenario 5 — WAL Growth & Checkpoint Behavior Under Sustained Load (Observer-Anchored)
Workload: 150 sequential 4-op cycles (`submit` + `claim` + `publish` + `read`, 4,096-byte message + 4,096-byte result each), `13.465s`.

- **Observer Anchor Methodology:** A read-only observer SQLite connection holds an active `BEGIN DEFERRED` read snapshot throughout the sustained write load so SQLite's last-connection close auto-checkpointing cannot truncate the WAL mid-load. This distinguishes **real sampled in-flight WAL growth** from **post-close** and **post-checkpoint** sizes.

| Stage | `.sqlite3` (bytes) | `-wal` (bytes) | `-shm` (bytes) | Total (bytes) |
|---|---:|---:|---:|---:|
| Before load | 69,632 | 0 | 0 | 69,632 |
| Cycle 30 (observer active) | 69,632 | 3,357,832 | 32,768 | 3,460,232 |
| Cycle 60 (observer active) | 69,632 | 6,719,752 | 32,768 | 6,822,152 |
| Cycle 90 (observer active) | 69,632 | 10,118,752 | 32,768 | 10,221,152 |
| Cycle 120 (observer active) | 69,632 | 13,521,872 | 32,768 | 13,624,272 |
| Cycle 150 / After load (observer active) | 69,632 | **16,924,992** | 65,536 | **17,060,160** |
| After observer close (auto-checkpoint) | 1,458,176 | **0** | 0 | 1,458,176 |
| After `PRAGMA wal_checkpoint(TRUNCATE)` | 1,458,176 | **0** | 0 | 1,458,176 |

- **`sampled_peak_wal_bytes_with_active_observer`:** **`16,924,992 bytes` (~16.14 MB)** across 150 cycles.
- `PRAGMA wal_checkpoint(TRUNCATE)`: `busy=0`, `log_frames=0`, `checkpointed_frames=0`, `checkpoint_ms=0.547ms`, `PRAGMA integrity_check = ok`.

---

## 3. Capacity & Risk Interpretation (Decision Support)

1. **Tier 1 / Normal Interactive Cross-Context Workloads (Low Concurrency):**
   - Healthy: single-reader throughput exceeds `1,000 ops/s`, typical read p50/p95 is `< 1.1ms`, revocation median latency is `90.7ms` with **`0` post-revocation leaks** across `13,629` pre-revoke reads and `679` post-revoke rejections, and WAL truncates cleanly to `0 bytes` once no long-lived reader holds a snapshot.
2. **Identified Contention & WAL Retention Risks Under Saturation:**
   - **Lock contention / tail spikes:** Under unthrottled tight-loop multi-thread or multi-process saturation (Scenario 2: `5` `database is locked` timeouts; Scenario 3: `max 5,304.8ms` revocation tail under 6 hammering readers; Scenario 4: `p99 5,055.6ms` reader tail), SQLite's non-FIFO `BEGIN IMMEDIATE` writer-lock scheduling can approach or exceed `busy_timeout=5000ms`.
   - **WAL growth with long-lived readers:** If any external process holds an open read snapshot while writes accumulate (simulated by Scenario 5's observer), `-wal` grows linearly (~`113 KB` per 4-op 4KB cycle, `16.9 MB` for 150 cycles) until the snapshot closes and checkpointing runs. Because `TaskStore` itself closes connections after every call, normal `TaskStore`-only operation does not pin snapshots.
   - **Mitigation options (out of scope for this benchmark PR; require separate review before any code change):**
     - **Option A (No semantic change):** Map `sqlite3.OperationalError` (`database is locked`) to a client-safe `TaskError("busy", ...)` with bounded randomized backoff retry, and/or evaluate `PRAGMA synchronous=NORMAL` for WAL mode if Tier 2 requires higher concurrent write saturation.
     - **Option B (Do NOT do without new security review):** Never downgrade `_serialized_read()` to unwrapped autocommit or WAL `BEGIN DEFERRED`, as that breaks real-time revocation linearization verified in PR #7.

---

## 4. Verification of Benchmark Harness
- `py -3.14 -u -W default -m unittest test_benchmark_contention -v` (cwd `extensions/cross_context`): **3/3 PASS** (`16.897s`, `0 warnings`, `BENCH_TEST_EXIT=0`), covering:
  1. All 5 scenarios (`--quick` profile) including non-zero observer-anchored WAL growth (`sampled_peak_wal_bytes_with_active_observer > 0`) and clean post-checkpoint truncation (`wal_bytes == 0`);
  2. Deterministic blocked-reader-vs-revocation interleaving test + `_classify_successful_read()` leak-classifier unit assertions;
  3. Nearest-rank `_percentiles()` convention on small samples.
- `py -3.14 -u benchmark_contention.py` (`standard` profile): **`BENCH_RUN_EXIT=0`** (`56.301s`).
