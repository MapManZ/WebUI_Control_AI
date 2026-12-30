# TaskStore SQLite Serialized-Read Contention Characterization (Workstream F)

**Workstream:** F — Performance and Contention Characterization (`docs/architecture/PARALLEL_DEVELOPMENT_PLAN_2026-12-30.md`, PR #8)  
**Target Implementation Ref:** `c1a7a1c9c408cd7086a8edabd29c67b9d1103fcd` (`feat/cross-context-pair-enrollment`, PR #7)  
**Benchmark Script:** [`extensions/cross_context/benchmark_contention.py`](../../extensions/cross_context/benchmark_contention.py) (stdlib-only; zero edits to `task_store.py`)  
**Regression Test:** [`extensions/cross_context/test_benchmark_contention.py`](../../extensions/cross_context/test_benchmark_contention.py)  
**Executed By:** AGY Develop (local Windows workstation run; **NOT CI**, **NOT Gatekeeper-executed**, **NOT live provider/network SLA**)  
**Executed At:** `2026-12-30T08:03:35Z` (`total_duration_seconds: 195.963s`)

---

## 1. Environment & Methodology

- **OS:** `Windows-10-10.0.19045-SP0` (NTFS)
- **CPU Cores:** `12`
- **Python:** `3.14.3` (stdlib-only)
- **SQLite:** `3.50.4` (`PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`, `PRAGMA foreign_keys=ON`)
- **Command:**
  ```powershell
  py -3.14 -u extensions/cross_context/benchmark_contention.py --json-out <path>
  ```
- **Invariant Preserved:** Zero changes to `extensions/cross_context/task_store.py`. All measurements exercise PR #7's exact `_serialized_read()` (`BEGIN IMMEDIATE` + read-only `ROLLBACK`) and `_write()` (`BEGIN IMMEDIATE` + `COMMIT`) implementation.

---

## 2. Summary of Measured Results (`standard` profile)

### Scenario 1 — Read-Only Throughput Without Concurrent Writers
Workload: alternating `read_task()` and `list_pending(limit=10)` across 1, 4, and 8 concurrent threads (`120 ops/reader`, fresh `TaskStore` per thread).

| Readers | Total Ops | Wall (s) | Throughput (ops/s) | `read_task` p50 / p95 / p99 / max (ms) | `list_pending` p50 / p95 / p99 / max (ms) | Errors |
|---:|---:|---:|---:|---|---|---:|
| 1 | 120 | 0.115 | **1,042.43** | `0.769 / 0.845 / 1.032 / 2.041` | `0.949 / 1.224 / 2.080 / 2.296` | 0 |
| 4 | 480 | 0.259 | **1,851.57** | `0.393 / 0.767 / 31.303 / 64.417` | `0.572 / 0.919 / 32.266 / 143.029` | 0 |
| 8 | 960 | 0.670 | **1,433.83** | `0.390 / 0.785 / 79.854 / 550.433` | `0.561 / 0.935 / 1.012 / 1.091` | 0 |

### Scenario 2 — Read Latency With Concurrent Task Writers
Workload: 4 tight-loop reader threads (`read_task` / `list_pending`) running concurrently with 2 writer threads × 40 full 3-op cycles (`submit_task` → `claim_task` → `publish_result`), total `16.117s`.

| Metric | Count | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|---:|
| `read_task` | 304 | 50.024 | 0.401 | 0.528 | **873.647** | **5,173.276** |
| `list_pending` | 299 | 50.780 | 0.547 | 0.694 | **2,627.703** | **5,060.607** |
| Write cycle (3 ops) | 79 | 230.359 | 185.232 | 316.596 | 566.123 | 2,584.183 |

- **Read throughput:** `37.41 ops/s` (`603` completed reads); **Write throughput:** `14.70 write ops/s` (`79/80` completed 3-op cycles).
- **Lock timeout errors (`OperationalError: database is locked`):** **`7`** (1 writer + 6 readers exceeded `busy_timeout=5000ms` under unthrottled 6-thread saturation).

### Scenario 3 — Revocation Latency Under Active Readers
Workload: 6 continuous reader threads hammering `read_task` / `list_pending` across 15 enrollment-and-revocation repetitions.

| Metric | Value |
|---|---|
| `revoke_pair_enrollment()` latency (15 reps) | `mean 245.570ms` · `p50 204.693ms` · `p95 400.515ms` · `p99 400.515ms` · `max 850.533ms` |
| Pre-revocation successful reads | `2,959` |
| Post-revocation rejected reads (`enrollment_revoked`) | `509` |
| Post-revocation leaks | **`0`** |
| Unexpected errors | **`0`** |

### Scenario 4 — Multi-Process Contention, Lock Wait & Timeout Behavior
Workload: 3 OS reader processes (`60 ops` each) + 2 OS writer processes (`25` 3-op write cycles each) synchronized via start epoch (`active_window: 10.802s`).

| Metric | Count | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|---:|
| Reader process ops | 177 | 85.922 | 0.603 | 0.926 | **3,920.458** | **5,009.406** |
| Writer process 3-op cycles | 50 | 397.366 | 190.097 | 421.018 | **4,384.471** | **5,562.593** |

- **Lock timeout errors:** **`3`** reader `OperationalError: database is locked` (`other_error_count = 0`).
- **Deterministic `busy_timeout` probe:**
  - Short `~180ms` external `BEGIN IMMEDIATE` hold → `read_task()` waited **`181.83ms`** and **succeeded** (`short_lock_hold_wait_succeeded = true`).
  - Exceeding `busy_timeout=150ms` probe → failed closed cleanly with `sqlite3.OperationalError: database is locked` in **`233.68ms`** (TaskStore default `busy_timeout` is `5000ms`).

### Scenario 5 — WAL Growth & Checkpoint Behavior Under Sustained Load
Workload: 150 sequential 4-op cycles (`submit` + `claim` + `publish` + `read`, 4,096-byte message + 4,096-byte result each), `132.459s`.

| Checkpoint Stage | `.sqlite3` (bytes) | `-wal` (bytes) | `-shm` (bytes) | Total (bytes) |
|---|---:|---:|---:|---:|
| Before load | 69,632 | 0 | 0 | 69,632 |
| Cycle 30 | 344,064 | 0 | 0 | 344,064 |
| Cycle 60 | 622,592 | 0 | 0 | 622,592 |
| Cycle 90 | 892,928 | 0 | 0 | 892,928 |
| Cycle 120 | 1,175,552 | 0 | 0 | 1,175,552 |
| After cycle 150 | 1,458,176 | 0 | 0 | 1,458,176 |
| After `PRAGMA wal_checkpoint(TRUNCATE)` | 1,458,176 | 0 | 0 | 1,458,176 |

- `PRAGMA wal_checkpoint(TRUNCATE)`: `busy=0`, `log_frames=0`, `checkpointed_frames=0`, `checkpoint_ms=0.495ms`, `PRAGMA integrity_check = ok`.

---

## 3. Capacity & Risk Interpretation (Decision Support)

1. **Tier 1 / Normal Interactive Cross-Context Workloads (Low Concurrency):**
   - Completely healthy: single-reader throughput exceeds `1,000 ops/s`, typical read p50/p95 is `< 1ms`, revocation under 6 hammering readers completes in `p50 205ms / max 851ms` with **`0` post-revocation leaks**, and WAL does not grow unbounded because per-call connection closing triggers automatic checkpointing (`peak_wal_bytes = 0`).
2. **Identified Contention Risk Under Unthrottled Multi-Thread / Multi-Process Saturation:**
   - Under sustained tight-loop concurrent writes + serialized reads (Scenario 2: 4 readers + 2 writers; Scenario 4: 3 reader procs + 2 writer procs), **SQLite `busy_timeout=5000ms` lock timeouts occurred (`7` in Scenario 2, `3` in Scenario 4)** with p99 spikes of `0.87s–4.38s`.
   - **Root cause observed:** `TaskStore` opens and closes a fresh SQLite connection on every operation (which triggers Windows NTFS close-time WAL checkpoint/fsync latency of ~`60–220ms` per write commit), and SQLite's `BEGIN IMMEDIATE` lock acquisition is non-FIFO across competing connections — allowing unlucky callers to starve past `5000ms` under continuous saturation.
   - **Mitigation options (out of scope for this benchmark PR; require separate review before any code change):**
     - **Option A (No semantic change):** Surface `sqlite3.OperationalError` (`database is locked`) as a clean client-safe `TaskError("busy", ...)` + bounded randomized backoff retry in callers/store, or tune `PRAGMA synchronous=NORMAL` (standard WAL recommendation) and/or higher `busy_timeout` if higher multi-process concurrency is required in Tier 2.
     - **Option B (Do NOT do without new security review):** Never downgrade `_serialized_read()` to unwrapped autocommit or WAL `BEGIN DEFERRED`, as that breaks real-time revocation linearization verified in PR #7.

---

## 4. Verification of Benchmark Harness
- `py -3.14 -u -W default -m unittest test_benchmark_contention` (cwd `extensions/cross_context`): **2/2 PASS** (`50.869s`, `0 warnings`, `BENCH_TEST_EXIT=0`).
- `py -3.14 -u benchmark_contention.py`: **`BENCH_RUN_EXIT=0`** (`195.963s`).
