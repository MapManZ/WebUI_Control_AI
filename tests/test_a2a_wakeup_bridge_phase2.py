"""Root unittest discovery wrapper for Phase 2 A2A Wakeup Bridge & Poller Fallback tests."""
from __future__ import annotations

from pathlib import Path
import sys

_EXT_DIR = str(Path(__file__).resolve().parents[1] / "extensions" / "cross_context")
if _EXT_DIR not in sys.path:
    sys.path.insert(0, _EXT_DIR)

from test_a2a_wakeup_bridge import A2AWakeupBridgePhase2Tests  # noqa: E402,F401
