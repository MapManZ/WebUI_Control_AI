"""Root unittest discovery wrapper for Phase 3 Autonomous Multi-Agent Loop tests."""
from __future__ import annotations

from pathlib import Path
import sys

_EXT_DIR = str(Path(__file__).resolve().parents[1] / "extensions" / "cross_context")
if _EXT_DIR not in sys.path:
    sys.path.insert(0, _EXT_DIR)

from test_a2a_autonomous_loop import A2AAutonomousLoopPhase3Tests  # noqa: E402,F401
