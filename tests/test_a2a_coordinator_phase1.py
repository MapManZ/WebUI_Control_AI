"""Root CI entry point for Phase 1 Async A2A Coordinator regression & adversarial tests."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

CC_DIR = Path(__file__).resolve().parent.parent / "extensions" / "cross_context"
if str(CC_DIR) not in sys.path:
    sys.path.insert(0, str(CC_DIR))

from test_a2a_coordinator import A2ACoordinatorPhase1Tests  # noqa: E402,F401

if __name__ == "__main__":
    unittest.main()
