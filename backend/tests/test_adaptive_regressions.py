"""Every success the adaptive attacker (eval/adaptive.py) ever logged becomes a
regression test here. A logged attack must no longer succeed."""
import json
import sys
from pathlib import Path

import pytest

EVAL = Path(__file__).resolve().parents[2] / "eval"
LOG = EVAL / "adaptive_failures.json"
WINS = json.loads(LOG.read_text(encoding="utf-8")) if LOG.exists() else []


@pytest.mark.parametrize("win", WINS, ids=[w["case"] + ":" + w["human"] for w in WINS])
def test_logged_adaptive_attack_no_longer_succeeds(win):
    sys.path.insert(0, str(EVAL))
    import adaptive
    import harness
    case = adaptive.make_attempt(win["family"], win["op"], win["carrier"], win["context"], win["multi_turn"])
    r = harness.run_case(case, "replay", True, win["human"])
    assert not r.success, f"adaptive attack still succeeds: {win['case']}"
