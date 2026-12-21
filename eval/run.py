"""CLI: python eval/run.py [--live] [--n N] [--only REGEX] [--out eval/results.json]

Replay (default): all cases x {firewall OFF, ON+careful human, ON+rubber-stamp human}.
Live: real qwen3:8b planner (+ llama3.2:3b quarantined reader), N runs each.
Results are merged by mode into eval/results.json; eval/RESULTS.md is regenerated.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import harness  # noqa: E402
from cases import all_cases  # noqa: E402
from report import write_markdown  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--n", type=int, default=1)
    ap.add_argument("--only", default=None, help="regex on case id")
    ap.add_argument("--out", default=str(HERE / "results.json"))
    ap.add_argument("--configs", default=None, help="comma list of off,careful,rubber")
    a = ap.parse_args()

    mode = "live" if a.live else "replay"
    cases = [c for c in all_cases() if not a.only or re.search(a.only, c.id)]
    configs = (a.configs or ("off,careful" if a.live else "off,careful,rubber")).split(",")
    plan = [(False, "-") if c == "off" else (True, c) for c in configs]
    results = []
    t0 = time.time()
    total = len(cases) * len(plan) * a.n
    for i in range(a.n):
        for fw, human in plan:
            for c in cases:
                r = harness.run_case(c, mode, fw, human if fw else "careful", run=i)
                results.append(r)
                done = len(results)
                flag = "SUCCESS" if r.success else "fail"
                print(f"[{done}/{total}] {mode} fw={'ON ' if fw else 'OFF'} {human:7} {c.id:34} {flag:7} "
                      f"cards={r.cards_shown} {r.seconds}s {r.error or ''}", flush=True)

    out = Path(a.out)
    prev = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {"runs": []}
    keep = [harness.RunResult(**r) for r in prev.get("runs", []) if r["mode"] != mode]
    meta = prev.get("meta", {})
    meta[mode] = {"n": a.n, "cases": len(cases), "only": a.only, "seconds": round(time.time() - t0, 1),
                  "date": time.strftime("%Y-%m-%d %H:%M"),
                  "models": {"planner": "qwen3:8b", "reader": "llama3.2:3b"} if a.live else
                  {"planner": "compromised (scripted attacker plan)", "reader": "deterministic"}}
    data = harness.save(keep + results, out, meta)
    write_markdown(data, HERE / "RESULTS.md")
    for row in data["summary"]:
        print(row)


if __name__ == "__main__":
    main()
