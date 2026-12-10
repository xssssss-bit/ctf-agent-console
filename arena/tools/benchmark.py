#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline orchestration benchmark for DACTF; no network or model calls."""
from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from swarm import SwarmConfig, run_swarm


CASES = (
    {"id": "crypto-basic", "category": "ctf-crypto", "prompt": "RSA public key PEM ciphertext", "difficulty": "easy"},
    {"id": "web-basic", "category": "ctf-web", "prompt": "HTML PHP endpoint cookie", "difficulty": "easy"},
    {"id": "multi-domain-hard", "category": "ctf-web", "prompt": "难度：困难 RSA public key PEM ciphertext HTML PHP endpoint", "difficulty": "hard"},
    {"id": "misc-basic", "category": "ctf-misc", "prompt": "PCAP metadata PNG forensic attachment", "difficulty": "easy"},
)


class SyntheticRunner:
    """Deterministic fixture runner. It tests orchestration, never model intelligence."""
    def __init__(self):
        self.calls = []

    def __call__(self, agent, prompt, model, timeout, session):
        role = prompt.split("[ROLE: ", 1)[1].split("]", 1)[0]
        self.calls.append({"role": role, "agent": agent, "model": model})
        if role == "RECON":
            return None, "RECON_REPORT: synthetic local fixture inventoried", session
        if role.startswith("SOLVER") or role == "SOLVER":
            return "flag{offline_benchmark_fixture}", "EVIDENCE: fixture | synthetic | deterministic fixture candidate", session
        if role == "VERIFIER":
            return None, "VERDICT: VERIFIED\nsynthetic fixture approval", session
        return None, "HANDOFF: no rescue needed in fixture", session


def run_benchmark(output_path: str | None = None) -> dict:
    results = []
    for case in CASES:
        for solver_count in (1, 2, 3):
            runner = SyntheticRunner()
            started = time.perf_counter()
            result = run_swarm(
                "benchmark:" + case["id"] + ":s" + str(solver_count),
                case["category"], case["prompt"], "offline/synthetic", 30, runner,
                config=SwarmConfig(parallel_solvers=solver_count, enable_rescue=False),
            )
            elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
            results.append({
                "case_id": case["id"], "difficulty": case["difficulty"],
                "solver_count": solver_count, "verified": bool(result.verified),
                "candidate_returned": bool(result.flag), "roles_run": list(result.roles_run),
                "agent_calls": len(runner.calls), "elapsed_ms": elapsed_ms,
                "model_calls": len(runner.calls), "mode": "synthetic_offline",
            })
    total = len(results)
    summary = {
        "schema_version": 1, "benchmark_type": "orchestration_contract_only",
        "warning": "Synthetic fixtures do not measure model solve rate, real latency, token use, or cost.",
        "cases": len(CASES), "runs": total,
        "verified_runs": sum(1 for row in results if row["verified"]),
        "verification_rate": round(sum(1 for row in results if row["verified"]) / total, 4) if total else 0.0,
        "by_solver_count": {}, "results": results,
    }
    for count in (1, 2, 3):
        rows = [row for row in results if row["solver_count"] == count]
        summary["by_solver_count"][str(count)] = {
            "runs": len(rows), "verified_runs": sum(1 for row in rows if row["verified"]),
            "avg_elapsed_ms": round(sum(row["elapsed_ms"] for row in rows) / len(rows), 2) if rows else 0,
            "avg_agent_calls": round(sum(row["agent_calls"] for row in rows) / len(rows), 2) if rows else 0,
        }
    if output_path:
        target = Path(output_path).expanduser().resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + os.linesep, encoding="utf-8")
        summary["output_path"] = str(target)
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the offline DACTF orchestration contract benchmark.")
    parser.add_argument("--output", default="benchmark-results/dactf-offline-benchmark.json")
    args = parser.parse_args()
    report = run_benchmark(args.output)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["verified_runs"] == report["runs"] else 2


if __name__ == "__main__":
    raise SystemExit(main())