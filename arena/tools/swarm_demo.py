#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline DACTF dashboard fixture. No network, OpenCode, or platform calls."""
from __future__ import annotations

import argparse
import os
import time

from blackboard import Blackboard
from swarm import SwarmConfig, run_swarm


def fake_runner(agent: str, prompt: str, model: str, timeout: int,
                session: str | None = None):
    role = prompt.split("[ROLE: ", 1)[1].split("]", 1)[0]
    if role == "RECON":
        return None, "RECON_REPORT: synthetic fixture; local evidence inventory complete.", session
    if role == "SOLVER":
        return "flag{offline_demo_only}", "EVIDENCE: file | sample.txt | synthetic checksum relation reproduced | 1.0", session
    if role.startswith("SOLVER"):
        return None, "HANDOFF: alternate route intentionally has no candidate.", session
    if role == "VERIFIER":
        return None, "VERDICT: VERIFIED", session
    return None, "HANDOFF: offline demo does not need rescue.", session


def main() -> int:
    parser = argparse.ArgumentParser(description="Populate local DACTF dashboard with synthetic offline data.")
    parser.add_argument("--db", default=None, help="Optional SQLite path; defaults to arena/.cf_blackboard.db")
    args = parser.parse_args()

    board = Blackboard(args.db) if args.db else Blackboard()
    stamp = f"{int(time.time())}-{os.getpid()}"
    scope = "demo"
    try:
        done_id = f"demo-done-{stamp}"
        running_id = f"demo-running-{stamp}"
        queued_id = f"demo-queued-{stamp}"

        board.enqueue_task(done_id, scope, {"kind": "synthetic", "stage": "done"})
        done = board.claim_task(f"demo-done-{stamp}", scope=scope)
        if not done or not board.complete_task(done_id, f"demo-done-{stamp}"):
            raise RuntimeError("could not create demo done task")

        board.enqueue_task(running_id, scope, {"kind": "synthetic", "stage": "running"})
        running = board.claim_task(f"demo-running-{stamp}", scope=scope)
        if not running:
            raise RuntimeError("could not create demo running task")

        board.enqueue_task(queued_id, scope, {"kind": "synthetic", "stage": "queued"})

        challenge_id = f"demo:{stamp}"
        result = run_swarm(
            challenge_id, "ctf-misc", "Offline synthetic CTF fixture; no external target.",
            "demo/offline", 10, fake_runner, config=SwarmConfig(), blackboard=board
        )
        print(f"Database: {board.path}")
        print(f"Swarm verified (synthetic mock only): {result.verified}")
        print(f"Roles: {', '.join(result.roles_run)}")
        print(f"Message rows: {len(board.messages_for(challenge_id))}")
        print("Queue fixture created: 1 queued, 1 running, 1 done (unless older tasks are present).")
        print("No network requests, OpenCode calls, platform login, or flag submission were made.")
        return 0 if result.verified else 2
    finally:
        board.close()


if __name__ == "__main__":
    raise SystemExit(main())
