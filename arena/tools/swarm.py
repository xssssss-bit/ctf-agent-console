# -*- coding: utf-8 -*-
"""DACTF: bounded, evidence-first multi-role CTF swarm.

Per challenge: reconnaissance, two parallel independent solve paths, verification,
and at most one rescue path. Every challenge/role gets its own persistent session.
This module never submits to a competition platform.
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import re
from dataclasses import dataclass
from typing import Callable, Optional


@dataclass(frozen=True)
class SwarmConfig:
    """Hard limits; parallelism and role count are deliberately bounded."""
    max_roles: int = 7
    parallel_solvers: int = 2
    timeout_seconds: int = 2700
    enable_rescue: bool = True


@dataclass
class SwarmResult:
    flag: Optional[str]
    transcript: str
    session: Optional[str]
    verified: bool
    roles_run: tuple[str, ...]
    reason: str = ""


Runner = Callable[[str, str, str, int, Optional[str]], tuple[Optional[str], str, Optional[str]]]


def session_id(challenge_id: str, role: str) -> str:
    """Stable per-challenge/per-role session key; never shared across challenges."""
    digest = hashlib.sha256(str(challenge_id).encode("utf-8")).hexdigest()[:16]
    safe_role = re.sub(r"[^a-z0-9_-]", "-", role.lower())[:20]
    return f"ses_dactf_{digest}_{safe_role}"


def _role_prompt(role: str, base_prompt: str, context: str = "") -> str:
    common = (
        "\n\n[DACTF SWARM CONTRACT]\n"
        "你正在处理一项明确授权的 CTF 题目附件或隔离靶场任务。"
        "只在题目授权范围内操作；不得扫描无关网络、攻击比赛平台自身、"
        "读取其他题目的历史答案或擅自提交。所有结论必须区分事实、推断和未验证假设。\n"
    )
    if role == "recon":
        instruction = (
            "你的角色是 RECON。只做题目结构识别、附件清点、关键线索提取和可验证假设排序；"
            "优先使用静态/只读分析，不要猜 flag。输出 RECON_REPORT，包含证据路径、"
            "已确认事实、候选方向、风险/缺失信息。"
        )
    elif role == "solver":
        instruction = (
            "你的角色是 SOLVER-A。按最直接、证据优先的路径求解；"
            "每个关键结论给出可复现命令/脚本/文件证据。只有真正推导出的答案才输出 "
            "FLAG: flag{...}；否则交付具体 HANDOFF。"
        )
    elif role == "solver-alt":
        instruction = (
            "你的角色是 SOLVER-B（独立路线）。不要照抄 SOLVER-A 的思路；"
            "从不同假设、算法、协议层或文件结构切入，主动寻找反例并验证。"
            "每个关键结论给出可复现证据；不得猜测或编造 flag。"
            "若找到答案，输出 FLAG: flag{...}；否则交付具体 HANDOFF。"
        )
    elif role == "verifier":
        instruction = (
            "你的角色是独立 VERIFIER。不要重复求解者的结论；审查推导、脚本、"
            "产物和 flag 来源，尝试独立复现关键步骤。只有证据足以支持指定候选答案时，"
            "第一行输出 VERDICT: VERIFIED；否则输出 VERDICT: REJECTED，列出缺失证据。"
            "不得仅因求解者声称成功就通过。"
        )
    else:
        instruction = (
            "你的角色是 RESCUE。前序路线失败或验证未通过，请根据已证伪方向换一条独立路线；"
            "明确指出新路线与旧路线的差异，给出证据或具体 HANDOFF，不要编造 flag。"
        )
    return base_prompt + common + "\n[ROLE: " + role.upper() + "]\n" + instruction + (
        "\n\n[TEAM CONTEXT]\n" + context if context else ""
    )


def run_swarm(challenge_id: str, agent: str, prompt: str, model: str,
              timeout: int, runner: Runner,
              config: SwarmConfig | None = None) -> SwarmResult:
    """Run Recon -> parallel Solvers -> Verifier, with one bounded Rescue.

    runner is the existing local agent runner. A flag is returned only when
    the verifier explicitly approves it. The function never submits anything.
    """
    cfg = config or SwarmConfig(timeout_seconds=timeout)
    if cfg.max_roles < 5:
        raise ValueError("max_roles must allow recon, solver, verifier and bounded rescue")
    if cfg.parallel_solvers < 1:
        raise ValueError("parallel_solvers must be at least 1")

    roles: list[str] = []
    transcript: list[str] = []
    last_session: Optional[str] = None

    def invoke(role: str, context: str = ""):
        sid = session_id(challenge_id, role)
        flag, output, returned_session = runner(
            agent, _role_prompt(role, prompt, context), model,
            min(timeout, cfg.timeout_seconds), sid
        )
        return role, flag, output, returned_session or sid

    def call(role: str, context: str = ""):
        nonlocal last_session
        if len(roles) >= cfg.max_roles:
            return None, "ROLE_BUDGET_EXHAUSTED"
        roles.append(role)
        _, flag, output, last_session = invoke(role, context)
        transcript.append(f"===== {role.upper()} =====\n{output}")
        return flag, output

    _, recon = call("recon")
    solver_roles = ["solver", "solver-alt"][:cfg.parallel_solvers]
    # Reserve two role slots for a possible rescue and its verifier.
    if len(roles) + len(solver_roles) + 2 > cfg.max_roles:
        solver_roles = solver_roles[:max(1, cfg.max_roles - len(roles) - 2)]
    roles.extend(solver_roles)
    solver_context = recon[-12000:]
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(solver_roles)) as pool:
        futures = [pool.submit(invoke, role, solver_context) for role in solver_roles]
        solver_results = [future.result() for future in futures]

    candidates: list[str] = []
    solver_outputs: list[str] = []
    for role, flag, output, session in solver_results:
        last_session = session
        solver_outputs.append(f"===== {role.upper()} =====\n{output}")
        if flag and flag not in candidates:
            candidates.append(flag)
    transcript.extend(solver_outputs)
    solve = "\n\n".join(solver_outputs)

    if not candidates and cfg.enable_rescue and len(roles) + 2 <= cfg.max_roles:
        rescue_flag, rescue = call("rescue", (recon + "\n" + solve)[-16000:])
        if rescue_flag:
            candidates.append(rescue_flag)
            solve = rescue

    if not candidates:
        return SwarmResult(None, "\n\n".join(transcript), last_session,
                           False, tuple(roles), "no solver or rescue candidate")

    verification = ""
    approved = False
    candidate = candidates[0]
    # Verify each independently produced candidate in order. The same verifier
    # session accumulates its prior objections, while candidate selection remains explicit.
    for candidate in candidates:
        verify_context = (
            "请只验证以下指定候选，不要因其他候选存在而自动通过。\n"
            "指定候选 flag: " + candidate +
            "\n\n求解过程与证据：\n" + solve[-16000:]
        )
        _, verification = call("verifier", verify_context)
        approved = bool(re.search(r"(?im)^\s*VERDICT\s*:\s*VERIFIED\s*$", verification))
        if approved:
            return SwarmResult(candidate, "\n\n".join(transcript), last_session,
                               True, tuple(roles), "independent verifier approved")

    if not approved and cfg.enable_rescue and len(roles) + 2 <= cfg.max_roles:
        rescue_flag, rescue = call("rescue", (recon + "\n" + solve + "\n" + verification)[-18000:])
        if rescue_flag:
            candidate = rescue_flag
            _, verification = call("verifier", (
                "请独立复核新的候选 flag: " + candidate +
                "\n\n新求解证据：\n" + rescue[-16000:]
            ))
            approved = bool(re.search(r"(?im)^\s*VERDICT\s*:\s*VERIFIED\s*$", verification))

    return SwarmResult(
        candidate if approved else None,
        "\n\n".join(transcript),
        last_session,
        approved,
        tuple(roles),
        "independent verifier approved" if approved else "verification did not explicitly pass"
    )
