# -*- coding: utf-8 -*-
"""DACTF: bounded, evidence-first multi-role CTF swarm.

The coordinator separates reconnaissance, solving and verification.
Each challenge/role has its own persistent OpenCode session; different challenges
never share conversational state. The platform submitter remains outside this
module and is called only after the coordinator returns a verified candidate.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Callable, Optional


@dataclass(frozen=True)
class SwarmConfig:
    """Hard limits for one challenge; no unbounded agent spawning."""
    max_roles: int = 5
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
            "你的角色是 SOLVER。根据题面和侦察报告执行最有希望的解题路径；"
            "每个关键结论给出可复现命令/脚本/文件证据。只有真正推导出的答案才输出 "
            "FLAG: flag{...}；否则交付具体 HANDOFF。"
        )
    elif role == "verifier":
        instruction = (
            "你的角色是独立 VERIFIER。不要重复求解者的结论；审查其推导、脚本、"
            "产物和 flag 来源，尝试独立复现关键步骤。只有证据足以支持答案且格式正确时，"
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
    """Run Recon -> Solver -> independent Verifier, with one bounded Rescue.

    runner must be the existing local agent runner. This function never submits
    to a platform. A flag is returned only when the verifier explicitly approves.
    """
    cfg = config or SwarmConfig(timeout_seconds=timeout)
    if cfg.max_roles < 3:
        raise ValueError("max_roles must allow recon, solver and verifier")
    roles: list[str] = []
    transcript: list[str] = []
    last_session: Optional[str] = None

    def call(role: str, context: str = "") -> tuple[Optional[str], str]:
        nonlocal last_session
        roles.append(role)
        sid = session_id(challenge_id, role)
        flag, output, returned_session = runner(
            agent, _role_prompt(role, prompt, context), model,
            min(timeout, cfg.timeout_seconds), sid
        )
        last_session = returned_session or sid
        transcript.append(f"===== {role.upper()} =====\n{output}")
        return flag, output

    _, recon = call("recon")
    candidate, solve = call("solver", recon[-12000:])
    if not candidate:
        if cfg.enable_rescue and len(roles) + 2 <= cfg.max_roles:
            rescue_flag, rescue = call("rescue", (recon + "\n" + solve)[-16000:])
            candidate = rescue_flag
            solve = rescue
        if not candidate:
            return SwarmResult(None, "\n\n".join(transcript), last_session,
                               False, tuple(roles), "solver/rescue produced no flag")

    verify_context = (
        "候选 flag: " + candidate + "\n\n求解过程与证据：\n" + solve[-16000:]
    )
    _, verification = call("verifier", verify_context)
    approved = bool(re.search(r"(?im)^\s*VERDICT\s*:\s*VERIFIED\s*$", verification))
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
