# -*- coding: utf-8 -*-
"""Fail-closed Docker runner for DACTF read-only expert tools.

This runs the stdlib-only expert_tools.py inside a network-disabled container.
It does not run OpenCode or execute challenge binaries.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
from pathlib import Path

DEFAULT_IMAGE = os.environ.get("DACTF_TOOL_IMAGE", "python:3.12-slim")


class SandboxUnavailable(RuntimeError):
    pass


def docker_command(workspace: str, tools_dir: str, role: str, tool: str,
                   path: str = ".", query: str = "", encoding: str = "base64",
                   image: str = DEFAULT_IMAGE) -> list[str]:
    root = Path(workspace).expanduser().resolve(strict=True)
    tools = Path(tools_dir).expanduser().resolve(strict=True)
    script = tools / "expert_tools.py"
    if not script.is_file():
        raise ValueError("expert_tools.py not found in tools directory")
    if not root.is_dir():
        raise ValueError("challenge workspace must be a directory")
    if not shutil.which("docker"):
        raise SandboxUnavailable("Docker is unavailable; refusing host execution")
    cmd = [
        "docker", "run", "--rm", "--network", "none",
        "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--pids-limit", "128", "--memory", "512m", "--cpus", "1.0",
        "--user", "10001:10001",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
        "--mount", f"type=bind,src={root},dst=/workspace,readonly",
        "--mount", f"type=bind,src={tools},dst=/opt/dactf/tools,readonly",
        image, "python", "/opt/dactf/tools/expert_tools.py",
        "--workspace", "/workspace", "--role", role,
        "--tool", tool, "--path", path, "--encoding", encoding,
    ]
    if query:
        cmd += ["--query", query]
    return cmd


def run_sandboxed_tool(workspace: str, tools_dir: str, role: str, tool: str,
                       path: str = ".", query: str = "", encoding: str = "base64",
                       timeout: int = 45, image: str = DEFAULT_IMAGE) -> subprocess.CompletedProcess:
    cmd = docker_command(workspace, tools_dir, role, tool, path, query, encoding, image)
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=max(1, min(120, timeout)),
                              check=False)
    except subprocess.TimeoutExpired:
        raise TimeoutError("Docker expert tool exceeded its execution deadline")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--tools-dir", default=str(Path(__file__).resolve().parent))
    ap.add_argument("--role", required=True)
    ap.add_argument("--tool", required=True)
    ap.add_argument("--path", default=".")
    ap.add_argument("--query", default="")
    ap.add_argument("--encoding", choices=("base64", "hex", "url"), default="base64")
    ap.add_argument("--timeout", type=int, default=45)
    ap.add_argument("--image", default=DEFAULT_IMAGE)
    args = ap.parse_args(argv)
    try:
        result = run_sandboxed_tool(args.workspace, args.tools_dir, args.role, args.tool,
                                    args.path, args.query, args.encoding, args.timeout, args.image)
        if result.stdout:
            print(result.stdout, end="")
        if result.stderr:
            print(result.stderr, end="", file=__import__("sys").stderr)
        return result.returncode
    except Exception as exc:
        print(f"DACTF_SANDBOX_ERROR: {type(exc).__name__}: {exc}", file=__import__("sys").stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
