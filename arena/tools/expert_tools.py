# -*- coding: utf-8 -*-
"""DACTF expert tool registry: bounded, read-only challenge-file analysis.

No network access, shell execution, archive extraction, or challenge-binary execution.
All paths are confined to an explicitly selected workspace.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
import re
import sys
import urllib.parse
import zipfile
import tarfile
from pathlib import Path

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_RESULTS = 500
ROLES = {
    "recon": ("list_files", "file_info", "sha256", "strings", "search_text", "archive_list"),
    "web": ("list_files", "file_info", "sha256", "strings", "search_text", "decode_text", "archive_list"),
    "crypto": ("list_files", "file_info", "sha256", "strings", "entropy", "decode_text"),
    "pwn": ("list_files", "file_info", "sha256", "strings", "elf_info", "search_text"),
    "reverse": ("list_files", "file_info", "sha256", "strings", "elf_info", "search_text", "archive_list"),
    "misc": ("list_files", "file_info", "sha256", "strings", "entropy", "decode_text", "archive_list", "pcap_info"),
    "verifier": ("list_files", "file_info", "sha256", "strings", "search_text", "entropy", "archive_list", "elf_info", "pcap_info", "decode_text"),
    "rescue": ("list_files", "file_info", "sha256", "strings", "search_text", "entropy", "archive_list", "elf_info", "pcap_info", "decode_text"),
}
PUBLIC_TOOLS = ("list_files", "file_info", "sha256", "strings", "search_text")

try:
    from .tool_plugins import ToolRegistry
except ImportError:
    from tool_plugins import ToolRegistry

PLUGIN_REGISTRY = ToolRegistry(ROLES)
PLUGIN_REGISTRY.load_directory(Path(__file__).resolve().parent / "plugins")




def tool_catalog(role: str, workspace: str = "") -> str:
    role = str(role).lower()
    allowed = tuple(ROLES.get(role, ())) + PLUGIN_REGISTRY.names_for(role)
    if not allowed:
        return "本角色没有注册工具。"
    workspace_arg = '"' + workspace.replace('"', '') + '"' if workspace else '"<题目目录绝对路径>"'
    return (
        "\n[DACTF EXPERT TOOLBOX — READ ONLY; SANDBOX INTEGRATION STATUS: MANUAL ONLY]\n"
        "命令模板（需由受控执行器显式调用）：python tools/sandbox.py --workspace " + workspace_arg + " --role "
        + str(role).lower()
        + " --tool <工具名> [参数]\n"
        "重要：当前 OpenCode 蜂群编排器尚未把这些工具注册为可强制调用的工具通道；本段只是提示文本，不能构成安全隔离，也不能证明 Agent 已在 Docker 内运行。"
        "只有实际执行 sandbox.py 时，才会应用 Docker 的 --network none、只读挂载、资源限制；Docker 不可用时 fail closed，不得回退宿主机。"
        "路径必须相对工作区。输出为 JSON。\n"
        "本角色可用工具：" + ", ".join(allowed) + "\n"
        "常用示例：\n"
        "python tools/sandbox.py --workspace " + workspace_arg + " --role " + str(role).lower()
        + " --tool list_files\n"
        "python tools/sandbox.py --workspace " + workspace_arg + " --role " + str(role).lower()
        + " --tool strings --path files/challenge.bin\n"
        "python tools/sandbox.py --workspace " + workspace_arg + " --role " + str(role).lower()
        + " --tool sha256 --path files/challenge.bin\n"
        "禁止通过其他命令绕过本工具权限边界。"
    )

def _rooted(workspace: str, rel: str = ".") -> Path:
    root = Path(workspace).expanduser().resolve(strict=True)
    candidate = root / rel
    if candidate.is_symlink():
        raise ValueError("symlink paths are not accepted")
    target = candidate.resolve(strict=True)
    if target != root and root not in target.parents:
        raise ValueError("path escapes challenge workspace")
    if target.is_symlink():
        raise ValueError("symlink targets are not accepted")
    return target


def _read(path: Path) -> bytes:
    if not path.is_file():
        raise ValueError("path is not a regular file")
    size = path.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValueError(f"file exceeds {MAX_FILE_BYTES} byte read limit")
    return path.read_bytes()


def _strings(data: bytes, min_length: int = 4, limit: int = 200) -> list[str]:
    pattern = rb"[\x20-\x7e]{%d,}" % max(3, min(32, int(min_length)))
    return [x.decode("ascii", "replace")[:500] for x in re.findall(pattern, data)[:max(1, min(500, limit))]]


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    return round(-sum((n / len(data)) * math.log2(n / len(data)) for n in counts if n), 5)


def _pcap_info(data: bytes) -> dict:
    if len(data) < 24:
        raise ValueError("file is too small for a PCAP global header")
    magic = data[:4]
    formats = {
        b"\xd4\xc3\xb2\xa1": ("little", "microseconds"),
        b"\xa1\xb2\xc3\xd4": ("big", "microseconds"),
        b"\x4d\x3c\xb2\xa1": ("little", "nanoseconds"),
        b"\xa1\xb2\x3c\x4d": ("big", "nanoseconds"),
    }
    if magic not in formats:
        raise ValueError("classic PCAP magic not recognized (PCAPNG is not parsed)")
    endian, precision = formats[magic]
    return {"format": "pcap", "byte_order": endian, "timestamp_precision": precision,
            "version": f"{int.from_bytes(data[4:6], endian)}.{int.from_bytes(data[6:8], endian)}",
            "snaplen": int.from_bytes(data[16:20], endian),
            "linktype": int.from_bytes(data[20:24], endian),
            "note": "header-only metadata; packet payloads are not decoded"}


def run_tool(workspace: str, role: str, tool: str, path: str = ".", query: str = "",
             min_length: int = 4, limit: int = 200, encoding: str = "base64") -> dict:
    role = str(role).lower()
    tool = str(tool).lower()
    plugin = PLUGIN_REGISTRY.get(tool)
    if plugin is not None:
        if role not in plugin.roles:
            raise PermissionError(f"{tool!r} is not allowed for role {role!r}")
        target = _rooted(workspace, path)
        if target.is_file() and target.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"file exceeds {MAX_FILE_BYTES} byte plugin read limit")
        result = plugin.handler(target, query=query, min_length=min_length,
                                limit=limit, encoding=encoding)
        return {"tool": tool, "path": str(path), "plugin": True, "result": result}
    allowed = ROLES.get(role, ())
    if tool not in allowed:
        raise PermissionError(f"{tool!r} is not allowed for role {role!r}")
    target = _rooted(workspace, path)
    if tool == "list_files":
        if not target.is_dir():
            raise ValueError("list_files requires a directory")
        rows = []
        for item in sorted(target.rglob("*")):
            if len(rows) >= MAX_RESULTS:
                break
            try:
                resolved = item.resolve(strict=True)
                root = Path(workspace).expanduser().resolve(strict=True)
                if resolved != root and root not in resolved.parents:
                    continue
                if item.is_symlink():
                    continue
                rows.append({"path": item.relative_to(root).as_posix(),
                             "type": "dir" if item.is_dir() else "file",
                             "size": item.stat().st_size if item.is_file() else None})
            except OSError:
                continue
        return {"tool": tool, "count": len(rows), "items": rows}
    if tool == "archive_list":
        data = _read(target)
        entries = []
        if zipfile.is_zipfile(target):
            with zipfile.ZipFile(target) as zf:
                for item in zf.infolist()[:MAX_RESULTS]:
                    # Listing only: no extraction and no member reads.
                    entries.append({"name": item.filename, "size": item.file_size,
                                    "compressed_size": item.compress_size})
            kind = "zip"
        elif tarfile.is_tarfile(target):
            with tarfile.open(target, "r:*") as tf:
                for item in tf.getmembers()[:MAX_RESULTS]:
                    entries.append({"name": item.name, "size": item.size,
                                    "type": "file" if item.isfile() else "non-regular"})
            kind = "tar"
        else:
            raise ValueError("unsupported archive format")
        return {"tool": tool, "format": kind, "count": len(entries), "entries": entries}
    data = _read(target)
    if tool == "file_info":
        return {"tool": tool, "path": str(path), "size": len(data),
                "suffix": target.suffix.lower(), "header_hex": data[:32].hex()}
    if tool == "sha256":
        return {"tool": tool, "path": str(path), "sha256": hashlib.sha256(data).hexdigest()}
    if tool == "strings":
        return {"tool": tool, "path": str(path), "strings": _strings(data, min_length, limit)}
    if tool == "entropy":
        return {"tool": tool, "path": str(path), "bytes": len(data), "shannon_entropy_bits_per_byte": _entropy(data)}
    if tool == "search_text":
        needle = query.encode("utf-8")
        if not needle:
            raise ValueError("query is required")
        hits = []
        for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            if query.casefold() in line.casefold():
                hits.append({"line": number, "text": line[:1000]})
                if len(hits) >= max(1, min(200, limit)):
                    break
        return {"tool": tool, "path": str(path), "hits": hits}
    if tool == "decode_text":
        value = data.decode("utf-8", "replace").strip()
        if encoding == "base64":
            decoded = base64.b64decode(value, validate=True)
        elif encoding == "hex":
            decoded = bytes.fromhex(value)
        elif encoding == "url":
            decoded = urllib.parse.unquote_to_bytes(value)
        else:
            raise ValueError("encoding must be base64, hex, or url")
        return {"tool": tool, "encoding": encoding, "decoded_hex": decoded[:4096].hex(),
                "decoded_text": decoded[:4096].decode("utf-8", "replace")}
    if tool == "elf_info":
        if len(data) < 20 or data[:4] != b"\x7fELF":
            raise ValueError("ELF magic not found")
        cls = {1: "32-bit", 2: "64-bit"}.get(data[4], "unknown")
        endian = {1: "little", 2: "big"}.get(data[5])
        if not endian:
            raise ValueError("unknown ELF byte order")
        return {"tool": tool, "class": cls, "byte_order": endian,
                "type": int.from_bytes(data[16:18], endian),
                "machine": int.from_bytes(data[18:20], endian),
                "note": "static header inspection only; binary was not executed"}
    if tool == "pcap_info":
        return {"tool": tool, **_pcap_info(data)}
    raise ValueError("unknown tool")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--role", required=True, choices=sorted(ROLES))
    parser.add_argument("--tool", required=True)
    parser.add_argument("--path", default=".")
    parser.add_argument("--query", default="")
    parser.add_argument("--min-length", type=int, default=4)
    parser.add_argument("--limit", type=int, default=200)
    parser.add_argument("--encoding", choices=("base64", "hex", "url"), default="base64")
    args = parser.parse_args(argv)
    try:
        result = run_tool(args.workspace, args.role, args.tool, args.path, args.query,
                          args.min_length, args.limit, args.encoding)
        print(json.dumps({"ok": True, "result": result}, ensure_ascii=False))
        return 0
    except Exception as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__, "message": str(exc)},
                         ensure_ascii=False))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
