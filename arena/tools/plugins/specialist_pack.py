# -*- coding: utf-8 -*-
"""Built-in read-only specialist helpers for static CTF artifact triage.

No network, subprocesses, binary execution, archive extraction, or file writes.
"""
from __future__ import annotations

import base64
import re
import struct
import urllib.parse


def register(registry):
    def _read(path, limit=4 * 1024 * 1024):
        if not path.is_file():
            raise ValueError("tool expects a regular file")
        if path.stat().st_size > limit:
            raise ValueError(f"file exceeds {limit} byte analysis limit")
        return path.read_bytes()

    def web_url_inventory(path, query="", **_kwargs):
        raw = _read(path)
        text = raw.decode("utf-8", errors="replace")
        pattern = re.compile(r"https?://[^\s\"'<>]+", re.I)
        urls = []
        seen = set()
        for match in pattern.finditer(text):
            candidate = match.group(0).rstrip(".,);]")
            if candidate not in seen:
                seen.add(candidate)
                parsed = urllib.parse.urlsplit(candidate)
                urls.append({
                    "url": candidate[:1000],
                    "host": parsed.hostname or "",
                    "path": parsed.path[:300],
                    "query_keys": sorted({k for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)})[:40],
                })
            if len(urls) >= 100:
                break
        return {"count": len(urls), "urls": urls}

    def crypto_base64_candidates(path, query="", **_kwargs):
        raw = _read(path)
        text = raw.decode("ascii", errors="ignore")
        tokens = re.findall(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{8,}={0,2}(?![A-Za-z0-9+/])", text)
        decoded = []
        seen = set()
        for token in tokens[:100]:
            try:
                value = base64.b64decode(token + "=" * ((-len(token)) % 4), validate=True)
            except Exception:
                continue
            if len(value) < 6 or value in seen:
                continue
            seen.add(value)
            printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in value) / len(value)
            decoded.append({"source_length": len(token), "decoded_length": len(value),
                            "printable_ratio": round(printable, 3),
                            "preview": value[:96].decode("utf-8", errors="replace")})
            if len(decoded) >= 30:
                break
        return {"candidates": decoded, "scanned_tokens": min(len(tokens), 100)}

    def crypto_xor_single_byte(path, query="", **_kwargs):
        raw = _read(path, limit=1024 * 1024)
        results = []
        for key in range(256):
            decoded = bytes(b ^ key for b in raw[:4096])
            printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in decoded) / max(1, len(decoded))
            preview = decoded[:100].decode("utf-8", errors="replace")
            lower = preview.lower()
            marker_hits = sum(token in lower for token in ("flag{", "ctf", " the ", " and ", "this", "http", "password"))
            score = printable + min(marker_hits, 4) * 0.08
            if printable >= 0.82:
                results.append({"key_hex": f"{key:02x}", "printable_ratio": round(printable, 3),
                                "language_marker_hits": marker_hits, "rank_score": round(score, 3),
                                "preview": preview})
        results.sort(key=lambda x: (x["rank_score"], x["printable_ratio"]), reverse=True)
        return {"top_candidates": results[:12], "sampled_bytes": min(len(raw), 4096)}

    def pwn_elf_hardening(path, query="", **_kwargs):
        raw = _read(path, limit=16 * 1024 * 1024)
        if len(raw) < 64 or raw[:4] != b"\x7fELF":
            raise ValueError("not a supported ELF file")
        elf_class, data = raw[4], raw[5]
        endian = "<" if data == 1 else ">" if data == 2 else None
        if elf_class not in (1, 2) or endian is None:
            raise ValueError("unsupported ELF class or byte order")
        if elf_class == 2:
            e_type = struct.unpack_from(endian + "H", raw, 16)[0]
            e_machine = struct.unpack_from(endian + "H", raw, 18)[0]
            e_entry = struct.unpack_from(endian + "Q", raw, 24)[0]
            phoff = struct.unpack_from(endian + "Q", raw, 32)[0]
            phentsize = struct.unpack_from(endian + "H", raw, 54)[0]
            phnum = struct.unpack_from(endian + "H", raw, 56)[0]
            fmt, min_size = endian + "IIQQQQQQ", 56
        else:
            e_type = struct.unpack_from(endian + "H", raw, 16)[0]
            e_machine = struct.unpack_from(endian + "H", raw, 18)[0]
            e_entry = struct.unpack_from(endian + "I", raw, 24)[0]
            phoff = struct.unpack_from(endian + "I", raw, 28)[0]
            phentsize = struct.unpack_from(endian + "H", raw, 42)[0]
            phnum = struct.unpack_from(endian + "H", raw, 44)[0]
            fmt, min_size = endian + "IIIIIIII", 32
        nx = None
        for idx in range(min(phnum, 256)):
            off = phoff + idx * phentsize
            if phentsize < min_size or off + min_size > len(raw):
                break
            fields = struct.unpack_from(fmt, raw, off)
            p_type = fields[0]
            p_flags = fields[1] if elf_class == 2 else fields[6]
            if p_type == 0x6474E551:
                nx = not bool(p_flags & 1)
        return {"class_bits": 64 if elf_class == 2 else 32,
                "endianness": "little" if data == 1 else "big",
                "type": e_type, "machine": e_machine, "entry_point": hex(e_entry),
                "nx": nx, "pie_hint": e_type == 3,
                "notes": ["PIE is a type-based hint; RELRO and stack-canary need deeper section/dynamic inspection."]}

    def reverse_pe_info(path, query="", **_kwargs):
        raw = _read(path, limit=16 * 1024 * 1024)
        if len(raw) < 0x40 or raw[:2] != b"MZ":
            raise ValueError("not a PE/MZ file")
        peoff = struct.unpack_from("<I", raw, 0x3C)[0]
        if peoff + 24 > len(raw) or raw[peoff:peoff + 4] != b"PE\x00\x00":
            raise ValueError("invalid or truncated PE header")
        machine, sections, timestamp, _, _, opt_size, characteristics = struct.unpack_from("<HHIIIHH", raw, peoff + 4)
        opt = peoff + 24
        magic = struct.unpack_from("<H", raw, opt)[0] if opt + 2 <= len(raw) else 0
        dll_chars_off = opt + (70 if magic == 0x20B else 70 if magic == 0x10B else -1)
        dll_chars = struct.unpack_from("<H", raw, dll_chars_off)[0] if dll_chars_off >= opt and dll_chars_off + 2 <= len(raw) else None
        return {"machine": hex(machine), "section_count": sections,
                "timestamp": timestamp, "optional_header_magic": hex(magic),
                "dll_characteristics": hex(dll_chars) if dll_chars is not None else None,
                "nx_compat": bool(dll_chars & 0x100) if dll_chars is not None else None,
                "dynamic_base": bool(dll_chars & 0x40) if dll_chars is not None else None,
                "characteristics": hex(characteristics)}

    def misc_pcap_summary(path, query="", **_kwargs):
        raw = _read(path, limit=16 * 1024 * 1024)
        magic = raw[:4]
        formats = {
            b"\xd4\xc3\xb2\xa1": ("pcap", "little", "microseconds"),
            b"\xa1\xb2\xc3\xd4": ("pcap", "big", "microseconds"),
            b"\x4d\x3c\xb2\xa1": ("pcap", "little", "nanoseconds"),
            b"\xa1\xb2\x3c\x4d": ("pcap", "big", "nanoseconds"),
            b"\x0a\x0d\x0d\x0a": ("pcapng", "mixed", "section-based"),
        }
        if magic not in formats:
            raise ValueError("unrecognized PCAP/PCAPNG magic")
        kind, endian, precision = formats[magic]
        result = {"format": kind, "endianness": endian, "timestamp_precision": precision,
                  "file_size": len(raw)}
        if kind == "pcap" and len(raw) >= 24:
            order = "<" if endian == "little" else ">"
            _, _, _, _, snaplen, network = struct.unpack_from(order + "HHIIII", raw, 4)
            result.update({"snaplen": snaplen, "linktype": network})
        return result

    registry.register("web_url_inventory", ("web", "recon", "verifier", "rescue"),
                      "Extract URLs and query-key names from a local text artifact; no requests are made.", web_url_inventory)
    registry.register("crypto_base64_candidates", ("crypto", "misc", "verifier", "rescue"),
                      "Find and preview bounded Base64 decode candidates from a local artifact.", crypto_base64_candidates)
    registry.register("crypto_xor_single_byte", ("crypto", "misc", "verifier", "rescue"),
                      "Rank single-byte XOR candidates by printable-byte ratio.", crypto_xor_single_byte)
    registry.register("pwn_elf_hardening", ("pwn", "reverse", "verifier", "rescue"),
                      "Read ELF headers and program headers for NX and PIE hints; never executes the file.", pwn_elf_hardening)
    registry.register("reverse_pe_info", ("reverse", "verifier", "rescue"),
                      "Read PE headers and mitigation flags; never executes the file.", reverse_pe_info)
    registry.register("misc_pcap_summary", ("misc", "web", "verifier", "rescue"),
                      "Read PCAP/PCAPNG global metadata only; no packet replay or network access.", misc_pcap_summary)
