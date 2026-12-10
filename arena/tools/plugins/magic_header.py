# -*- coding: utf-8 -*-
"""Example trusted extension: identify common file signatures."""
def register(registry):
    def detect_header(path, query="", **_kwargs):
        if not path.is_file():
            raise ValueError("magic_header requires a regular file")
        with path.open("rb") as handle:
            header = handle.read(16)
        signatures = {
            b"\x7fELF": "ELF",
            b"PK\x03\x04": "ZIP",
            b"\x1f\x8b": "GZIP",
            b"\x89PNG\r\n\x1a\n": "PNG",
            b"GIF87a": "GIF87a",
            b"GIF89a": "GIF89a",
            b"\xff\xd8\xff": "JPEG",
            b"SQLite format 3\x00": "SQLite",
        }
        matched = next((name for sig, name in signatures.items() if header.startswith(sig)), None)
        return {"detected_type": matched or "unknown", "header_hex": header.hex()}
    registry.register(
        "magic_header",
        ("recon", "misc", "reverse", "verifier", "rescue"),
        "Read the first 16 bytes and identify a common file signature.",
        detect_header,
    )
