"""Bounded, path-safe extraction for untrusted CTF challenge archives."""
import os
import re
import shutil
import stat
import tarfile
import tempfile
import zipfile
from pathlib import PurePosixPath

MAX_FILES = 1000
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_COMPRESSION_RATIO = 200
MAX_PATH_DEPTH = 12
MAX_PATH_LENGTH = 240
CHUNK_SIZE = 1024 * 1024


def _safe_name(name):
    name = str(name or "").replace("\\", "/")
    if not name or "\x00" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    parts = PurePosixPath(name).parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None
    if len(parts) > MAX_PATH_DEPTH or len(name) > MAX_PATH_LENGTH:
        return None
    return "/".join(parts)


def safe_unpack(archive_path, destination):
    """Extract ZIP/TAR into destination/_extracted; return file count or 0 on rejection."""
    archive_path = os.path.abspath(archive_path)
    destination = os.path.abspath(destination)
    out = os.path.join(destination, "_extracted")
    os.makedirs(destination, exist_ok=True)
    stage = tempfile.mkdtemp(prefix=".extract-", dir=destination)
    entries = []
    total = 0
    seen = set()
    compressed_total = 0
    archive = None
    try:
        if zipfile.is_zipfile(archive_path):
            archive = zipfile.ZipFile(archive_path)
            for info in archive.infolist():
                name = _safe_name(info.filename)
                if name is None:
                    raise ValueError("unsafe archive path")
                if info.is_dir():
                    continue
                mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(mode):
                    raise ValueError("symbolic links are not allowed")
                size = int(info.file_size)
                compressed = int(info.compress_size)
                compressed_total += compressed
                if size > MAX_FILE_BYTES:
                    raise ValueError("single file size limit exceeded")
                if size and (compressed <= 0 or size / compressed > MAX_COMPRESSION_RATIO):
                    raise ValueError("compression ratio limit exceeded")
                entries.append((name, size, lambda i=info, z=archive: z.open(i, "r")))
        elif tarfile.is_tarfile(archive_path):
            archive = tarfile.open(archive_path, "r:*")
            for member in archive.getmembers():
                if not member.isfile():
                    continue
                name = _safe_name(member.name)
                if name is None:
                    raise ValueError("unsafe archive path")
                size = int(member.size)
                if size > MAX_FILE_BYTES:
                    raise ValueError("single file size limit exceeded")
                entries.append((name, size, lambda m=member, t=archive: t.extractfile(m)))
        else:
            return 0

        if len(entries) > MAX_FILES:
            raise ValueError("file count limit exceeded")
        for name, size, _ in entries:
            if name in seen:
                raise ValueError("duplicate archive path")
            seen.add(name)
            total += size
            if total > MAX_TOTAL_BYTES:
                raise ValueError("total extraction size limit exceeded")
        if zipfile.is_zipfile(archive_path):
            if total and (compressed_total <= 0 or total / compressed_total > MAX_COMPRESSION_RATIO):
                raise ValueError("archive compression ratio limit exceeded")
        else:
            archive_bytes = max(1, os.path.getsize(archive_path))
            if total and total / archive_bytes > MAX_COMPRESSION_RATIO:
                raise ValueError("archive compression ratio limit exceeded")

        written = 0
        actual_total = 0
        for name, expected_size, opener in entries:
            target = os.path.abspath(os.path.join(stage, *name.split("/")))
            if os.path.commonpath((stage, target)) != stage:
                raise ValueError("path escaped extraction root")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            actual_file = 0
            source = opener()
            if source is None:
                raise ValueError("archive member cannot be read")
            with source, open(target, "wb") as output:
                while True:
                    chunk = source.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    actual_file += len(chunk)
                    actual_total += len(chunk)
                    if actual_file > MAX_FILE_BYTES or actual_total > MAX_TOTAL_BYTES:
                        raise ValueError("actual extraction size limit exceeded")
                    output.write(chunk)
            if actual_file != expected_size:
                raise ValueError("archive member size mismatch")
            written += 1

        if os.path.exists(out):
            shutil.rmtree(out)
        os.replace(stage, out)
        stage = ""
        return written
    except Exception:
        return 0
    finally:
        if archive is not None:
            archive.close()
        if stage and os.path.exists(stage):
            shutil.rmtree(stage, ignore_errors=True)
