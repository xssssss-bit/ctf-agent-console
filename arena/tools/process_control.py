# -*- coding: utf-8 -*-
"""Process-tree registry for early cancellation of running OpenCode workers."""
from __future__ import annotations

import os
import signal
import subprocess
import threading

_LOCK = threading.RLock()
_ACTIVE: dict[str, subprocess.Popen] = {}
_CANCELLED: set[str] = set()


def register(session: str | None, process: subprocess.Popen) -> None:
    if not session:
        return
    with _LOCK:
        _ACTIVE[session] = process
        already_cancelled = session in _CANCELLED
    if already_cancelled:
        cancel_session(session)


def unregister(session: str | None, process: subprocess.Popen | None = None) -> None:
    if not session:
        return
    with _LOCK:
        current = _ACTIVE.get(session)
        if process is None or current is process:
            _ACTIVE.pop(session, None)


def reset_session(session: str | None) -> None:
    """Clear a prior run's cancellation before scheduling a fresh invocation."""
    if not session:
        return
    with _LOCK:
        _CANCELLED.discard(session)


def is_cancelled(session: str | None) -> bool:
    if not session:
        return False
    with _LOCK:
        return session in _CANCELLED


def cancel_session(session: str) -> bool:
    """Terminate the whole process tree for a session; safe if it already exited."""
    with _LOCK:
        _CANCELLED.add(session)
        process = _ACTIVE.get(session)
    if process is None or process.poll() is not None:
        return False
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=10, check=False,
            )
        else:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
        return True
    except (OSError, subprocess.SubprocessError):
        try:
            process.kill()
            return True
        except OSError:
            return False


def cancel_sessions(sessions) -> tuple[str, ...]:
    stopped = []
    for session in sessions:
        if session and cancel_session(str(session)):
            stopped.append(str(session))
    return tuple(stopped)
