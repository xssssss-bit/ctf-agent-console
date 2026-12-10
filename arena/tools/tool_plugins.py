# -*- coding: utf-8 -*-
"""Small trusted-extension registry for DACTF expert tools.

Plugin modules are trusted Python code. They are loaded only from the explicit
plugins directory and execute inside sandbox.py's Docker container at runtime.
"""
from __future__ import annotations

import importlib.util
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass(frozen=True)
class ToolPlugin:
    name: str
    roles: tuple[str, ...]
    description: str
    handler: Callable


class ToolRegistry:
    def __init__(self, valid_roles):
        self.valid_roles = frozenset(valid_roles)
        self._plugins: dict[str, ToolPlugin] = {}

    def register(self, name: str, roles, description: str, handler: Callable) -> None:
        key = str(name).strip().lower()
        role_set = tuple(sorted(set(str(r).lower() for r in roles)))
        if not re.fullmatch(r"[a-z][a-z0-9_]{1,47}", key):
            raise ValueError("invalid plugin tool name")
        if key in self._plugins:
            raise ValueError(f"duplicate plugin tool: {key}")
        if not role_set or not set(role_set).issubset(self.valid_roles):
            raise ValueError("plugin roles must be a non-empty subset of known experts")
        if not callable(handler):
            raise TypeError("plugin handler must be callable")
        if len(self._plugins) >= 64:
            raise ValueError("plugin registry limit reached")
        self._plugins[key] = ToolPlugin(key, role_set, str(description)[:240], handler)

    def get(self, name: str) -> ToolPlugin | None:
        return self._plugins.get(str(name).lower())

    def names_for(self, role: str) -> tuple[str, ...]:
        role = str(role).lower()
        return tuple(sorted(p.name for p in self._plugins.values() if role in p.roles))

    def load_directory(self, directory: str | Path) -> tuple[str, ...]:
        root = Path(directory)
        if not root.exists():
            return ()
        loaded = []
        for path in sorted(root.glob("*.py")):
            if path.is_symlink() or path.name.startswith("_"):
                continue
            spec = importlib.util.spec_from_file_location(
                f"dactf_tool_plugin_{path.stem}", path
            )
            if spec is None or spec.loader is None:
                raise ImportError(f"cannot load plugin module: {path.name}")
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            register = getattr(module, "register", None)
            if not callable(register):
                raise TypeError(f"{path.name} must expose register(registry)")
            register(self)
            loaded.append(path.stem)
        return tuple(loaded)

    def __len__(self) -> int:
        return len(self._plugins)
