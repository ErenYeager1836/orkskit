"""orkskit: a reference implementation of the Open Revocable Key Standard (ORKS)."""

from orkskit.keyformat import InvalidKey, OrksKey, find_keys, is_valid, mint, parse

SPEC_VERSION = "0.2"
"""ORKS draft implemented, pinned to upstream commit e1258a4 (2026-11-29)."""

__version__ = "0.1.0.dev0"

__all__ = ["SPEC_VERSION", "InvalidKey", "OrksKey", "find_keys", "is_valid", "mint", "parse"]
