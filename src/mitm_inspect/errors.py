"""Domain exception hierarchy for mitm-inspect."""

from __future__ import annotations


class MitmInspectError(Exception):
    """Base error for mitm-inspect CLI and library operations."""

    exit_code: int = 1


class UsageError(MitmInspectError):
    """Invalid CLI arguments or missing capture path."""

    exit_code: int = 2


class CaptureNotFoundError(MitmInspectError):
    """Specified .mitm capture file does not exist or is not a regular file."""

    exit_code: int = 1


class CaptureReadError(MitmInspectError):
    """Failed to parse a .mitm capture file (e.g., corrupted tnetstring)."""

    exit_code: int = 1
