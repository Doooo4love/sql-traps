"""Scan SQL for the queries that run fine and return the wrong rows."""

from .cli import Finding, __version__, main, scan_file, scan_text

__all__ = ["scan_text", "scan_file", "main", "Finding",
           "__version__"]
