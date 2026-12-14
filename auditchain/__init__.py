"""Tamper-evident audit log pipeline: JSONL in, hash-chained DuckDB table out."""

from .chain import GENESIS, event_digest, link_hash
from .store import AuditStore, IngestResult
from .verify import VerifyReport, verify

__all__ = [
    "GENESIS",
    "AuditStore",
    "IngestResult",
    "VerifyReport",
    "event_digest",
    "link_hash",
    "verify",
]
__version__ = "0.1.0"
