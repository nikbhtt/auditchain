"""Hashing rules for the chain.

Each stored event gets two digests:

* ``payload_hash`` - SHA-256 of the canonical JSON payload. The chain covers this
  digest, not the raw payload, so a retention rule can later drop the payload
  (for privacy) without breaking verification.
* ``hash`` - SHA-256 (or HMAC-SHA256 when a key is set) over the previous hash
  and the canonical core fields plus ``payload_hash``.

Changing, removing, inserting or reordering any row changes every hash after it.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Mapping

GENESIS = "0" * 64
CORE_FIELDS = ("seq", "event_id", "ts", "actor", "action", "resource", "outcome", "source")


def canonical(obj: Any) -> bytes:
    """Stable JSON bytes: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def payload_hash(payload: Any) -> str:
    return hashlib.sha256(canonical(payload if payload is not None else {})).hexdigest()


def event_digest(row: Mapping[str, Any]) -> bytes:
    core = {k: row[k] for k in CORE_FIELDS}
    core["payload_hash"] = row["payload_hash"]
    return canonical(core)


def link_hash(prev_hash: str, row: Mapping[str, Any], key: bytes | None = None) -> str:
    message = prev_hash.encode() + b"|" + event_digest(row)
    if key:
        return hmac.new(key, message, hashlib.sha256).hexdigest()
    return hashlib.sha256(message).hexdigest()
