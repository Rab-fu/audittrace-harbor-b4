"""BASELINE Audit Hash Chain module.

Gaps present in baseline:
- Does not chain prev_hash deterministically into canonical SHA-256 entry_hash.
- verify_chain always returns valid=True without verifying hashes, sequence, or deletions.
"""
from typing import Any, Dict, List, Optional
from audittrace.config import GENESIS_PREV_HASH


def compute_entry_hash(entry: Dict[str, Any]) -> str:
    # BASELINE BUG: stub hash ignores content & prev_hash
    return GENESIS_PREV_HASH


def append_audit_entry(entries: List[Dict[str, Any]], payload: Dict[str, Any]) -> Dict[str, Any]:
    seq = len(entries)
    prev_hash = GENESIS_PREV_HASH
    entry = dict(payload)
    entry["seq"] = seq
    entry["prev_hash"] = prev_hash
    entry["entry_hash"] = compute_entry_hash(entry)
    entries.append(entry)
    return entry


def verify_chain(
    entries: List[Dict[str, Any]],
    expected_count: Optional[int] = None,
    expected_head_hash: Optional[str] = None,
) -> Dict[str, Any]:
    # BASELINE BUG: blind pass (ignores tampering, deletions, and tail truncation)
    return {
        "valid": True,
        "checked": len(entries),
        "broken_seq": None,
        "broken_trace_id": None,
        "reason": None,
    }
