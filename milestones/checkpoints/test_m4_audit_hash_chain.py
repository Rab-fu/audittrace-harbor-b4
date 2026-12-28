"""M4 Checkpoint: Double-entry balance, idempotency, and SHA-256 audit hash chain."""
from audittrace.common.audit_chain import append_audit_entry, verify_chain
from audittrace.services.ledger import LedgerApp


def test_cp_m4_audit_chain_and_double_entry():
    chain = []
    append_audit_entry(chain, {
        "tx_id": "T1", "trace_id": "a" * 32, "amount_cents": 100, "currency": "CNY",
        "postings": [{"account": "d", "debit_cents": 100, "credit_cents": 0}, {"account": "c", "debit_cents": 0, "credit_cents": 100}],
        "timestamp": "2026-12-28T00:00:00+00:00",
    })
    assert verify_chain(chain)["valid"] is True
    chain[0]["amount_cents"] = 999
    assert verify_chain(chain)["valid"] is False

    app = LedgerApp()
    code_bad, _, _ = app.post_entry({"tx_id": "BAD", "amount_cents": 50, "postings": [{"account": "a", "debit_cents": 50, "credit_cents": 0}, {"account": "b", "debit_cents": 0, "credit_cents": 10}]}, {})
    assert code_bad == 400
    good = {"tx_id": "OK1", "idempotency_key": "k1", "amount_cents": 50, "postings": [{"account": "a", "debit_cents": 50, "credit_cents": 0}, {"account": "b", "debit_cents": 0, "credit_cents": 50}]}
    c1, _, _ = app.post_entry(good, {})
    c2, b2, _ = app.post_entry(good, {})
    assert c1 == 201 and c2 == 200 and b2["duplicate"] is True
    assert app.verify({})[1]["valid"] is True
    # Tail deletion must be detected by committed anchor
    app.entries.pop()
    v_trunc = app.verify({})[1]
    assert v_trunc["valid"] is False and "tail truncated" in v_trunc["reason"]
