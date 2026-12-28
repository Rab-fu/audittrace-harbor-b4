"""M2 Checkpoint: PII redaction & trace-correlated structured JSON logging."""
import json
from audittrace.common.logging_utils import StructuredLogger
from audittrace.common.pii import contains_unmasked_pii, mask_text, redact_value


def test_cp_m2_pii_masking_and_json_logger():
    masked = mask_text("alice@example.com 13812345678 11010119900307123X 4242424242424242 DE89370400440532013000")
    assert "alice@example.com" not in masked
    assert "13812345678" not in masked
    assert "11010119900307123X" not in masked
    assert "4242424242424242" not in masked
    assert "DE89370400440532013000" not in masked
    red = redact_value({"trace_id": "a" * 32, "secret": "pw", "amount_cents": 123456789012345})
    assert red["trace_id"] == "a" * 32 and red["secret"] == "[REDACTED]" and red["amount_cents"] == 123456789012345
    assert not contains_unmasked_pii(red)
    line = StructuredLogger("gateway").log("INFO", "ev", "mail bob@a.io", trace_id="a" * 32, span_id="b" * 16)
    doc = json.loads(line)
    assert doc["trace_id"] == "a" * 32 and "bob@a.io" not in doc["message"]
    mixed = "a***@ok.com bob@leak.io DE89****3000 FR7630006000011234567890189 +86 139-8765-4321"
    assert contains_unmasked_pii(mixed) is True
    assert contains_unmasked_pii(mask_text(mixed)) is False
