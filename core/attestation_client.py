"""Create a locally signed report snapshot; no network heartbeat is sent."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any

from core.models import ScanReport


def create_signed_snapshot(
    report: ScanReport, secret: bytes | None = None
) -> dict[str, Any]:
    """Return canonical report JSON and an HMAC using an explicit local secret."""
    key = secret or os.environ.get("INTEGRITYSCANNER_HMAC_KEY", "").encode("utf-8")
    if len(key) < 16:
        raise ValueError(
            "Provide an HMAC key of at least 16 bytes or set "
            "INTEGRITYSCANNER_HMAC_KEY; no key is generated or transmitted."
        )
    payload = json.dumps(
        report.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    signature = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return {"algorithm": "HMAC-SHA256", "payload": payload, "signature": signature}


def verify_signed_snapshot(snapshot: dict[str, Any], secret: bytes) -> bool:
    """Verify a locally saved snapshot without accessing a remote service."""
    if len(secret) < 16 or snapshot.get("algorithm") != "HMAC-SHA256":
        return False
    payload = snapshot.get("payload")
    signature = snapshot.get("signature")
    if not isinstance(payload, str) or not isinstance(signature, str):
        return False
    expected = hmac.new(secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)
