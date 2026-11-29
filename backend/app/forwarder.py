"""Optional forwarding of selected events to an XCM / XSIAM HTTP collector.

Enabled only when XSIAM_URL is set. Environment variables:
  XSIAM_URL           HTTP log-collector endpoint
  XSIAM_API_KEY       value sent in the Authorization header
  XSIAM_MIN_SEVERITY  minimum severity to forward (default ERROR)
"""
import json
import logging
import os
import urllib.request

log = logging.getLogger("lognexus.forwarder")
ORDER = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


def enabled() -> bool:
    return bool(os.environ.get("XSIAM_URL"))


def forward(events: list) -> None:
    url = os.environ.get("XSIAM_URL")
    if not url or not events:
        return
    min_sev = os.environ.get("XSIAM_MIN_SEVERITY", "ERROR").upper()
    floor = ORDER.index(min_sev) if min_sev in ORDER else 3
    selected = [e for e in events if ORDER.index(e["severity"]) >= floor]
    if not selected:
        return
    body = "\n".join(json.dumps(e, default=str) for e in selected).encode()
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "text/plain", "Authorization": os.environ.get("XSIAM_API_KEY", "")})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            log.info("Forwarded %d events (HTTP %s)", len(selected), resp.status)
    except Exception as exc:  # never let forwarding break ingestion
        log.warning("Forwarding failed: %s", exc)
