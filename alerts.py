import os
import threading
import httpx

# Set WEBHOOK_URL in your environment to enable live Slack/Discord alerts
WEBHOOK_URL = os.getenv("WEBHOOK_URL", "")

def send_security_alert(tenant_id: str, event_type: str, risk_score: float, details: str):
    """Fires a non-blocking alert to Slack, Discord, or a SIEM webhook."""
    if not WEBHOOK_URL:
        return  # Silently skip if no webhook is configured

    def _dispatch():
        payload = {
            "content": (
                f"🚨 **AI Firewall Alert [{event_type}]**\n"
                f"**Tenant:** `{tenant_id}` | **Risk Score:** `{risk_score:.4f}`\n"
                f"**Details:** {details}"
            )
        }
        try:
            with httpx.Client(timeout=3.0) as client:
                client.post(WEBHOOK_URL, json=payload)
        except Exception as e:
            print(f"[WARN] Webhook alert failed: {e}")

    # Run in a background daemon thread so API latency is unaffected
    threading.Thread(target=_dispatch, daemon=True).start()