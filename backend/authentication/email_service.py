"""
Transactional email sender over HTTPS (Brevo) or local console output.
Never logs API keys, OTPs, or email body contents.
"""

import logging
import os

import requests
from django.conf import settings

logger = logging.getLogger("cybershield.auth.email")

BREVO_SMTP_URL = "https://api.brevo.com/v3/smtp/email"
DEFAULT_FROM_ADDRESS = "noreply@cybershield.demo"
DEFAULT_FROM_NAME = "CyberShield Security"


def send_email(to: str, subject: str, text: str) -> bool:
    """
    Send a plain-text email using the provider in env EMAIL_PROVIDER (console | brevo).
    Returns True when handed off successfully, False on configuration/HTTP error.
    """
    provider = os.environ.get("EMAIL_PROVIDER", "console").strip().lower() or "console"
    from_address = (
        os.environ.get("EMAIL_FROM_ADDRESS", "").strip()
        or getattr(settings, "DEFAULT_FROM_ADDRESS", "")
        or DEFAULT_FROM_ADDRESS
    )
    from_name = (
        os.environ.get("EMAIL_FROM_NAME", "").strip()
        or DEFAULT_FROM_NAME
    )

    if provider == "brevo":
        api_key = os.environ.get("BREVO_API_KEY", "").strip()
        if not api_key:
            logger.error("Email [brevo] aborted: BREVO_API_KEY is unset (to=%s)", to)
            return False

        payload = {
            "sender": {"name": from_name, "email": from_address},
            "to": [{"email": to}],
            "subject": subject,
            "textContent": text,
        }
        headers = {
            "api-key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            resp = requests.post(
                BREVO_SMTP_URL,
                json=payload,
                headers=headers,
                timeout=10,
            )
            if 200 <= resp.status_code < 300:
                logger.info(
                    "Email [brevo] accepted status=%s to=%s subject=%s",
                    resp.status_code,
                    to,
                    subject,
                )
                return True
            logger.warning(
                "Email [brevo] failed status=%s to=%s subject=%s",
                resp.status_code,
                to,
                subject,
            )
            return False
        except requests.RequestException as exc:
            logger.warning(
                "Email [brevo] request error=%s to=%s subject=%s",
                type(exc).__name__,
                to,
                subject,
            )
            return False

    # Console fallback (default): log recipient & subject only; print body only in DEBUG=True
    logger.info("Email [console] to=%s subject=%s", to, subject)
    if bool(getattr(settings, "DEBUG", False)):
        print(f"[Email console] To: {to}\nSubject: {subject}\n{text}")
    return True
