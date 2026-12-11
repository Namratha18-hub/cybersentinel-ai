import os
import smtplib
from email.message import EmailMessage


def send_reset_email(to_addr, link):
    """Email a password-reset link. Returns True if it was sent.

    Without SMTP settings nothing is emailed: the link is printed to the server log only,
    so the person running the server can reset their own account and no visitor ever sees it."""
    host = os.environ.get("SMTP_HOST")
    if not host:
        print(f"[password reset] SMTP is not configured. Reset link for {to_addr}: {link}", flush=True)
        return False
    msg = EmailMessage()
    msg["Subject"] = "Reset your CyberSentinel AI password"
    msg["From"] = os.environ.get("SMTP_FROM") or os.environ.get("SMTP_USER", "")
    msg["To"] = to_addr
    msg.set_content(
        "Someone asked to reset the password for your CyberSentinel AI account.\n\n"
        f"Open this link within 30 minutes to choose a new password:\n{link}\n\n"
        "If this was not you, ignore this email and your password stays the same.\n"
    )
    try:
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", "587")), timeout=15) as s:
            s.starttls()
            if os.environ.get("SMTP_USER"):
                s.login(os.environ["SMTP_USER"], os.environ.get("SMTP_PASSWORD", ""))
            s.send_message(msg)
        return True
    except Exception as e:
        print(f"[password reset] could not send email: {e}", flush=True)
        return False