from __future__ import annotations

import os
import smtplib
import logging
from html import escape
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Optional
from dotenv import load_dotenv

# Force .env values for SMTP to avoid stale shell variables.
load_dotenv(override=True)
logger = logging.getLogger("notifications.emailer")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = str(os.getenv(name, str(default))).strip().lower()
    return raw in {"1", "true", "yes", "on"}


def _smtp_config() -> dict:
    return {
        "enabled": _env_bool("EMAIL_ENABLED", False),
        "host": os.getenv("SMTP_HOST", "").strip(),
        "port": int(os.getenv("SMTP_PORT", "587")),
        "user": os.getenv("SMTP_USER", "").strip(),
        "password": os.getenv("SMTP_PASSWORD", "").strip(),
        "from_email": os.getenv("SMTP_FROM", "").strip() or os.getenv("SMTP_USER", "").strip(),
        "use_tls": _env_bool("SMTP_TLS", True),
    }


def _brand_config() -> dict:
    app_name = os.getenv("MAIL_APP_NAME", "").strip() or "Pentest Assistant"
    support_email = os.getenv("MAIL_SUPPORT_EMAIL", "").strip() or os.getenv("SMTP_FROM", "").strip()
    primary_color = os.getenv("MAIL_PRIMARY_COLOR", "").strip() or "#0ea5e9"
    app_url = os.getenv("APP_BASE_URL", "").strip()
    return {
        "app_name": app_name,
        "support_email": support_email,
        "primary_color": primary_color,
        "app_url": app_url,
    }


def _render_email_layout(
    *,
    title: str,
    intro: str,
    body_html: str,
    cta_label: Optional[str] = None,
    cta_url: Optional[str] = None,
    outro: Optional[str] = None,
) -> str:
    brand = _brand_config()
    safe_title = escape(title)
    safe_intro = escape(intro)
    safe_outro = escape(outro or "Merci de votre confiance.")
    cta_block = ""
    if cta_label and cta_url:
        cta_block = f"""
        <tr>
          <td style="padding: 8px 0 20px 0;">
            <a href="{escape(cta_url, quote=True)}" style="display:inline-block;background:{brand['primary_color']};color:#ffffff;text-decoration:none;padding:12px 20px;border-radius:10px;font-weight:600;">
              {escape(cta_label)}
            </a>
          </td>
        </tr>
        """
    app_link = ""
    if brand["app_url"]:
        app_link = f"""<a href="{escape(brand['app_url'], quote=True)}" style="color:{brand['primary_color']};text-decoration:none;">{escape(brand['app_name'])}</a>"""
    else:
        app_link = escape(brand["app_name"])
    support_block = ""
    if brand["support_email"]:
        support_block = (
            f"""<div style="margin-top:6px;">Support: <a href="mailto:{escape(brand['support_email'], quote=True)}" """
            f"""style="color:#94a3b8;text-decoration:none;">{escape(brand['support_email'])}</a></div>"""
        )

    return f"""
    <html>
      <body style="margin:0;padding:0;background:#0b1220;font-family:Segoe UI,Arial,sans-serif;color:#0f172a;">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="padding:24px 12px;">
          <tr>
            <td align="center">
              <table role="presentation" width="620" cellpadding="0" cellspacing="0" style="max-width:620px;background:#ffffff;border-radius:14px;overflow:hidden;border:1px solid #e2e8f0;">
                <tr>
                  <td style="background:#0f172a;padding:18px 22px;border-bottom:3px solid {brand['primary_color']};">
                    <div style="font-size:18px;font-weight:700;color:#f8fafc;">{escape(brand['app_name'])}</div>
                  </td>
                </tr>
                <tr>
                  <td style="padding:24px 22px;">
                    <h2 style="margin:0 0 10px 0;font-size:22px;color:#0f172a;">{safe_title}</h2>
                    <p style="margin:0 0 18px 0;color:#334155;font-size:14px;line-height:1.6;">{safe_intro}</p>
                  </td>
                </tr>
                <tr>
                  <td style="padding:0 22px;">
                    {body_html}
                  </td>
                </tr>
                {cta_block}
                <tr>
                  <td style="padding:0 22px 22px 22px;">
                    <p style="margin:0;color:#334155;font-size:13px;line-height:1.6;">{safe_outro}</p>
                  </td>
                </tr>
                <tr>
                  <td style="background:#f8fafc;padding:14px 22px;border-top:1px solid #e2e8f0;color:#64748b;font-size:12px;">
                    <div>{app_link}</div>
                    {support_block}
                  </td>
                </tr>
              </table>
            </td>
          </tr>
        </table>
      </body>
    </html>
    """


def send_email(to_email: str, subject: str, text_body: str, html_body: Optional[str] = None) -> bool:
    cfg = _smtp_config()
    if not cfg["enabled"]:
        logger.warning("Email disabled (EMAIL_ENABLED=false); skip send to=%s subject=%s", to_email, subject)
        return False
    if not (cfg["host"] and cfg["from_email"] and to_email):
        logger.error(
            "Email config incomplete host=%s from=%s to=%s",
            bool(cfg["host"]),
            bool(cfg["from_email"]),
            bool(to_email),
        )
        return False

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = cfg["from_email"]
    msg["To"] = to_email
    msg.attach(MIMEText(text_body, "plain", "utf-8"))
    if html_body:
        msg.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        with smtplib.SMTP(cfg["host"], cfg["port"], timeout=10) as server:
            if cfg["use_tls"]:
                server.starttls()
            if cfg["user"] and cfg["password"]:
                server.login(cfg["user"], cfg["password"])
            server.sendmail(cfg["from_email"], [to_email], msg.as_string())
        logger.info("Email sent to=%s subject=%s", to_email, subject)
        return True
    except Exception as exc:
        logger.exception("SMTP send failed to=%s subject=%s error=%s", to_email, subject, exc)
        return False


def send_welcome_verification_email(to_email: str, username: str, verification_url: str) -> bool:
    subject = "Bienvenue sur Pentest Assistant"
    text = (
        f"Bonjour {username},\n\n"
        "Votre compte a été créé avec succès.\n"
        "Connectez-vous ici:\n"
        f"{verification_url}\n\n"
        "Si vous n'êtes pas à l'origine de cette inscription, ignorez cet email."
    )
    body_html = f"""
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0">
      <tr><td style="color:#334155;font-size:14px;line-height:1.7;">Bonjour <strong>{escape(username)}</strong>,</td></tr>
      <tr><td style="padding-top:10px;color:#334155;font-size:14px;line-height:1.7;">Votre espace est prêt. Vous pouvez vous connecter et lancer vos scans.</td></tr>
    </table>
    """
    html = _render_email_layout(
        title="Bienvenue a bord",
        intro="Votre compte a ete cree avec succes.",
        body_html=body_html,
        cta_label="Se connecter",
        cta_url=verification_url,
        outro="Si vous n'etes pas a l'origine de cette inscription, ignorez cet email.",
    )
    return send_email(to_email, subject, text, html)


def send_registration_code_email(to_email: str, code: str, expires_minutes: int = 10) -> bool:
    subject = "Votre code de verification"
    text = (
        "Code de verification:\n"
        f"{code}\n\n"
        f"Ce code expire dans {expires_minutes} minutes.\n"
        "Ne partagez jamais ce code."
    )
    body_html = f"""
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0">
      <tr><td style="color:#334155;font-size:14px;line-height:1.7;">Utilisez le code suivant pour terminer votre inscription :</td></tr>
      <tr>
        <td style="padding:14px 0;">
          <div style="display:inline-block;background:#f1f5f9;border:1px dashed #94a3b8;border-radius:10px;padding:10px 16px;font-size:28px;letter-spacing:4px;font-weight:700;color:#0f172a;">
            {escape(code)}
          </div>
        </td>
      </tr>
      <tr><td style="color:#64748b;font-size:12px;line-height:1.6;">Ce code expire dans {int(expires_minutes)} minutes. Ne le partagez avec personne.</td></tr>
    </table>
    """
    html = _render_email_layout(
        title="Verification de votre email",
        intro="Pour securiser votre compte, confirmez votre adresse avec ce code unique.",
        body_html=body_html,
        outro="Si vous n'avez pas demande ce code, ignorez cet email.",
    )
    return send_email(to_email, subject, text, html)


def send_long_scan_alert_email(
    to_email: str,
    username: str,
    scan_id: str,
    target_url: str,
    elapsed_seconds: int,
    status: str,
    scan_link: str,
) -> bool:
    subject = f"Alerte scan long - {scan_id}"
    text = (
        f"Bonjour {username},\n\n"
        f"Votre scan {scan_id} sur {target_url} a pris {elapsed_seconds} secondes.\n"
        f"Statut: {status}\n"
        f"Voir le scan: {scan_link}\n"
    )
    body_html = f"""
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0">
      <tr><td style="color:#334155;font-size:14px;line-height:1.7;">Bonjour <strong>{escape(username)}</strong>,</td></tr>
      <tr><td style="padding-top:8px;color:#334155;font-size:14px;line-height:1.7;">Un scan a depasse le seuil configure.</td></tr>
      <tr>
        <td style="padding-top:12px;">
          <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border:1px solid #e2e8f0;border-radius:10px;">
            <tr><td style="padding:10px 12px;font-size:13px;color:#334155;">Scan ID: <strong>{escape(scan_id)}</strong></td></tr>
            <tr><td style="padding:0 12px 10px 12px;font-size:13px;color:#334155;">Target: <strong>{escape(target_url)}</strong></td></tr>
            <tr><td style="padding:0 12px 10px 12px;font-size:13px;color:#334155;">Duree: <strong>{int(elapsed_seconds)}s</strong></td></tr>
            <tr><td style="padding:0 12px 12px 12px;font-size:13px;color:#334155;">Statut: <strong>{escape(status)}</strong></td></tr>
          </table>
        </td>
      </tr>
    </table>
    """
    html = _render_email_layout(
        title="Alerte scan long",
        intro="Votre scan prend plus de temps que prevu.",
        body_html=body_html,
        cta_label="Voir le scan",
        cta_url=scan_link,
        outro="Vous recevez ce message car les notifications de scan sont actives.",
    )
    return send_email(to_email, subject, text, html)

