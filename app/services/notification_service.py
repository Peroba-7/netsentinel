import logging
import re

import httpx

from app.config import settings
from app.schemas.threat import ALERT_LEVELS

logger = logging.getLogger(__name__)

TIMEOUT_SECONDS = 10.0
UNCONFIRMED = "pedido aceite, bloqueio não confirmado"
N8N_SECRET_HEADER = "X-NetSentinel-Secret"  # noqa: S105 (nome do cabeçalho, não um segredo)

# Aegis SOAR: nível de risco do NetSentinel -> severidade do Aegis.
RISK_ORDER = ("BAIXO", "MÉDIO", "ALTO", "CRÍTICO")
AEGIS_SEVERITY = {"BAIXO": "LOW", "MÉDIO": "MEDIUM", "ALTO": "HIGH", "CRÍTICO": "CRITICAL"}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def _extract_cve(threat: dict) -> str | None:
    """Procura uma CVE na descrição e no parecer da IA, para o Aegis enriquecer."""
    for field in ("description", "ai_analysis", "threat_type"):
        m = CVE_RE.search(threat.get(field) or "")
        if m:
            return m.group(0).upper()
    return None


# Tipo de ameaça -> event_type do Aegis, que escolhe o playbook (ação e duração).
AEGIS_EVENT_TYPES = {
    "Port Scan": "port_scan",
    "Brute Force": "brute_force",
    "DDoS": "ddos",
    "Malware": "malware",
    "Phishing": "phishing",
}


def _post(
    name: str, url: str, payload: dict, headers: dict[str, str] | None = None
) -> httpx.Response | None:
    try:
        response = httpx.post(url, json=payload, headers=headers, timeout=TIMEOUT_SECONDS)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        # Só o tipo do erro: a mensagem pode conter o URL, com o token do bot.
        logger.warning("Falha ao notificar %s: %s", name, type(exc).__name__)
        return None
    return response


def _send_to_n8n(payload: dict) -> httpx.Response | None:
    if not settings.N8N_WEBHOOK_URL:
        return None
    headers = (
        {N8N_SECRET_HEADER: settings.N8N_WEBHOOK_SECRET} if settings.N8N_WEBHOOK_SECRET else None
    )
    return _post("n8n", settings.N8N_WEBHOOK_URL, payload, headers)


def _send_chat_alert(message: str) -> None:
    if settings.DISCORD_WEBHOOK_URL:
        _post(
            "Discord",
            settings.DISCORD_WEBHOOK_URL,
            # Sem menções: o texto inclui dados enviados por terceiros.
            {"content": message, "allowed_mentions": {"parse": []}},
        )
    if settings.TELEGRAM_BOT_TOKEN and settings.TELEGRAM_CHAT_ID:
        _post(
            "Telegram",
            f"https://api.telegram.org/bot{settings.TELEGRAM_BOT_TOKEN}/sendMessage",
            {"chat_id": settings.TELEGRAM_CHAT_ID, "text": message},
        )


def _aegis_event_type(threat_type: str) -> str:
    known = AEGIS_EVENT_TYPES.get(threat_type)
    if known:
        return known
    slug = "_".join("".join(c if c.isalnum() else " " for c in threat_type.lower()).split())
    return slug[:60] or "other"


def send_to_aegis(threat: dict) -> bool:
    """Envia o incidente ao Aegis SOAR, que decide se e como conter o IP.

    Só vão incidentes com risco igual ou acima de AEGIS_MIN_RISK; INDETERMINADO nunca vai,
    porque a IA não chegou a uma conclusão. O Aegis aplica os próprios guardrails, junta
    alertas repetidos do mesmo IP e pede aprovação humana antes de agir.
    Devolve True se o Aegis aceitou o incidente.
    """
    if not (settings.AEGIS_URL and settings.AEGIS_API_KEY):
        return False
    level = threat.get("risk_level")
    if level not in AEGIS_SEVERITY:
        return False
    if RISK_ORDER.index(level) < RISK_ORDER.index(settings.AEGIS_MIN_RISK):
        return False

    cve = _extract_cve(threat)
    payload = {
        "source_sensor": "netsentinel",
        "event_type": _aegis_event_type(threat.get("threat_type") or ""),
        "target_ip": threat["ip_address"],
        "severity": AEGIS_SEVERITY[level],
        "cve": cve,
        "metadata": {
            "netsentinel_threat_id": threat.get("id"),
            "threat_type": threat.get("threat_type"),
            "country_code": threat.get("country_code"),
            "as_org": threat.get("as_org"),
        },
    }
    response = _post(
        "Aegis",
        f"{settings.AEGIS_URL.rstrip('/')}/api/incidents",
        payload,
        {"Authorization": f"Bearer {settings.AEGIS_API_KEY}"},
    )
    return response is not None


def notify_threat(threat: dict) -> None:
    """Envia todas as ameaças ao n8n, as relevantes ao Aegis e alerta o chat nas de risco alto."""
    _send_to_n8n({"event": "threat.analyzed", **threat})
    send_to_aegis(threat)
    if threat["risk_level"] in ALERT_LEVELS:
        _send_chat_alert(
            f"🚨 NetSentinel: risco {threat['risk_level']}\n"
            f"IP: {threat['ip_address']}\n"
            f"Tipo: {threat['threat_type']}"
        )


def _dispatch_ip_event(payload: dict) -> str | None:
    """Envia um pedido de bloqueio ou desbloqueio e devolve o estado indicado pelo n8n.

    Devolve None se o n8n não aceitou o pedido. Uma resposta sem `status` não prova que a
    ação foi feita, por isso fica UNCONFIRMED.
    """
    response = _send_to_n8n(payload)
    if response is None:
        return None
    try:
        status = response.json().get("status")
    except (ValueError, AttributeError):
        status = None
    return status if isinstance(status, str) and status else UNCONFIRMED


def dispatch_block(ip_address: str, reason: str | None) -> str | None:
    """Pede o bloqueio ao n8n; devolve o estado indicado por ele, ou None se falhar."""
    return _dispatch_ip_event({"event": "ip.block", "ip_address": ip_address, "reason": reason})


def dispatch_unblock(ip_address: str) -> str | None:
    """Pede o desbloqueio ao n8n; devolve o estado indicado por ele, ou None se falhar."""
    return _dispatch_ip_event({"event": "ip.unblock", "ip_address": ip_address})
