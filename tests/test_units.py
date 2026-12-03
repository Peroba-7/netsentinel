import httpx
import pytest
import redis

from app.agents.graph import parse_analysis
from app.core import rate_limit
from app.schemas.threat import normalize_threat_type
from app.services import notification_service as notifications


@pytest.mark.parametrize(
    "raw,expected",
    [
        ('{"risk_level": "CRÍTICO", "analysis": "x"}', "CRÍTICO"),
        ('{"risk_level": "critico", "analysis": "x"}', "CRÍTICO"),
        ('{"risk_level": " Médio ", "analysis": "x"}', "MÉDIO"),
        ('{"risk_level": "ENORME", "analysis": "x"}', "INDETERMINADO"),
        ('{"analysis": "x"}', "INDETERMINADO"),
    ],
)
def test_parse_risk_level(raw, expected):
    assert parse_analysis(raw)[0] == expected


def test_parse_ignores_risk_words_in_analysis():
    raw = '{"risk_level": "BAIXO", "analysis": "Não é crítico nem alto."}'
    assert parse_analysis(raw) == ("BAIXO", "Não é crítico nem alto.")


@pytest.mark.parametrize("raw", ["texto livre", "[1, 2]"])
def test_parse_keeps_unstructured_text(raw):
    assert parse_analysis(raw) == ("INDETERMINADO", raw)


def test_rate_limit_allows_requests_when_redis_is_down(monkeypatch):
    class BrokenRedis:
        def pipeline(self):
            raise redis.ConnectionError

    monkeypatch.setattr(rate_limit, "redis_client", BrokenRedis())

    class Request:
        client = None

    rate_limit.enforce_rate_limit(Request())


@pytest.fixture
def posts(monkeypatch):
    calls = []

    def fake_post(url, json, timeout, headers=None):
        calls.append((url, json, headers))
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr(notifications.httpx, "post", fake_post)
    monkeypatch.setattr(notifications.settings, "N8N_WEBHOOK_URL", "http://n8n/hook")
    monkeypatch.setattr(notifications.settings, "DISCORD_WEBHOOK_URL", "http://discord/hook")
    # Isola do Aegis: por padrão desligado, a menos que o teste use a fixture 'aegis'.
    monkeypatch.setattr(notifications.settings, "AEGIS_URL", "")
    monkeypatch.setattr(notifications.settings, "AEGIS_API_KEY", "")
    return calls


THREAT = {"ip_address": "10.0.0.1", "threat_type": "DDoS"}


def test_high_risk_goes_to_n8n_and_chat(posts):
    notifications.notify_threat({**THREAT, "risk_level": "CRÍTICO"})

    assert [url for url, *_ in posts] == ["http://n8n/hook", "http://discord/hook"]
    assert posts[1][1]["allowed_mentions"] == {"parse": []}


def test_low_risk_goes_only_to_n8n(posts):
    notifications.notify_threat({**THREAT, "risk_level": "BAIXO"})

    assert [url for url, *_ in posts] == ["http://n8n/hook"]


def test_n8n_receives_secret_header_but_chat_does_not(posts, monkeypatch):
    monkeypatch.setattr(notifications.settings, "N8N_WEBHOOK_SECRET", "segredo-de-teste-1234")

    notifications.notify_threat({**THREAT, "risk_level": "CRÍTICO"})

    assert posts[0][2] == {"X-NetSentinel-Secret": "segredo-de-teste-1234"}
    assert posts[1][2] is None


def test_no_secret_header_when_secret_is_not_configured(posts, monkeypatch):
    monkeypatch.setattr(notifications.settings, "N8N_WEBHOOK_SECRET", "")

    notifications.notify_threat({**THREAT, "risk_level": "BAIXO"})

    assert posts[0][2] is None


def test_block_request_carries_secret_header(posts, monkeypatch):
    monkeypatch.setattr(notifications.settings, "N8N_WEBHOOK_SECRET", "segredo-de-teste-1234")

    notifications.dispatch_block("10.0.0.1", None)

    assert posts[0][2] == {"X-NetSentinel-Secret": "segredo-de-teste-1234"}


def test_block_is_not_dispatched_without_n8n(posts, monkeypatch):
    monkeypatch.setattr(notifications.settings, "N8N_WEBHOOK_URL", "")

    assert notifications.dispatch_block("10.0.0.1", None) is None


@pytest.mark.parametrize(
    "response,expected",
    [
        (httpx.Response(200, json={"status": "bloqueado (simulado)"}), "bloqueado (simulado)"),
        (httpx.Response(200, json={"message": "Workflow was started"}), notifications.UNCONFIRMED),
        (httpx.Response(200, json=[1]), notifications.UNCONFIRMED),
        (httpx.Response(200, text="OK"), notifications.UNCONFIRMED),
    ],
)
def test_block_result_comes_from_n8n_response(monkeypatch, response, expected):
    monkeypatch.setattr(notifications.settings, "N8N_WEBHOOK_URL", "http://n8n/hook")
    monkeypatch.setattr(notifications, "_post", lambda *_args: response)

    assert notifications.dispatch_block("10.0.0.1", None) == expected


def test_notification_failure_does_not_raise(monkeypatch):
    def fail(*_args, **_kwargs):
        raise httpx.ConnectError("sem ligação")

    monkeypatch.setattr(notifications.httpx, "post", fail)
    monkeypatch.setattr(notifications.settings, "N8N_WEBHOOK_URL", "http://n8n/hook")

    assert notifications.dispatch_block("10.0.0.1", None) is None


def test_unblock_sends_unblock_event(posts):
    notifications.dispatch_unblock("10.0.0.1")

    assert posts[0][1] == {"event": "ip.unblock", "ip_address": "10.0.0.1"}


def test_block_payload_carries_reason(posts):
    notifications.dispatch_block("10.0.0.1", "Brute Force, risco ALTO")

    assert posts[0][1] == {
        "event": "ip.block",
        "ip_address": "10.0.0.1",
        "reason": "Brute Force, risco ALTO",
    }


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Brute Force", "Brute Force"),
        ("SSH Brute Force", "Brute Force"),
        ("bruteforce", "Brute Force"),
        ("DDOS", "DDoS"),
        ("phishing ", "Phishing"),
        ("other", "Outro"),
        ("Ransomware  novo", "Ransomware novo"),
    ],
)
def test_normalize_threat_type(raw, expected):
    assert normalize_threat_type(raw) == expected


# ---------- Aegis SOAR ----------


@pytest.fixture
def aegis(posts, monkeypatch):
    monkeypatch.setattr(notifications.settings, "AEGIS_URL", "http://aegis:8080/")
    monkeypatch.setattr(notifications.settings, "AEGIS_API_KEY", "aegis_chave-de-teste")
    monkeypatch.setattr(notifications.settings, "AEGIS_MIN_RISK", "MÉDIO")
    return posts


def _aegis_calls(calls):
    return [(json, headers) for url, json, headers in calls if url.startswith("http://aegis")]


def test_relevant_threat_goes_to_aegis(aegis):
    notifications.notify_threat(
        {**THREAT, "id": 7, "risk_level": "ALTO", "threat_type": "Port Scan", "country_code": "BR"}
    )

    [(payload, headers)] = _aegis_calls(aegis)
    assert payload["source_sensor"] == "netsentinel"
    assert payload["event_type"] == "port_scan"
    assert payload["target_ip"] == "10.0.0.1"
    assert payload["severity"] == "HIGH"
    assert payload["metadata"]["netsentinel_threat_id"] == 7
    assert headers == {"Authorization": "Bearer aegis_chave-de-teste"}
    # a URL com "/" no fim não gera "//"
    assert "http://aegis:8080/api/incidents" in [url for url, *_ in aegis]


@pytest.mark.parametrize("level", ["BAIXO", "INDETERMINADO"])
def test_irrelevant_threat_does_not_go_to_aegis(aegis, level):
    notifications.notify_threat({**THREAT, "risk_level": level})

    assert _aegis_calls(aegis) == []


def test_aegis_min_risk_is_respected(aegis, monkeypatch):
    monkeypatch.setattr(notifications.settings, "AEGIS_MIN_RISK", "CRÍTICO")

    assert notifications.send_to_aegis({**THREAT, "risk_level": "ALTO"}) is False
    assert notifications.send_to_aegis({**THREAT, "risk_level": "CRÍTICO"}) is True


def test_aegis_disabled_without_key(aegis, monkeypatch):
    monkeypatch.setattr(notifications.settings, "AEGIS_API_KEY", "")

    assert notifications.send_to_aegis({**THREAT, "risk_level": "CRÍTICO"}) is False
    assert _aegis_calls(aegis) == []


@pytest.mark.parametrize(
    "threat_type,expected",
    [
        ("DDoS", "ddos"),
        ("Brute Force", "brute_force"),
        ("Ransomware em servidor", "ransomware_em_servidor"),
        ("!!!", "other"),
    ],
)
def test_aegis_event_type(threat_type, expected):
    assert notifications._aegis_event_type(threat_type) == expected


def test_aegis_failure_does_not_stop_chat_alert(monkeypatch, aegis):
    def flaky_post(url, json, timeout, headers=None):
        aegis.append((url, json, headers))
        status = 503 if url.startswith("http://aegis") else 200
        return httpx.Response(status, request=httpx.Request("POST", url))

    monkeypatch.setattr(notifications.httpx, "post", flaky_post)

    notifications.notify_threat({**THREAT, "risk_level": "CRÍTICO"})

    assert "http://discord/hook" in [url for url, *_ in aegis]


@pytest.mark.parametrize(
    "raw,expected", [("medio", "MÉDIO"), ("CRITICO", "CRÍTICO"), ("ALTO", "ALTO")]
)
def test_aegis_min_risk_accepts_no_accents(raw, expected):
    from app.config import Settings

    assert Settings(_env_file=None, AEGIS_MIN_RISK=raw).AEGIS_MIN_RISK == expected


def test_aegis_min_risk_rejects_unknown():
    from app.config import Settings

    with pytest.raises(ValueError):
        Settings(_env_file=None, AEGIS_MIN_RISK="ENORME")


# ---------- Aegis: encaminhamento de CVE ----------


def test_extract_cve_from_description():
    t = {"description": "Exploração de CVE-2021-44228 no servidor", "ai_analysis": ""}
    assert notifications._extract_cve(t) == "CVE-2021-44228"


def test_extract_cve_from_analysis_when_absent_in_description():
    t = {"description": "ataque", "ai_analysis": "parecer indica cve-2024-3400"}
    assert notifications._extract_cve(t) == "CVE-2024-3400"


def test_extract_cve_none_when_absent():
    t = {"description": "port scan", "ai_analysis": "sem cve"}
    assert notifications._extract_cve(t) is None


def test_aegis_payload_carries_cve(aegis):
    notifications.notify_threat(
        {
            **THREAT,
            "id": 9,
            "risk_level": "ALTO",
            "threat_type": "Outro",
            "description": "RCE via CVE-2021-44228 neste host",
        }
    )
    [(payload, _headers)] = _aegis_calls(aegis)
    assert payload["cve"] == "CVE-2021-44228"


def test_aegis_payload_cve_is_none_without_cve(aegis):
    notifications.notify_threat(
        {**THREAT, "risk_level": "ALTO", "description": "port scan agressivo"}
    )
    [(payload, _headers)] = _aegis_calls(aegis)
    assert payload["cve"] is None
