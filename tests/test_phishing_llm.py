"""Optional LLM second opinion: consent, redaction and bounded fallback.

No network: the provider call (LLMDetector._complete) is replaced. A slow
or hung provider must never hold a request past the deadline, and nothing
may reach a provider without the user's explicit per-request consent.
"""
import threading
import time

import pytest

from agentshield import phishing
from agentshield.detection.llm_detector import LLMDetector

SCAM = ("SBI KYC pending. Share OTP at http://sbi-kyc-update.xyz. "
        "My Aadhaar 2345 6789 0123, call 98765 43210 or ravi.kumar@gmail.com")
GOOD = '{"score": 0.9, "reasons": ["asks for an OTP"]}'


@pytest.fixture
def llm_on(monkeypatch):
    monkeypatch.setenv("AGENTSHIELD_PHISHING_LLM", "1")
    monkeypatch.setenv("AGENTSHIELD_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("AGENTSHIELD_LLM_TIMEOUT_S", "0.5")
    sent: list[str] = []
    return sent


def _provider(monkeypatch, behaviour):
    monkeypatch.setattr(LLMDetector, "_complete", lambda self, prompt: behaviour(prompt))


def test_status_reports_disabled_by_default(monkeypatch):
    monkeypatch.delenv("AGENTSHIELD_PHISHING_LLM", raising=False)
    status = phishing.llm_status()
    assert status["available"] is False and status["requires_consent"] is True
    assert phishing.analyze({"message": SCAM})["llm_status"] == "disabled"


def test_no_consent_means_no_provider_call(monkeypatch, llm_on):
    calls = []
    _provider(monkeypatch, lambda prompt: calls.append(prompt) or GOOD)
    for payload in ({"message": SCAM}, {"message": SCAM, "llm_consent": False},
                    {"message": SCAM, "llm_consent": "true"}, {"message": SCAM, "llm_consent": 1}):
        result = phishing.analyze(payload)
        assert result["llm_status"] == "not_consented" and result["engine"] == "rules"
    assert calls == []


def test_consented_call_is_masked_and_can_only_add(monkeypatch, llm_on):
    sent = []
    _provider(monkeypatch, lambda prompt: sent.append(prompt) or GOOD)
    rules_only = phishing.analyze({"message": SCAM})
    result = phishing.analyze({"message": SCAM, "llm_consent": True})
    assert result["llm_status"] == "ok" and result["engine"] == "rules+llm"
    assert result["risk_score"] >= rules_only["risk_score"]
    prompt = sent[0]
    for secret in ("2345 6789 0123", "98765 43210", "ravi.kumar@gmail.com"):
        assert secret not in prompt
    assert "«AADHAAR" in prompt and "sbi-kyc-update.xyz" in prompt


@pytest.mark.parametrize("delay", [1.5, None])  # slow provider, then a hung one
def test_slow_or_hung_provider_falls_back_within_deadline(monkeypatch, llm_on, delay):
    release = threading.Event()

    def slow(prompt):
        if delay is None:
            release.wait(30)  # hung until the test releases it
        else:
            time.sleep(delay)
        return GOOD

    _provider(monkeypatch, slow)
    try:
        started = time.monotonic()
        result = phishing.analyze({"message": SCAM, "llm_consent": True})
        elapsed = time.monotonic() - started
    finally:
        release.set()
    assert result["llm_status"] == "timeout" and result["engine"] == "rules"
    assert result["risk_level"] in {"high", "critical"}  # the rules verdict stands
    assert elapsed < 0.5 + 0.6, elapsed  # deadline + rule-engine headroom


def test_provider_error_and_garbage_fall_back(monkeypatch, llm_on):
    def boom(prompt):
        raise RuntimeError("HTTP 500")

    _provider(monkeypatch, boom)
    assert phishing.analyze({"message": SCAM, "llm_consent": True})["llm_status"] == "error"
    _provider(monkeypatch, lambda prompt: "not json")
    assert phishing.analyze({"message": SCAM, "llm_consent": True})["llm_status"] == "error"


def test_timeout_is_capped(monkeypatch, llm_on):
    monkeypatch.setenv("AGENTSHIELD_LLM_TIMEOUT_S", "600")
    assert phishing._llm_timeout() == phishing.LLM_MAX_TIMEOUT_SECONDS
    monkeypatch.setenv("AGENTSHIELD_LLM_TIMEOUT_S", "nonsense")
    assert phishing._llm_timeout() == 8.0


def test_gemini_client_gets_a_request_deadline(monkeypatch):
    captured = {}

    class FakeModels:
        def generate_content(self, **kwargs):
            return type("R", (), {"text": GOOD})()

    class FakeClient:
        def __init__(self, api_key, http_options=None):
            captured["timeout"] = getattr(http_options, "timeout", None)
            self.models = FakeModels()

    import google.genai as genai
    monkeypatch.setattr(genai, "Client", FakeClient)
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    LLMDetector(provider="gemini", timeout_s=2.5)._gemini("hi")
    assert captured["timeout"] == 2500


def test_agent_firewall_llm_detector_also_returns_on_time(monkeypatch):
    from agentshield.models import ToolCall
    release = threading.Event()
    monkeypatch.setattr(LLMDetector, "_complete", lambda self, prompt: release.wait(30) or GOOD)
    try:
        started = time.monotonic()
        result = LLMDetector(provider="gemini", timeout_s=0.4).scan(ToolCall(tool_name="t", context="x"))
        elapsed = time.monotonic() - started
    finally:
        release.set()
    assert result.error and "timeout" in result.error
    assert elapsed < 1.0, elapsed


def test_gateway_status_route(monkeypatch, tmp_path):
    import importlib
    import os
    from fastapi.testclient import TestClient
    from conftest import dev_headers
    monkeypatch.setenv("AGENTSHIELD_API_KEY", "t")
    monkeypatch.setenv("AGENTSHIELD_AUDIT_PATH", os.path.join(str(tmp_path), "audit.jsonl"))
    monkeypatch.delenv("AGENTSHIELD_PHISHING_LLM", raising=False)
    import agentshield.gateway.app as appmod
    hdrs = dev_headers(monkeypatch)
    importlib.reload(appmod)
    client = TestClient(appmod.app, headers=hdrs)
    r = client.get("/v1/phishing/llm-status", headers={"X-API-Key": "t"})
    assert r.status_code == 200 and r.json()["available"] is False
    assert client.get("/v1/phishing/llm-status").status_code == 401
