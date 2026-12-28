import os

os.environ.pop("GOOGLE_API_KEY", None)
os.environ.pop("TWILIO_AUTH_TOKEN", None)

from fastapi.testclient import TestClient  # noqa: E402

from oncall import main  # noqa: E402


def test_twiml_has_relay_and_dtmf():
    c = TestClient(main.app)
    r = c.post("/twiml")
    assert r.status_code == 200 and "<ConversationRelay" in r.text
    assert 'dtmfDetection="true"' in r.text and "/ws" in r.text


def test_full_call_over_websocket(tmp_path, monkeypatch):
    monkeypatch.setenv("ONCALL_PIN", "2468")
    c = TestClient(main.app)
    with c.websocket_connect("/ws") as ws:
        ws.send_json({"type": "setup", "callSid": "CAtest000001", "from": "+1"})
        for d in "2468#":
            ws.send_json({"type": "dtmf", "digit": d})
        assert "PIN accepted" in ws.receive_json()["token"]
        ws.send_json({"type": "prompt", "voicePrompt": "what's in the queue", "last": True})
        assert "open alerts" in ws.receive_json()["token"]
        ws.send_json({"type": "prompt", "voicePrompt": "goodbye", "last": True})
        assert ws.receive_json()["type"] == "text"
        assert ws.receive_json()["type"] == "end"


def test_health_and_dashboard():
    c = TestClient(main.app)
    h = c.get("/health").json()
    assert h["handbook_pages"] == 148 and h["brain"] == "rules"
    assert "SOC On-Call Line" in c.get("/").text


def test_page_needs_token():
    assert TestClient(main.app).post("/page").status_code == 401
