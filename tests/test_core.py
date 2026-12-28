import json

import pytest

from oncall.alerts import AlertQueue, normalise_id
from oncall.audit import AuditLog
from oncall.brain import RuleBrain
from oncall.handbook import Handbook
from oncall.session import CallSession, spoken_digits
from oncall.speech import clean_for_voice, number_words, speak_tokens

RAW_IPS = ["203.0.113.45", "10.10.20.15", "198.51.100.23"]


@pytest.fixture(scope="module")
def hb():
    return Handbook()


@pytest.fixture
def call(tmp_path, hb):
    s = CallSession(AlertQueue(), hb, AuditLog(tmp_path / "a.jsonl"), RuleBrain(), pin="2468")
    s.handle({"type": "setup", "callSid": "CA123456789", "from": "+10000000000"})
    return s


def login(s):
    for d in "2468#":
        out = s.handle({"type": "dtmf", "digit": d})
    return out


def said(out):
    return " ".join(m["token"] for m in out if m["type"] == "text")


def test_number_words():
    assert number_words(7) == "seven"
    assert number_words(42) == "forty two"
    assert number_words(1205) == "one thousand two hundred five"


def test_tokens_spoken_not_raw():
    assert speak_tokens("from <IP-2> by <USER-1>") == "from masked address two by masked user one"
    assert "<" not in clean_for_voice("**hi** <HOST-3>")


def test_queue_is_masked_everywhere():
    q = AlertQueue()
    blob = json.dumps([v.__dict__ for v in q.open_alerts()])
    for ip in RAW_IPS:
        assert ip not in blob
    assert "alice" not in blob.lower()


def test_queue_sorted_by_severity():
    levels = [v.level for v in AlertQueue().open_alerts()]
    assert levels == sorted(levels, reverse=True)


def test_normalise_id():
    assert normalise_id("seven") == "EV-A007"
    assert normalise_id("alert 12") == "EV-A012"
    assert normalise_id("EV-A003") == "EV-A003"
    assert normalise_id("alert thirty three") == "EV-A033"
    assert normalise_id("seventeen") == "EV-A017"


def test_handbook_finds_brute_force(hb):
    hits = hb.search("ssh brute force failed password")
    assert hits and hb.page_count == 148
    assert any("brute" in (h.title + h.text).lower() for h in hits)


def test_pin_by_keypad(call):
    out = login(call)
    assert call.authed and "PIN accepted" in said(out)


def test_pin_by_voice(call):
    out = call.handle({"type": "prompt", "voicePrompt": "two four six eight"})
    assert call.authed, said(out)


def test_nothing_before_pin(call):
    out = call.handle({"type": "prompt", "voicePrompt": "read alert one"})
    assert not call.authed and "PIN" in said(out)


def test_three_bad_pins_hang_up(call):
    for _ in range(3):
        for d in "1111#":
            out = call.handle({"type": "dtmf", "digit": d})
    assert call.ended and out[-1]["type"] == "end"


def test_read_alert_never_speaks_raw_values(call):
    login(call)
    for aid in call.queue.ids():
        text = said(call.handle({"type": "prompt", "voicePrompt": f"read alert {int(aid[-3:])}"}))
        assert "can't find" not in text
        for ip in RAW_IPS:
            assert ip not in text


def test_model_cannot_record_without_confirm(call):
    login(call)
    out = said(call.handle({"type": "prompt", "voicePrompt": "escalate alert seven"}))
    assert "confirm" in out.lower()
    assert "EV-A007" not in call.queue.decided
    assert not any(r["body"]["event"] == "decision_recorded" for r in call.audit.entries())


def test_spoken_confirm_records_and_chains(call):
    login(call)
    call.handle({"type": "prompt", "voicePrompt": "escalate alert seven"})
    out = said(call.handle({"type": "prompt", "voicePrompt": "confirm"}))
    assert "Recorded" in out and call.queue.decided["EV-A007"] == "escalate"
    assert call.audit.verify() == (True, None)


def test_keypad_cancel(call):
    login(call)
    call.handle({"type": "prompt", "voicePrompt": "close alert three as benign"})
    out = said(call.handle({"type": "dtmf", "digit": "2"}))
    assert "Cancelled" in out and "EV-A003" not in call.queue.decided


def test_tamper_breaks_chain(call, tmp_path):
    login(call)
    call.handle({"type": "prompt", "voicePrompt": "escalate alert one"})
    call.handle({"type": "dtmf", "digit": "1"})
    p = call.audit.path
    lines = p.read_text().splitlines()
    i = next(n for n, l in enumerate(lines) if "decision_recorded" in l)
    lines[i] = lines[i].replace("escalate", "close_benign")
    p.write_text("\n".join(lines) + "\n")
    ok, bad = call.audit.verify()
    assert not ok and bad == i + 1


def test_output_guard_blocks_raw_ip(call):
    login(call)

    class Leaky:
        name = "leaky"

        def respond(self, tools, text):
            return "The attacker is 203.0.113.45"

    call.brain = Leaky()
    out = said(call.handle({"type": "prompt", "voicePrompt": "who is it"}))
    assert "203.0.113.45" not in out and "stopped" in out
    assert any(r["body"]["event"] == "output_blocked" for r in call.audit.entries())


def test_brain_crash_keeps_call_alive(call):
    login(call)

    class Broken:
        name = "broken"

        def respond(self, tools, text):
            raise TimeoutError

    call.brain = Broken()
    out = said(call.handle({"type": "prompt", "voicePrompt": "list the queue"}))
    assert "trouble" in out and not call.ended


def test_caller_number_not_logged(call):
    login(call)
    assert "+10000000000" not in call.audit.path.read_text()


def test_spoken_digits():
    assert spoken_digits("my pin is two four six eight") == "2468"
