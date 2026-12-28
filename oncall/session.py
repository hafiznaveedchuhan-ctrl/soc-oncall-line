"""One phone call. Pure logic: takes Conversation Relay messages, returns messages to send back.
Kept free of FastAPI and Twilio so every path is unit-tested."""

import os
import re
from dataclasses import dataclass, field

from soc_shared.masking import find_unmasked_pii

from oncall.alerts import AlertQueue
from oncall.audit import AuditLog
from oncall.handbook import Handbook
from oncall.speech import alert_id_words, clean_for_voice
from oncall.tools import DECISIONS, Toolbox

WORD_DIGITS = {"zero": "0", "oh": "0", "one": "1", "two": "2", "to": "2", "too": "2", "three": "3",
               "four": "4", "for": "4", "five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9"}
CONFIRM = re.compile(r"\b(confirm|confirmed|yes,? record|record it)\b", re.I)
CANCEL = re.compile(r"\b(cancel|no|don't|do not|stop)\b", re.I)
MAX_PIN_TRIES = 3


def say(text: str, last: bool = True) -> dict:
    return {"type": "text", "token": text, "last": last, "interruptible": True}


def spoken_digits(text: str) -> str:
    out = []
    for w in re.findall(r"[a-z]+|\d", text.lower()):
        if w.isdigit():
            out.append(w)
        elif w in WORD_DIGITS:
            out.append(WORD_DIGITS[w])
    return "".join(out)


@dataclass
class CallSession:
    queue: AlertQueue
    handbook: Handbook
    audit: AuditLog
    brain: object
    pin: str = field(default_factory=lambda: os.getenv("ONCALL_PIN", "2468"))
    analyst: str = field(default_factory=lambda: os.getenv("ONCALL_ANALYST", "on-call analyst"))
    call_sid: str = ""
    caller: str = ""
    authed: bool = False
    tries: int = 0
    keypad: str = ""
    ended: bool = False
    transcript: list[tuple[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.tools = Toolbox(self.queue, self.handbook)

    # ---------- entry point ----------
    def handle(self, msg: dict) -> list[dict]:
        if self.ended:
            return []
        kind = msg.get("type")
        if kind == "setup":
            self.call_sid = msg.get("callSid", "")
            self.caller = msg.get("from", "")
            self._log("call_started", {})
            return []
        if kind == "dtmf":
            return self._on_digit(str(msg.get("digit", "")))
        if kind == "prompt":
            text = (msg.get("voicePrompt") or "").strip()
            if not text:
                return []
            self.transcript.append(("caller", text))
            return self._on_speech(text)
        if kind == "interrupt":
            self.transcript.append(("system", "caller interrupted"))
            return []
        if kind == "error":
            self._log("relay_error", {"description": str(msg.get("description", ""))[:200]})
            return []
        return []

    # ---------- auth ----------
    def _try_pin(self, entered: str) -> list[dict]:
        if entered == self.pin:
            self.authed = True
            self._log("auth_ok", {})
            n = len(self.queue.open_alerts())
            return self._reply(
                f"PIN accepted. You have {n} open alerts. You can say: what's in the queue, read alert seven, "
                "what does the handbook say about brute force, or escalate alert seven."
            )
        self.tries += 1
        self._log("auth_fail", {"try": self.tries})
        if self.tries >= MAX_PIN_TRIES:
            self.ended = True
            return [say("Too many wrong PINs. Goodbye."), {"type": "end", "handoffData": '{"reason":"auth_failed"}'}]
        return self._reply("That PIN is not right. Please enter it again on the keypad, then press pound.")

    def _on_digit(self, d: str) -> list[dict]:
        if not self.authed:
            if d == "#":
                entered, self.keypad = self.keypad, ""
                return self._try_pin(entered)
            if d.isdigit():
                self.keypad += d
            return []
        if self.tools.pending and d == "1":
            return self._confirm()
        if self.tools.pending and d == "2":
            return self._cancel()
        return []

    # ---------- speech ----------
    def _on_speech(self, text: str) -> list[dict]:
        if not self.authed:
            digits = spoken_digits(text)
            if len(digits) >= 4:
                return self._try_pin(digits[-len(self.pin):] if len(digits) > len(self.pin) else digits)
            return self._reply("Please enter your on-call PIN on the keypad, then press pound.")
        if self.tools.pending:
            if CONFIRM.search(text):
                return self._confirm()
            if CANCEL.search(text):
                return self._cancel()
        if re.search(r"\b(bye|goodbye|that's all|hang up)\b", text, re.I):
            self.ended = True
            self._log("call_ended", {"by": "caller"})
            return [say("Okay. Stay safe. Goodbye."), {"type": "end", "handoffData": '{"reason":"caller_done"}'}]
        try:
            answer = self.brain.respond(self.tools, text)
        except Exception as exc:  # model or network failure must not kill the call
            self._log("brain_error", {"error": type(exc).__name__})
            answer = "I had trouble reaching the assistant. Please try again in a moment."
        return self._reply(answer)

    # ---------- decisions (human in the loop) ----------
    def _confirm(self) -> list[dict]:
        p = self.tools.pending
        self.tools.pending = None
        self.queue.decided[p.alert_id] = p.decision
        row = self._log("decision_recorded", {"alert_id": p.alert_id, "decision": p.decision,
                                              "reason": p.reason, "analyst": self.analyst})
        return self._reply(
            f"Recorded: {DECISIONS[p.decision]} for {alert_id_words(p.alert_id)}. "
            f"Audit entry number {row['seq']} is sealed in the log."
        )

    def _cancel(self) -> list[dict]:
        p = self.tools.pending
        self.tools.pending = None
        self._log("decision_cancelled", {"alert_id": p.alert_id})
        return self._reply(f"Cancelled. Nothing was recorded for {alert_id_words(p.alert_id)}.")

    # ---------- output guard + log ----------
    def _reply(self, text: str) -> list[dict]:
        if find_unmasked_pii(text):  # last line of defence: never speak a raw IP or email
            self._log("output_blocked", {"reason": "raw value in reply"})
            text = "I stopped that answer because it contained a raw address. Please ask again."
        spoken = clean_for_voice(text)
        self.transcript.append(("agent", spoken))
        return [say(spoken)]

    def _log(self, event: str, data: dict) -> dict:
        return self.audit.append({"event": event, "call": self.call_sid[-6:], **data})
