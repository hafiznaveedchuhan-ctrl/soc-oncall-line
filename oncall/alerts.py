"""Alert queue. Every alert is masked before anything (model, log, caller) sees it."""

import json
from dataclasses import dataclass, field
from pathlib import Path

from soc_shared.masking import MaskMap, mask_alert
from soc_shared.models import WazuhAlert

from oncall.speech import alert_id_words, number_words, speak_tokens

DATA = Path(__file__).resolve().parent.parent / "data"

SEVERITY = [(12, "critical"), (10, "high"), (7, "medium"), (0, "low")]


def severity(level: int) -> str:
    return next(name for floor, name in SEVERITY if level >= floor)


@dataclass
class MaskedView:
    alert_id: str
    level: int
    title: str
    summary: str
    mitre: list[str]
    ip_context: dict[str, str]
    agent_os_group: list[str] = field(default_factory=list)

    def spoken(self) -> str:
        parts = [
            f"{alert_id_words(self.alert_id)}, {severity(self.level)} severity, level {number_words(self.level)}.",
            f"{self.title}.",
            speak_tokens(self.summary),
        ]
        outside = [t for t, c in self.ip_context.items() if not c.startswith("private")]
        if outside:
            kinds = ", ".join(sorted({self.ip_context[t] for t in outside}))
            parts.append(f"The source address is outside the network, class: {kinds}.")
        if self.mitre:
            parts.append("Mitre technique " + ", ".join(" ".join(m) for m in self.mitre) + ".")
        return " ".join(parts)


class AlertQueue:
    def __init__(self, path: Path = DATA / "alerts.json") -> None:
        raw = json.loads(path.read_text())["alerts"]
        self._views: dict[str, MaskedView] = {}
        for item in raw:
            alert = WazuhAlert.model_validate(item)
            masked = mask_alert(alert, MaskMap())  # one map per alert: tokens never link alerts
            p = masked.payload
            rule = p.get("rule", {})
            self._views[alert.id] = MaskedView(
                alert_id=alert.id,
                level=masked.rule_level,
                title=rule.get("description", "Unknown rule").rstrip(". "),
                summary=p.get("full_log", ""),
                mitre=(rule.get("mitre") or {}).get("id", []),
                ip_context=masked.ip_context,
                agent_os_group=rule.get("groups", []),
            )
        self.decided: dict[str, str] = {}

    def open_alerts(self) -> list[MaskedView]:
        views = [v for k, v in self._views.items() if k not in self.decided]
        return sorted(views, key=lambda v: (-v.level, v.alert_id))

    def get(self, alert_id: str) -> MaskedView | None:
        return self._views.get(normalise_id(alert_id))

    def ids(self) -> list[str]:
        return list(self._views)


_UNITS = {w: i for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen".split())}
_TENS = {w: 10 * i for i, w in enumerate("_ _ twenty thirty forty fifty sixty seventy eighty ninety".split()) if w != "_"}


def words_to_number(text: str) -> int | None:
    """'thirty three' -> 33, '33' -> 33, 'alert 7' -> 7. First number wins."""
    import re

    m = re.search(r"\d+", text)
    if m:
        return int(m.group())
    total, seen = 0, False
    for w in re.findall(r"[a-z]+", text.lower()):
        if w in _TENS:
            total, seen = total + _TENS[w], True
        elif w in _UNITS:
            total, seen = total + _UNITS[w], True
        elif seen:
            break
    return total if seen else None


def normalise_id(text: str) -> str:
    """'seven', '7', 'EV-A007', 'alert thirty three' -> 'EV-A007' style id."""
    n = words_to_number(text)
    return f"EV-A{n:03d}" if n is not None else text.strip().upper()
