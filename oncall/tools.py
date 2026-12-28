"""The only actions the voice agent can take. Recording a decision is NOT one of them:
the model can only *propose*; the caller confirms by voice or keypad, and the session records."""

from dataclasses import dataclass, field

from oncall.alerts import AlertQueue, normalise_id
from oncall.handbook import Handbook
from oncall.speech import alert_id_words, number_words

DECISIONS = {
    "escalate": "escalate to incident response",
    "close_false_positive": "close as a false positive",
    "close_benign": "close as benign, expected activity",
    "needs_info": "hold for more information",
}


@dataclass
class Pending:
    alert_id: str
    decision: str
    reason: str


@dataclass
class Toolbox:
    queue: AlertQueue
    handbook: Handbook
    pending: Pending | None = None
    viewed: list[str] = field(default_factory=list)

    def list_open_alerts(self) -> str:
        """List the open alerts in the shift queue, most severe first."""
        views = self.queue.open_alerts()
        if not views:
            return "The queue is empty. No open alerts."
        top = views[:5]
        lines = [f"{alert_id_words(v.alert_id)}: {v.title}, level {number_words(v.level)}" for v in top]
        more = f" And {number_words(len(views) - 5)} more." if len(views) > 5 else ""
        return f"There are {number_words(len(views))} open alerts. " + "; ".join(lines) + "." + more

    def read_alert(self, alert_id: str) -> str:
        """Read one alert's masked summary. alert_id can be a number like 7 or an id like EV-A007."""
        view = self.queue.get(alert_id)
        if view is None:
            nums = ", ".join(number_words(int(i[-3:])) for i in self.queue.ids())
            return f"I can't find {alert_id}. The alert numbers are {nums}."
        self.viewed.append(view.alert_id)
        return view.spoken()

    def search_handbook(self, question: str) -> str:
        """Search the team's reviewed SOC handbook for guidance on how to handle something."""
        hits = self.handbook.search(question, k=2)
        if not hits:
            return "The handbook has nothing on that. Say so plainly; do not guess."
        return " ".join(h.spoken() for h in hits)

    def propose_decision(self, alert_id: str, decision: str, reason: str) -> str:
        """Propose a final decision for an alert and read the returned sentence to the analyst word for word. decision is one of: escalate, close_false_positive,
        close_benign, needs_info. This does NOT record it; the caller must confirm."""
        aid = normalise_id(alert_id)
        if self.queue.get(aid) is None:
            return f"No such alert: {alert_id}."
        if decision not in DECISIONS:
            return "Unknown decision. Use escalate, close_false_positive, close_benign or needs_info."
        if aid in self.queue.decided:
            return f"{alert_id_words(aid)} already has a recorded decision."
        self.pending = Pending(aid, decision, reason.strip()[:300])
        return (
            f"Proposed: {DECISIONS[decision]} for {alert_id_words(aid)}. "
            "To record it, say confirm or press one. To cancel, press two."
        )
