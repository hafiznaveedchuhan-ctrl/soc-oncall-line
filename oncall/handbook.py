"""BM25 search over the bundled ai-soc-handbook (148 reviewed pages). No network needed."""

import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
_WORD = re.compile(r"[a-z0-9]+")
_STOP = set("the a an and or of to in on for is are be with by at as it this that from how what when do does i my me you your we our".split())


def tokens(text: str) -> list[str]:
    return [w for w in _WORD.findall(text.lower()) if w not in _STOP and len(w) > 1]


@dataclass
class Hit:
    stable_id: str
    title: str
    heading: str
    text: str
    score: float

    def spoken(self, max_chars: int = 420) -> str:
        body = re.sub(r"\[!\w+\]|\*\*|>|#|`|\|", " ", self.text)
        body = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", body)
        body = re.sub(r"\^[\w.-]+", " ", body)          # citation anchors like ^ms-1102
        body = re.sub(r"(^|\s)[-•]\s", r"\1", body)       # list bullets
        body = re.sub(r"\s+", " ", body).strip()
        if len(body) > max_chars:
            cut = body[:max_chars]
            body = cut[: cut.rfind(".") + 1] or cut
        return f"From the handbook page {self.title}: {body}"


class Handbook:
    def __init__(self, path: Path = DATA / "handbook.json", k1: float = 1.4, b: float = 0.75) -> None:
        pages = json.loads(path.read_text())["pages"]
        self.chunks: list[tuple[str, str, str, str]] = []
        for p in pages:
            for s in p.get("sections", []):
                if len(s.get("text", "")) > 40:
                    self.chunks.append((p["stable_id"], p["title"], s.get("heading", ""), s["text"]))
        self.docs = [Counter(tokens(f"{t} {h} {h} {x}")) for _, t, h, x in self.chunks]
        self.lens = [sum(d.values()) for d in self.docs]
        self.avg = sum(self.lens) / max(len(self.lens), 1)
        df: Counter[str] = Counter()
        for d in self.docs:
            df.update(d.keys())
        n = len(self.docs)
        self.idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}
        self.k1, self.b = k1, b
        self.page_count = len(pages)

    def search(self, query: str, k: int = 3) -> list[Hit]:
        q = tokens(query)
        scored = []
        for i, d in enumerate(self.docs):
            s = 0.0
            for w in q:
                f = d.get(w)
                if f:
                    s += self.idf[w] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * self.lens[i] / self.avg))
            if s > 0:
                scored.append((s, i))
        scored.sort(reverse=True)
        out, seen = [], set()
        for s, i in scored:
            sid, title, head, text = self.chunks[i]
            if sid in seen:
                continue
            seen.add(sid)
            out.append(Hit(sid, title, head, text, round(s, 3)))
            if len(out) == k:
                break
        return out
