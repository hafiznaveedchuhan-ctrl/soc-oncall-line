"""Hash-chained decision log. Each line commits to the one before, so an edit breaks the chain."""

import hashlib
import json
import time
from pathlib import Path

GENESIS = "0" * 64


def _digest(prev: str, body: dict) -> str:
    raw = prev + json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def entries(self) -> list[dict]:
        return [json.loads(line) for line in self.path.read_text().splitlines() if line.strip()]

    def append(self, body: dict) -> dict:
        rows = self.entries()
        prev = rows[-1]["hash"] if rows else GENESIS
        body = {**body, "ts": body.get("ts") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        row = {"seq": len(rows) + 1, "prev": prev, "body": body, "hash": _digest(prev, body)}
        with self.path.open("a") as f:
            f.write(json.dumps(row) + "\n")
        return row

    def verify(self) -> tuple[bool, int | None]:
        """(True, None) if intact, else (False, first bad seq)."""
        prev = GENESIS
        for row in self.entries():
            if row["prev"] != prev or row["hash"] != _digest(prev, row["body"]):
                return False, row["seq"]
            prev = row["hash"]
        return True, None
