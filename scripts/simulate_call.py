"""Play a whole phone call against the real websocket, with no phone and no Twilio account.

    uvicorn oncall.main:app --port 8080      # terminal 1
    python scripts/simulate_call.py           # terminal 2
"""

import asyncio
import json
import os
import sys

import websockets

URL = os.getenv("WS_URL", "ws://localhost:8080/ws")
SCRIPT = [
    ("dtmf", "2468#"),
    ("say", "what's in the queue"),
    ("say", "read alert thirty three"),
    ("say", "what does the handbook say about audit log cleared"),
    ("say", "read alert thirteen"),
    ("say", "escalate alert thirteen, the security log was wiped"),
    ("say", "confirm"),
    ("say", "goodbye"),
]


async def main() -> None:
    async with websockets.connect(URL) as ws:
        await ws.send(json.dumps({"type": "setup", "callSid": "CAsimulated0001", "from": "+15550000000"}))
        print("AGENT: SOC On-Call here. Please enter your PIN on the keypad, then press pound.")
        for kind, value in SCRIPT:
            if kind == "dtmf":
                print(f"CALLER (keypad): {value}")
                for d in value:
                    await ws.send(json.dumps({"type": "dtmf", "digit": d}))
            else:
                print(f"CALLER: {value}")
                await ws.send(json.dumps({"type": "prompt", "voicePrompt": value, "last": True}))
            while True:
                try:
                    msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=30))
                except (asyncio.TimeoutError, websockets.ConnectionClosed):
                    break
                if msg["type"] == "text":
                    print(f"AGENT: {msg['token']}\n")
                    if msg.get("last"):
                        break
                elif msg["type"] == "end":
                    print("[call ended]")
                    return


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
