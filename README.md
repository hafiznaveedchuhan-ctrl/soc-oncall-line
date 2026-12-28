# SOC On-Call Line

**A phone line for the security analyst on call at 3 AM.** Call in, enter your PIN, hear the alert queue read
aloud with every IP, user and host masked, ask the team handbook what to do, and decide out loud. The AI can only
*propose*; nothing is recorded until the analyst says **"confirm"** or presses **1**, and every decision is sealed
in a hash-chained audit log.

Built for the **Twilio Voice AI Hackathon, Track 1 (The Voice AI Agent)** on **Twilio Conversation Relay**.

## Why

On-call SOC analysts get paged at night and have to open a laptop, VPN in and read raw logs before they can even
decide whether an alert matters. SOC On-Call Line turns that first triage into a two-minute phone call, without
ever putting raw personal data into the model or into the analyst's ear.

## What happens on a call

1. **PIN gate.** Conversation Relay with `dtmfDetection`; the caller types the PIN and `#` (or says it). Three wrong
   tries end the call. Nothing about the queue is said before the PIN.
2. **Masked queue.** Twelve lab Wazuh alerts, sorted by severity. Every alert passes through the masking engine
   from my `ai-soc-worker` project before the model sees it: `203.0.113.45` becomes "masked address two".
3. **Handbook answers.** "What does the handbook say about audit log cleared?" searches 148 reviewed pages of my
   `ai-soc-handbook` (BM25, offline) and reads back the relevant playbook.
4. **Propose, then confirm.** The model's only write tool is `propose_decision`. Recording happens in the call
   session code, and only after a spoken "confirm" or keypad `1` (`2` cancels).
5. **Sealed log.** Each event is hash-chained (SHA-256 over the previous hash). Edit one line and `/health`
   reports the exact entry where the chain breaks.
6. **Paging.** `POST /page` (bearer token) makes Twilio call the analyst's phone about the top alert.

## Safety, built in

| Guard | Where |
|---|---|
| PIN before any data | `oncall/session.py` |
| Masking before the model | vendored `soc_shared/masking` |
| Output guard: a reply with a raw IP or email is never spoken | `CallSession._reply` |
| Model can't record decisions | `oncall/tools.py` (propose only) |
| Alert text treated as untrusted data (prompt-injection rule) | `oncall/brain.py` system prompt |
| Twilio request signature check | `oncall/main.py` |
| Caller phone number never written to the log | `CallSession.handle` |
| Model or network failure keeps the call alive | `CallSession._on_speech` |

## Run it

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env            # add PUBLIC_HOST, and GOOGLE_API_KEY if you have one
uvicorn oncall.main:app --port 8080
```

* **Without a phone:** `python scripts/simulate_call.py` plays a full call over the websocket.
* **With a phone:** expose port 8080 (for example `ngrok http 8080`), set `PUBLIC_HOST`, and point your Twilio
  number's Voice webhook to `https://PUBLIC_HOST/twiml`.
* **Dashboard:** `http://localhost:8080/` shows the masked queue and the live audit chain.

With no `GOOGLE_API_KEY` the line uses a small rule brain, so the demo and the tests work with no model at all.
With a key it uses Gemini function calling over the same four tools.

## Tests

```bash
pytest -q        # 23 tests: masking, PIN, confirm/cancel, tamper detection, output guard, full websocket call
```

## Built on earlier work

The masking engine and the handbook content come from my own earlier projects (`ai-soc-worker`,
`ai-soc-handbook`). Everything voice-related here (the Conversation Relay server, PIN gate, spoken confirm loop,
speech formatting, audit chain, paging and dashboard) was built during the hackathon.

## License

MIT
