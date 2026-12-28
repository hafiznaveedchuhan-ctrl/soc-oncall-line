"""FastAPI app: TwiML for Twilio, the Conversation Relay websocket, paging, and a small dashboard."""

import html
import json
import os
from pathlib import Path
from xml.sax.saxutils import quoteattr

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, Response

from oncall.alerts import AlertQueue, severity
from oncall.audit import AuditLog
from oncall.brain import make_brain
from oncall.handbook import Handbook
from oncall.session import CallSession
from oncall.speech import alert_id_words

load_dotenv()
ROOT = Path(__file__).resolve().parent.parent
PUBLIC_HOST = os.getenv("PUBLIC_HOST", "localhost:8080")  # e.g. abc.ngrok.app (no scheme)
WELCOME = "SOC On-Call here. Please enter your PIN on the keypad, then press pound."

app = FastAPI(title="SOC On-Call Line")
queue = AlertQueue()
handbook = Handbook()
audit = AuditLog(Path(os.getenv("AUDIT_PATH", ROOT / "var" / "audit.jsonl")))
brain = make_brain()


def twiml(ws_url: str) -> str:
    attrs = {
        "url": ws_url,
        "welcomeGreeting": WELCOME,
        "welcomeGreetingInterruptible": "none",
        "dtmfDetection": "true",
        "interruptible": "speech",
        "language": "en-US",
        "hints": "escalate,false positive,benign,handbook,brute force,confirm,cancel,queue",
    }
    for env, key in (("TTS_PROVIDER", "ttsProvider"), ("TTS_VOICE", "voice")):
        if os.getenv(env):
            attrs[key] = os.environ[env]
    a = " ".join(f"{k}={quoteattr(v)}" for k, v in attrs.items())
    return f'<?xml version="1.0" encoding="UTF-8"?><Response><Connect><ConversationRelay {a} /></Connect></Response>'


async def _check_signature(request: Request) -> None:
    token = os.getenv("TWILIO_AUTH_TOKEN")
    if not token:
        return  # local dev / simulator
    from twilio.request_validator import RequestValidator

    form = dict(await request.form())
    url = f"https://{PUBLIC_HOST}{request.url.path}"
    if not RequestValidator(token).validate(url, form, request.headers.get("X-Twilio-Signature", "")):
        raise HTTPException(403, "bad Twilio signature")


@app.api_route("/twiml", methods=["GET", "POST"])
async def twiml_endpoint(request: Request) -> Response:
    await _check_signature(request)
    return Response(twiml(f"wss://{PUBLIC_HOST}/ws"), media_type="text/xml")


@app.websocket("/ws")
async def relay(ws: WebSocket) -> None:
    await ws.accept()
    session = CallSession(queue, handbook, audit, brain)
    try:
        while not session.ended:
            msg = json.loads(await ws.receive_text())
            for out in session.handle(msg):
                await ws.send_text(json.dumps(out))
    except WebSocketDisconnect:
        pass
    finally:
        if not session.ended:
            audit.append({"event": "call_ended", "call": session.call_sid[-6:], "by": "hangup"})


@app.post("/page")
async def page_analyst(authorization: str = Header("")) -> JSONResponse:
    """Phone the on-call analyst about the top alert. Protected by PAGE_TOKEN."""
    expected = os.getenv("PAGE_TOKEN")
    if not expected or authorization != f"Bearer {expected}":
        raise HTTPException(401, "missing or wrong PAGE_TOKEN")
    top = queue.open_alerts()
    if not top:
        return JSONResponse({"paged": False, "reason": "queue empty"})
    from twilio.rest import Client

    client = Client(os.environ["TWILIO_ACCOUNT_SID"], os.environ["TWILIO_AUTH_TOKEN"])
    call = client.calls.create(to=os.environ["ONCALL_PHONE"], from_=os.environ["TWILIO_NUMBER"],
                               url=f"https://{PUBLIC_HOST}/twiml")
    audit.append({"event": "paged", "call": call.sid[-6:], "alert_id": top[0].alert_id})
    return JSONResponse({"paged": True, "alert": top[0].alert_id})


@app.get("/health")
def health() -> dict:
    ok, bad = audit.verify()
    return {"ok": True, "brain": brain.name, "open_alerts": len(queue.open_alerts()),
            "handbook_pages": handbook.page_count, "audit_chain_intact": ok, "first_bad_seq": bad}


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    ok, bad = audit.verify()
    rows = "".join(
        f"<tr><td>{v.alert_id}</td><td><span class='sev {severity(v.level)}'>{severity(v.level)}</span></td>"
        f"<td>{html.escape(v.title)}</td><td>{html.escape(v.summary)}</td></tr>"
        for v in queue.open_alerts()
    )
    log = "".join(
        f"<tr><td>{r['seq']}</td><td>{html.escape(r['body']['event'])}</td>"
        f"<td>{html.escape(r['body'].get('alert_id', ''))} {html.escape(r['body'].get('decision', ''))}</td>"
        f"<td><code>{r['hash'][:12]}</code></td></tr>"
        for r in reversed(audit.entries()[-25:])
    )
    chain = "<b class='ok'>intact</b>" if ok else f"<b class='bad'>BROKEN at entry {bad}</b>"
    return (ROOT / "oncall" / "dashboard.html").read_text().format(
        brain=brain.name, rows=rows, log=log, chain=chain, n=len(queue.open_alerts()))
