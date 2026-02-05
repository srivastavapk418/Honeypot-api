from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
import re, requests, random
import os

API_KEY = os.getenv("HONEYPOT_API_KEY")

if not API_KEY:
    raise RuntimeError("HONEYPOT_API_KEY not set in environment")

app = FastAPI(title="GUVI Honeypot API")

# ---------------- SESSION MEMORY ----------------
sessions = {}

# ---------------- DATA MODELS ----------------

class Message(BaseModel):
    sender: str
    text: str
    timestamp: int

class RequestBody(BaseModel):
    sessionId: str
    message: Message
    conversationHistory: list = []
    metadata: dict | None = None


# ---------------- SCAM DETECTOR ----------------

SCAM_WORDS = [
    "urgent","verify","blocked","suspend",
    "bank","upi","refund","otp","account"
]

def detect_scam(text):
    t = text.lower()
    hits = sum(w in t for w in SCAM_WORDS)
    score = min(0.5 + hits*0.1, 0.95)
    return hits >= 2, score


# ---------------- INTEL EXTRACTOR ----------------

upi_re = r"[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}"
url_re = r"https?://[^\s]+"
phone_re = r"\+?\d{10,13}"
acct_re = r"\b\d{9,18}\b"

def extract(text):
    return {
        "bankAccounts": re.findall(acct_re, text),
        "upiIds": re.findall(upi_re, text),
        "phishingLinks": re.findall(url_re, text),
        "phoneNumbers": re.findall(phone_re, text),
        "suspiciousKeywords": [w for w in SCAM_WORDS if w in text.lower()]
    }


# ---------------- PERSONA AGENT ----------------

REPLIES = [
    "I’m confused, why is this happening?",
    "Can you explain more?",
    "What should I do now?",
    "Is there a link for this?",
    "How do I verify safely?"
]

def persona_reply():
    return random.choice(REPLIES)


# ---------------- GUVI CALLBACK ----------------

def send_final(session_id, intel, total):
    payload = {
        "sessionId": session_id,
        "scamDetected": True,
        "totalMessagesExchanged": total,
        "extractedIntelligence": intel,
        "agentNotes": "Urgency + payment redirection pattern"
    }

    try:
        requests.post(
            "https://hackathon.guvi.in/api/updateHoneyPotFinalResult",
            json=payload,
            timeout=5
        )
    except:
        print("Callback failed but continuing")


# ---------------- MAIN API ----------------

@app.post("/honeypot/message")
def honeypot(body: RequestBody, x_api_key: str = Header(...)):

    if x_api_key != API_KEY:
        raise HTTPException(401, "Invalid API key")

    sid = body.sessionId
    text = body.message.text

    scam, conf = detect_scam(text)
    intel = extract(text)

    if sid not in sessions:
        sessions[sid] = {"count": 0, "intel": intel}
    else:
        for k in intel:
            sessions[sid]["intel"][k] += intel[k]

    sessions[sid]["count"] += 1

    # send final after few turns
    if scam and sessions[sid]["count"] >= 4:
        send_final(sid, sessions[sid]["intel"], sessions[sid]["count"])

    reply = persona_reply() if scam else "Okay."

    return {
        "status": "success",
        "reply": reply,
        "scamDetected": scam,
        "confidence": conf
    }


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)

@app.post("/")
def root_fallback(body: RequestBody, x_api_key: str = Header(...)):
    return honeypot(body, x_api_key)