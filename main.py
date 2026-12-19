import re
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

app = FastAPI(title="Scam Shield")
app.mount("/static", StaticFiles(directory="static"), name="static")


class Message(BaseModel):
    text: str = Field(..., max_length=5000)


RULES = [  # (regex, points, reason)
    (r"\botp\b|one.?time.?password|\bcvv\b|\bupi pin\b|\batm pin\b", 30, "Asks for an OTP, PIN or CVV. Real banks never ask for these."),
    (r"urgent|immediately|last chance|account.{0,20}(blocked|suspended|closed)|within \d+ (hours|minutes)|turant|jaldi|तुरंत|अभी", 20, "Creates panic or a deadline so you act without thinking."),
    (r"\bkyc\b|pan.{0,10}(update|verify)|aadhaar.{0,10}(update|link)", 25, "Fake KYC or document update. Banks do this only in their app or branch."),
    (r"lottery|lucky draw|you (have )?won|prize|इनाम|लॉटरी", 25, "Prize or lottery you never entered."),
    (r"\.apk\b", 35, "Asks you to install an APK file, a common way to steal phone data."),
    (r"anydesk|teamviewer|quicksupport|rustdesk", 35, "Asks you to install a remote-access app so they can control your phone."),
    (r"collect request|scan.{0,15}qr.{0,15}receive|accept.{0,15}request.{0,15}receive", 30, "Tricks you into approving a payment while claiming you will receive money."),
    (r"work from home|part.?time job|earn.{0,20}(per day|daily)", 20, "Typical fake job or easy-earning offer."),
    (r"customs|parcel.{0,20}(held|seized)|digital arrest|\bcbi\b|narcotics|police.{0,20}(case|arrest)", 30, "Threatens police or arrest. Real agencies do not demand money over chat or calls."),
    (r"(processing|registration|clearance|advance|delivery) (fee|charges?)", 20, "Asks for an upfront fee before giving you something."),
    (r"(electricity|bijli).{0,30}(disconnect|cut)", 30, "Fake electricity bill threat."),
    (r"guaranteed (returns|profit)|double your money", 30, "Promises guaranteed profit. Real investments never do."),
]
URL = re.compile(r"(https?://\S+|www\.\S+)", re.I)
SHORT = {"bit.ly", "tinyurl.com", "cutt.ly", "is.gd", "rb.gy", "t.co"}
BAD = (".xyz", ".top", ".click", ".icu", ".link", ".shop", ".live")
ADVICE = {
    "scam": "Do not reply, click or pay. Block the sender. If you lost money, call 1930 (cyber fraud helpline) right away.",
    "suspicious": "Be careful. Do not click links or share details. Check with the real company using its official app or number.",
    "no_red_flags": "No known scam signs found, but this is not a guarantee. Never share OTPs or PINs.",
}


def analyze(text):
    score, reasons = 0, []
    for pattern, pts, why in RULES:
        if re.search(pattern, text, re.I):
            score += pts
            reasons.append(why)
    for u in URL.findall(text):
        host = re.sub(r"^(https?://|www\.)", "", u.lower()).split("/")[0].rstrip(".,)")
        if host in SHORT:
            score += 15
            reasons.append("Shortened link that hides the real website.")
            break
        if host.endswith(BAD):
            score += 15
            reasons.append("Link ending often used in scams.")
            break
    score = min(score, 100)
    verdict = "scam" if score >= 60 else "suspicious" if score >= 30 else "no_red_flags"
    return {"score": score, "verdict": verdict, "reasons": reasons, "advice": ADVICE[verdict]}


@app.get("/")
def home():
    return FileResponse("static/index.html")


@app.post("/check")
def check(msg: Message):
    if not msg.text.strip():
        raise HTTPException(400, "Empty message")
    return analyze(msg.text)