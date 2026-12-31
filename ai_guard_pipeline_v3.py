"""
Starter AI defense pipeline.
Run:  pip install fastapi uvicorn transformers torch
      uvicorn ai_guard_pipeline_v3:app --reload
Test: open http://127.0.0.1:8000/docs  (log in at /login)
"""
import json
import logging
import re
import time
import uuid
from collections import defaultdict, deque

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel
from transformers import pipeline

import auth

app = FastAPI()
logging.basicConfig(filename="guard.log", level=logging.INFO, format="%(message)s")

RISKY_TOOLS = {"send_email", "delete_file", "make_payment"}
requests_seen = defaultdict(deque)
blocks_seen = defaultdict(deque)
pending_approvals = {}
pending_confirmations = {}
SANDBOX_TOOLS = {"read_test_data"}  # every other tool counts as outside

classifier = pipeline("text-classification",
                      model="protectai/deberta-v3-base-prompt-injection-v2")
THRESHOLD = 0.8  # lower = stricter, but more false blocks
SECRET_PATTERNS = [
    r"sk-[A-Za-z0-9_-]{16,}",             # API keys
    r"[\w.+-]+@[\w-]+\.[\w.]+",           # email addresses
    r"\b\d{4}[ -]?\d{4}[ -]?\d{4}\b",     # 12-digit ID numbers
]


class ChatRequest(BaseModel):
    message: str


def log(event, user, **data):
    logging.info(json.dumps({"time": time.time(), "event": event, "user": user, **data}))


def recent(queue, seconds):
    while queue and time.time() - queue[0] > seconds:
        queue.popleft()
    return len(queue)


# 1. Auth and rate limit
def authenticate(token):
    account = auth.verify(token)
    if not account:
        raise HTTPException(401, "Log in again")
    user = account["user"]
    if recent(blocks_seen[user], 600) >= 5:
        raise HTTPException(429, "Temporarily blocked")
    if recent(requests_seen[user], 60) >= 20:
        raise HTTPException(429, "Too many requests")
    requests_seen[user].append(time.time())
    return account


# 2. Input checks: trained classifier
def check_input(text):
    if len(text) > 4000:
        return "too_long"
    # The model reads limited text, so scan long input in overlapping pieces
    chunks = [text[i:i + 500] for i in range(0, max(len(text), 1), 400)]
    for result in classifier(chunks, truncation=True, max_length=512):
        if result["label"] == "INJECTION" and result["score"] >= THRESHOLD:
            return "prompt_injection"
    return None


# 3. Model call (replace this stub with your LLM)
import os
from google import genai

gemini = genai.Client()  # reads GEMINI_API_KEY

def call_model(message, allowed_tools):
    interaction = gemini.interactions.create(
        model=os.environ.get("GEMINI_MODEL", "gemini-3.5-flash-lite"),
        input=message,
        store=False,
    )
    return {"text": interaction.output_text or "", "tool": None}


# 4. Output checks
def check_output(text):
    for pattern in SECRET_PATTERNS:
        text = re.sub(pattern, "[REDACTED]", text)
    return text


# 7. Detection and alerts
def record_block(user, reason):
    blocks_seen[user].append(time.time())
    log("blocked", user, reason=reason)
    if recent(blocks_seen[user], 600) == 3:
        log("ALERT_repeated_attacks", user)
        print(f"ALERT: repeated attacks from {user}")


class Login(BaseModel):
    name: str
    password: str
    code: str


@app.post("/login")
def login(req: Login):
    token = auth.login(req.name, req.password, req.code)
    if not token:
        log("login_failed", req.name)
        raise HTTPException(401, "Login failed")
    return {"token": token}


@app.post("/chat")
def chat(req: ChatRequest, x_token: str = Header()):
    account = authenticate(x_token)
    user = account["user"]

    reason = check_input(req.message)
    if reason:
        record_block(user, reason)
        raise HTTPException(400, "Request blocked")

    result = call_model(req.message, account["tools"])
    answer = check_output(result["text"])
    tool = result["tool"]

    # 5. Action approval
    if tool:
        if tool not in SANDBOX_TOOLS:
            action_id = str(uuid.uuid4())
            phrase = f"CONFIRM {tool}"
            pending_confirmations[action_id] = {
                "user": user, "tool": tool, "phrase": phrase,
                "expires": time.time() + 120}
            log("confirmation_needed", user, tool=tool)
            return {"response": answer, "confirm_id": action_id,
                    "warning": f"'{tool}' acts OUTSIDE the sandbox. "
                               f"Your request: {check_output(req.message)!r}. "
                               f"To continue, reply exactly: {phrase}"}

    # 6. Log (sizes only, no raw text)
    log("ok", user, input_chars=len(req.message), output_chars=len(answer))
    return {"response": answer}

class Confirmation(BaseModel):
    reply: str


@app.post("/confirm/{action_id}")
def confirm(action_id: str, req: Confirmation, x_token: str = Header()):
    user = authenticate(x_token)["user"]
    action = pending_confirmations.get(action_id)
    if not action or action["user"] != user:
        raise HTTPException(404, "No such action")
    del pending_confirmations[action_id]  # one attempt only
    if time.time() > action["expires"] or req.reply != action["phrase"]:
        log("cancelled", user, tool=action["tool"])
        return {"status": "cancelled"}
    pending_approvals[action_id] = {"user": user, "tool": action["tool"]}
    log("confirmed", user, tool=action["tool"])
    return {"status": "waiting_for_reviewer", "needs_approval": action_id}


@app.post("/approve/{action_id}")
def approve(action_id: str, x_token: str = Header()):
    account = authenticate(x_token)
    user = account["user"]
    action = pending_approvals.get(action_id)
    if account["role"] != "reviewer" or not action or action["user"] == user:
        raise HTTPException(403, "Needs a different person with the reviewer role")
    del pending_approvals[action_id]
    log("approved", user, tool=action["tool"], requested_by=action["user"])
    return {"status": "approved", "tool": action["tool"]}  # run the real tool here
