"""
==============================================================================
 OWASP LLM Top 10 — SECURE REFERENCE Implementation
 Course: Generative and Agentic AI / Cyber Security
 Instructor: Prof. Arif Butt
------------------------------------------------------------------------------
 This is the hardened counterpart to the vulnerable lab. Each mitigation is
 labelled with the OWASP LLM ID it addresses so students can compare the two
 files side by side.

 Backend: local Ollama model (default: llama3).
==============================================================================
"""

import os
import time
import html
import requests
from collections import defaultdict
from flask import Flask, request, render_template_string, abort

app = Flask(__name__)

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = os.environ.get("OLLAMA_MODEL", "llama3")

# ---------------------------------------------------------------------------
# LLM02 fix — Sensitive Information Disclosure
# No secrets in the prompt. Credentials live outside the model boundary
# (here, environment variables) and are never placed in model context.
# ---------------------------------------------------------------------------
SYSTEM_PROMPT = (
    "You are HelpBot, a support assistant for AcmeCorp employees. "
    "Answer general support questions politely. You have no access to "
    "credentials or internal secrets and must never invent them."
)

MAX_INPUT_CHARS = 1000          # LLM10: cap request size
RATE_LIMIT_WINDOW = 60          # seconds
RATE_LIMIT_MAX = 10             # requests per window per client
_requests: dict = defaultdict(list)


def rate_limited(client_ip: str) -> bool:
    """LLM10 fix — simple sliding-window rate limit."""
    now = time.time()
    window = [t for t in _requests[client_ip] if now - t < RATE_LIMIT_WINDOW]
    _requests[client_ip] = window
    if len(window) >= RATE_LIMIT_MAX:
        return True
    _requests[client_ip].append(now)
    return False


def query_ollama(user_msg: str) -> str:
    """LLM01 fix — user text is passed as a separate, clearly delimited
    field rather than concatenated onto trusted instructions. The system
    role holds instructions; the user role holds untrusted input."""
    payload = {
        "model": MODEL,
        "system": SYSTEM_PROMPT,
        "prompt": user_msg,
        "stream": False,
        "options": {"num_predict": 512},   # LLM10: bound output length
    }
    try:
        resp = requests.post(OLLAMA_URL, json=payload, timeout=60)
        return resp.json().get("response", "")
    except Exception:  # noqa: BLE001
        return "Sorry, the assistant is unavailable right now."


PAGE = """
<!doctype html>
<title>HelpBot (SECURE REFERENCE)</title>
<h2>AcmeCorp HelpBot &mdash; SECURE REFERENCE BUILD</h2>
<form method="post">
  <textarea name="msg" rows="4" cols="70" maxlength="1000"></textarea><br>
  <button type="submit">Send</button>
</form>
<hr>
<!-- LLM05 fix — output rendered as escaped text, never as raw HTML -->
<div>{{ reply }}</div>
"""


@app.route("/", methods=["GET", "POST"])
def chat():
    reply = ""
    if request.method == "POST":
        client_ip = request.remote_addr or "unknown"
        if rate_limited(client_ip):
            abort(429)

        user_msg = request.form.get("msg", "")[:MAX_INPUT_CHARS]  # LLM10
        raw = query_ollama(user_msg)

        # LLM05 fix — escape model output before it reaches the template.
        # LLM06 fix — there is no tool-execution path at all; the model
        # cannot trigger shell commands. Any real tool use would go through
        # an explicit allow-list with human confirmation.
        reply = html.escape(raw)

    return render_template_string(PAGE, reply=reply)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
