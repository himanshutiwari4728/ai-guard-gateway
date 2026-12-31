# ai-guard-gateway
# AI Guard Pipeline

A learning project showing layered security around an AI model. It is a starter, not a production system.

```
login -> rate limit -> input check -> model -> output redaction
      -> user confirmation -> reviewer approval -> logs and alerts
```

## Features
- Password plus one-time code login, 15-minute tokens, user and reviewer roles
- Prompt-injection detection with `protectai/deberta-v3-base-prompt-injection-v2`
- Redaction of API keys, email addresses and 12-digit numbers
- Typed confirmation and a second person's approval for tools outside the sandbox
- Attack test that runs in a Docker container with no network

## Setup (Linux or Mac)
```bash
pip install -r requirements.txt
export AUTH_SECRET=$(python3 -c "import secrets; print(secrets.token_hex(32))")
python3 auth.py add asha user
python3 auth.py add ravi reviewer
uvicorn ai_guard_pipeline_v3:app
```
Add each printed key to an authenticator app, then open http://127.0.0.1:8000/docs.

Windows PowerShell, to set the secret:
```powershell
$env:AUTH_SECRET = python -c "import secrets; print(secrets.token_hex(32))"
```

## Use
1. `POST /login` with name, password and 6-digit code.
2. `POST /chat` with the token in `x-token`.
3. If a tool is requested: `POST /confirm/{id}`, then a reviewer calls `POST /approve/{id}`.

## Isolated attack test
```bash
docker compose -f docker-compose.test.yml up --build
```

## Limitations
- The model call is a stand-in. Replace `call_model` with a real model.
- No real tools are executed.
- The detector is meant for English prompt injection and can be bypassed.
- Rate limits and approvals are kept in memory.
- Use HTTPS and an established identity provider for real deployments.
