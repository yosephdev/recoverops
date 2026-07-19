# RecoverOps engineering guide

## Goal

Ship a polished, reproducible Track 4 Autopilot Agent submission before the
Qwen Cloud hackathon deadline.

## Architecture

- `app/main.py`: FastAPI API, embedded dashboard, Qwen tool loop, deterministic
  safety policy, SQLite persistence, and canary state machine.
- `tests/test_app.py`: guarded lifecycle and deny-rule regression tests.
- `README.md`: setup, architecture, deployment proof, demo script, and Devpost
  submission copy.

## Commands

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

## Constraints

- Never commit `.env`, API keys, cloud credentials, or production data.
- Qwen may investigate and propose but never directly execute a runtime change.
- Keep the human approval gate, one-time token, canary cap, post-conditions, and
  automatic rollback enforced in ordinary code outside the model.
- Preserve the official Qwen Cloud base URL in source as deployment proof.
- Keep the default demo scenario deterministic for a reliable three-minute
  recording.
- Prefer a small, tested fix over adding a second workflow.

## Done means

- All tests pass.
- The live Qwen path works with `DASHSCOPE_API_KEY`.
- The app runs on Alibaba Cloud and the repository contains a Workbench
  screenshot.
- The public repository exposes an MIT license, architecture diagram, setup
  instructions, Qwen proof line, and a video link.
