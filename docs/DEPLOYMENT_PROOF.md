# Alibaba Cloud deployment proof

## Resource

- **Platform:** Alibaba Cloud Function Compute
- **Region:** Singapore (`ap-southeast-1`)
- **Function:** `recoverops`
- **Type:** Web Function / Python custom runtime
- **Startup:** `python3 -m uvicorn app.main:app --host 0.0.0.0 --port 9000`
- **Public endpoint:** _Added after deployment_

## Qwen Cloud API proof

RecoverOps uses Qwen Cloud through Alibaba Cloud's official OpenAI-compatible
endpoint. The source-of-truth integration is:

- [`app/main.py` — Qwen base URL and model configuration](../app/main.py#L22-L27)
- [`app/main.py` — live OpenAI-compatible client](../app/main.py#L349-L351)
- [`app/main.py` — bounded tool-calling loop](../app/main.py#L358-L399)

```python
QWEN_BASE_URL = os.getenv(
    "QWEN_BASE_URL", "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"
)
QWEN_MODEL = os.getenv("QWEN_MODEL", "qwen3.7-plus")
```

The API key is injected as the `DASHSCOPE_API_KEY` environment variable and is
never stored in source control.

## Visual evidence

The screenshot below will show the deployed `recoverops` function, Singapore
region, running state, and successful invocation in the Alibaba Cloud console.

![RecoverOps running on Alibaba Cloud](alibaba-cloud-workbench.png)

## Verification

| Check | Expected |
|---|---|
| `GET /api/health` | `status=ok`, `qwen_configured=true`, `model=qwen3.7-plus` |
| Live investigation | `agent_mode=qwen` with at least three diagnostic tool calls |
| Pre-approval execution | HTTP 403 |
| Approved canary | Incident reaches `resolved` after all post-conditions pass |
| Approval replay | HTTP 403 |

The deterministic rehearsal mode exists only so judges can explore the guarded
workflow if external model access is temporarily unavailable. The deployed
submission is configured for live Qwen Cloud inference.
