# RecoverOps

**Evidence-gated incident remediation powered by Qwen Cloud**

Track 4 — Autopilot Agent

RecoverOps turns a vague production alert into an evidence-backed remediation:
Qwen resolves ambiguity, calls operational tools, correlates signals, and
proposes the smallest safe action. A deterministic policy engine then requires
human approval, limits execution to a canary, verifies post-conditions, and
rolls back automatically if any guardrail fails.

> The demo adapters return deterministic observability data so judges can
> reproduce the full workflow without access to a private production cluster.
> The agent orchestration itself uses the live Qwen Cloud API.

## Why this matters

Production incidents are rarely blocked by missing dashboards. They are blocked
by fragmented evidence, ambiguous alerts, risky copy-pasted commands, and slow
coordination. RecoverOps compresses the investigation loop while keeping the
final authority with the incident commander.

- **Ambiguous input:** resolves “checkout is slow” through a service catalog and
  states its assumption and confidence.
- **Tool use:** Qwen calls metrics, logs, deployments, service context, and
  versioned runbook tools.
- **Human in the loop:** runtime mutation requires a one-time token bound to the
  exact proposed plan.
- **Production safety:** deny rules, risk scoring, blast-radius limits, bounded
  tool loops, canary execution, post-condition verification, and rollback.
- **Auditability:** every state transition is persisted to SQLite with actor,
  timestamp, event, and evidence.

## Architecture

![RecoverOps architecture](docs/architecture.svg)

```mermaid
flowchart LR
    U["On-call engineer<br/>ambiguous alert"] --> API["FastAPI on<br/>Alibaba Cloud"]
    API --> Q["Qwen 3.7 Plus<br/>tool-calling loop"]
    Q --> T1["Service catalog"]
    Q --> T2["Managed Prometheus"]
    Q --> T3["Simple Log Service"]
    Q --> T4["ACK deployments"]
    Q --> T5["Versioned runbooks"]
    T1 & T2 & T3 & T4 & T5 --> Q
    Q --> P["Independent policy engine<br/>risk + deny rules"]
    P --> H{"Human approval<br/>one-time token"}
    H -->|approve| C["10% canary executor"]
    H -->|reject| A["Audit only"]
    C --> V{"Post-conditions"}
    V -->|pass| R["Safe rollout + resolved"]
    V -->|fail| B["Automatic rollback"]
    P & H & C & V --> DB[("SQLite audit trail")]
```

The model can propose; it cannot mutate runtime state. The policy and execution
controllers are ordinary, testable code outside the model boundary.

## Qwen Cloud technical depth

The integration is intentionally visible in
[`app/main.py`](app/main.py):

- Official Alibaba/Qwen OpenAI-compatible base URL:
  `https://dashscope-intl.aliyuncs.com/compatible-mode/v1`
- `qwen3.7-plus` with thinking enabled
- Six typed function definitions, including a final structured plan tool
- Bounded eight-turn tool loop; at least three read-only observations required
- Prompt-injection boundary around alert/log data
- Sequential tool calls for reproducible evidence ordering
- Safe deterministic fallback if the live model is unavailable

## Run locally

Requirements: Python 3.11+ and a Qwen Cloud API key.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Put your key in `.env`:

```dotenv
DASHSCOPE_API_KEY=sk-your-real-key
QWEN_MODEL=qwen3.7-plus
```

Then run:

```powershell
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000>. API documentation is available at
<http://127.0.0.1:8000/docs>.

For a deterministic rehearsal without API usage:

```powershell
$env:RECOVEROPS_FORCE_DEMO="true"
uvicorn app.main:app --reload
```

## Docker / Alibaba Cloud deployment

```bash
docker build -t recoverops .
docker run --rm -p 8000:8000 --env-file .env recoverops
```

Fastest submission path:

1. Create an Alibaba Cloud ECS instance (Ubuntu, Docker installed) or an ACK
   serverless workload.
2. Clone the public repository on the instance.
3. Create `.env` on the server; never commit the key.
4. Run the Docker commands above with port 8000 allowed in the security group.
5. Open `http://<public-ip>:8000/api/health` and the dashboard.
6. In Alibaba Cloud Workbench, capture one screenshot showing the running
   instance/container. Save it as `docs/alibaba-cloud-deployment.png`.
7. In Devpost, provide both:
   - a link to `app/main.py` where `QWEN_BASE_URL` is defined;
   - the Workbench screenshot.

The organizers explicitly require both code proof and visual evidence. A
comment or architecture mockup alone is not sufficient.

## Three-minute demo script

**0:00–0:20 — Problem.** “Alerts are ambiguous; responders spend precious time
cross-referencing systems, and rushed remediation expands the blast radius.”

**0:20–0:45 — Input.** Paste the pre-filled checkout alert and click
**Investigate with Qwen**. Point out that the input is untrusted and the agent
only has read access.

**0:45–1:25 — Technical depth.** Show evidence from five tools: 527% latency
regression, 98% pool saturation, the timeout signature, the correlated release,
and the approved runbook. Highlight the explicit ambiguity and confidence.

**1:25–1:55 — Safety innovation.** Show that the Qwen plan is separately scored
by deterministic policy code. Explain the deny rules, 10% blast-radius cap,
one-time approval, post-conditions, and rollback.

**1:55–2:25 — Human checkpoint.** Click **Approve 10% canary**, then
**Run approved canary**. Emphasize that execution was impossible before approval
and that the token cannot be reused.

**2:25–2:45 — Verified outcome.** Show p95 dropping from 3,840ms to 684ms, error
rate from 7.8% to 0.6%, and every post-condition passing.

**2:45–2:58 — Close.** “RecoverOps makes the investigation autonomous, the
decision accountable, and the recovery verifiably safe.”

Keep the video under three minutes; judges are not required to watch beyond it.
Use no copyrighted music or third-party marks.

## Devpost submission copy

### Inspiration

Incident response is full of powerful automation, but teams hesitate to trust
it because an LLM can misread an alert or recommend a dangerous command.
RecoverOps asks a different question: what if autonomy were earned through
evidence and constrained by code?

### What it does

RecoverOps accepts an ambiguous production alert, uses Qwen Cloud to investigate
five operational sources, explains its assumption, and creates a structured
remediation plan. An independent engine evaluates risk and blocks unsafe
operations. A human approves a tightly scoped canary; RecoverOps then executes,
verifies SLO post-conditions, and either rolls out or automatically rolls back.

### How we built it

FastAPI hosts a single-page incident console. Qwen 3.7 Plus runs a bounded
function-calling loop against typed observability/runbook adapters. SQLite
persists the state machine and audit trail. Safety is enforced outside the
model through deny rules, risk scoring, one-time approval tokens, canary limits,
and deterministic post-condition checks. The application is containerized and
deployed on Alibaba Cloud.

### Challenges

The central challenge was separating model intelligence from runtime authority.
The model needs enough freedom to investigate and synthesize, while no prompt
or log line should be able to bypass safety. We solved this with read-only model
tools, a single structured handoff, a policy boundary, and token-gated execution.

### Accomplishments

- Reproducible multi-tool investigation from a one-sentence alert
- Explicit uncertainty rather than hidden model guesses
- Model-independent safety and approval enforcement
- Verifiable canary/rollback state machine
- Resilient demo mode without weakening the live Qwen integration

### What we learned

The most useful production agent is not the one with the most autonomy. It is
the one whose autonomy is observable, reversible, and earned at each boundary.

### What's next

Replace demo adapters with live Alibaba Managed Prometheus, Simple Log Service,
ACK, and DingTalk approval connectors; add signed policy bundles, multi-region
canaries, and evaluation datasets built from anonymized incident retrospectives.

## Submission checklist

- [ ] Public GitHub repository
- [x] MIT license in repository root
- [x] All source and setup instructions
- [x] Qwen Cloud base URL visible in source
- [x] Architecture diagram
- [ ] Live deployment on Alibaba Cloud
- [ ] Workbench deployment screenshot in repository
- [ ] Public demo video under three minutes
- [ ] Devpost text description and Track 4 selected
- [ ] Optional public build post for the separate Blog Post Award

## Security

Never commit `.env`, API keys, production log data, or cloud credentials.
RecoverOps treats model output as a proposal and validates authorization in
ordinary application code before any runtime mutation.

## License

MIT
