# DriftWatch

> Event-driven AWS infrastructure drift detection with actor attribution and OPA severity rules

**[Demo video](https://drive.google.com/file/d/1ltHlk4ejg8Hi0HT-oirtFof5DuK3IbGW/view?usp=sharing)** (Outdated)

**[Live demo → drift.wongweijun.me](https://drift.wongweijun.me)** — no AWS account required. Press **Simulate a Change** to generate alerts.

DriftWatch detects AWS configuration drift in real time. When an engineer makes a manual change in the console, a CloudTrail event flows through EventBridge and SQS to a FastAPI worker, which scans only the affected resource, evaluates severity via OPA Rego rules, and surfaces the finding — with the actor's identity — on the dashboard in under a second.

---

## The Problem

Teams using Terraform make hotfixes directly in the AWS Console. Without detection, those changes silently diverge from Infrastructure as Code:

- **Security regressions** — unauthorized ingress rules, public S3 buckets, overly-permissive IAM roles
- **Broken deploys** — `terraform apply` fails because live state has diverged
- **Compliance gaps** — audits require all infrastructure to be code-managed

Polling-based solutions catch drift minutes or hours later and don't tell you who made the change. DriftWatch is event-driven: detection happens the moment the change is made.

---

## Architecture

```
Console change → CloudTrail → EventBridge rule → SQS (+ DLQ)
  → FastAPI worker → scan one resource → OPA → DynamoDB → Dashboard + SNS
```

| Step | Detail |
|---|---|
| **CloudTrail** | Captures management events (`WriteOnly`) for security groups and S3 |
| **EventBridge rule** | Filters to 11 specific API calls (`AuthorizeSecurityGroupIngress`, `DeleteBucketPublicAccessBlock`, etc.) |
| **SQS + DLQ** | Durable delivery; visibility timeout 300 s; dead-letter after 3 failures |
| **FastAPI worker** | Async task; polls SQS with long polling; uses CloudTrail `eventID` as `scan_id` for natural idempotency |
| **Actor attribution** | IAM ARN, source IP, event name, and timestamp extracted from every CloudTrail envelope |
| **CI-role suppression** | Events from the GitHub Actions deploy role are identified by ARN and silently dropped — your own `terraform apply` never raises a false alert |
| **OPA Rego rules** | Severity evaluated by policy: S3 public access unblocked → **critical**, extra SG ingress rules → **critical**, RDS made public → **high**, tag changes → **low** |
| **DynamoDB** | One row per drifted attribute; `scan_id#resource_id#attribute` key prevents collisions |
| **Demo mode** | `DEMO_MODE=1` swaps SQS → in-process queue, DynamoDB → SQLite, SNS → no-op. Worker and OPA rules are identical to production |

---

## Tech Stack

| Layer | Technology |
|---|---|
| **API / worker** | Python 3.13, FastAPI, Pydantic v2, boto3 |
| **Policy engine** | Open Policy Agent (Rego), Python fallback when binary absent |
| **Infrastructure** | Terraform (modular), AWS ECS Fargate, ALB, DynamoDB, S3, SNS, SQS, EventBridge, CloudTrail |
| **CI/CD** | GitHub Actions — OIDC auth (no static AWS keys), multi-arch Docker → GHCR |
| **Demo hosting** | Synology NAS, Cloudflare Tunnel → `drift.wongweijun.me` |
| **Frontend** | Vanilla HTML/JS, dark theme, served from FastAPI |
| **Testing** | pytest, pytest-asyncio (223 tests); `opa test` for Rego (13 tests) |

---

## Live Demo

**[drift.wongweijun.me](https://drift.wongweijun.me)**

The demo runs the real dashboard, worker, and OPA rules against simulated CloudTrail events — no AWS account connected. Each visitor gets a cookie-scoped sandbox (expires 30 min). Scenarios:

| Scenario | Severity | What it shows |
|---|---|---|
| Open SSH to 0.0.0.0/0 | **critical** | `AuthorizeSecurityGroupIngress` — ingress count 1 → 3 |
| S3 public access removed | **critical** | `DeleteBucketPublicAccessBlock` — `block_public_acls` True → False |
| Tag value changed | **low** | `CreateTags` — cosmetic change, expected noise |
| CI deploy role change | *suppressed* | Demonstrates ARN-based CI-role filtering |

---

## Detected Resource Types

| Resource | Attributes Monitored |
|---|---|
| **Security Groups** | `ingress_rule_count`, `egress_rule_count`, tags |
| **S3 Buckets** | `block_public_acls`, `block_public_policy`, versioning, tags |
| **EC2 Instances** | `instance_type`, AMI, subnet, key pair, state |
| **IAM Roles** | path, `max_session_duration`, tags |
| **RDS Instances** | instance class, engine version, `multi_az`, `publicly_accessible`, deletion protection |

---

## Severity Rules (OPA / Rego)

```rego
severity := "critical" {
    input.resource_type == "s3"
    input.attribute == "block_public_acls"
    input.actual == "False"
}

severity := "critical" {
    input.resource_type == "security_group"
    input.attribute == "ingress_rule_count"
    to_number(input.actual) > to_number(input.expected)
}

severity := "high" {
    input.resource_type == "rds"
    input.attribute == "publicly_accessible"
    input.actual == "True"
}
```

The Python policy engine calls the OPA binary via subprocess when available; falls back to a pure Python mirror of the same rules otherwise.

---

## API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/health` | GET | Health check |
| `/metrics` | GET | Prometheus metrics (HTTP RED + scan/drift) |
| `/api/v1/scan/trigger` | POST | Trigger a full drift scan (`dry_run` or background) |
| `/api/v1/drifts/events` | GET | List drift events (filter by `scan_id`, `limit`) |
| `/api/v1/drifts/scans` | GET | List scan summaries |
| `/api/v1/drifts/scans/{id}` | GET | Get single scan result |
| `/api/v1/demo/simulate` | POST | Inject a simulated CloudTrail event (demo mode only) |
| `/api/v1/demo/reset` | POST | Clear visitor session (demo mode only) |
| `/api/v1/demo/status` | GET | Returns `{"demo_mode": true/false, "scenarios": [...]}` |

Interactive docs at `/docs` (Swagger UI).

---

## Project Structure

```
driftwatch/
├── backend/
│   ├── app/
│   │   ├── api/                   # FastAPI routers
│   │   │   ├── drift.py           # GET /drifts/* — session-aware in demo mode
│   │   │   ├── scan.py            # POST /scan/trigger — blocked in demo mode
│   │   │   ├── demo.py            # Demo simulate/reset/status endpoints
│   │   │   └── health.py
│   │   ├── core/                  # Config (pydantic-settings), metrics, DB init
│   │   └── services/
│   │       ├── interfaces.py      # IStore, IQueue, INotifier protocols
│   │       ├── factory.py         # Dependency injection — returns real or demo impl
│   │       ├── scanner.py         # boto3 live AWS resource scanning (bulk + single)
│   │       ├── state_parser.py    # Terraform state JSON parser
│   │       ├── drift_engine.py    # Diff logic: expected vs actual
│   │       ├── worker.py          # SQS polling loop, event parser, scan_single
│   │       ├── policy_engine.py   # OPA subprocess wrapper + Python fallback
│   │       ├── store.py           # DynamoDB CRUD + DynamoDBStore class
│   │       ├── sqlite_store.py    # SQLite IStore for demo mode
│   │       ├── sqs_queue.py       # SQS IQueue (long polling)
│   │       ├── in_memory_queue.py # In-process IQueue for demo mode
│   │       ├── notifier.py        # SNS alert publisher + SNSNotifier class
│   │       └── no_op_notifier.py  # INotifier that discards alerts in demo mode
│   ├── models/
│   │   └── drift.py               # DriftEvent (with actor fields), ScanResult
│   ├── policies/
│   │   ├── drift.rego             # OPA severity rules
│   │   └── drift_test.rego        # 13 Rego unit tests
│   └── tests/                     # 223 pytest tests
│       ├── test_worker.py         # Event parsing, CI-role skip, process flow
│       ├── test_policy_engine.py  # OPA + Python fallback
│       ├── test_sqlite_store.py   # Session isolation, cleanup, persistence
│       ├── test_in_memory_queue.py
│       ├── test_demo.py           # Simulate/reset endpoints, rate limiting
│       └── ...
│
├── frontend/
│   └── index.html                 # SPA: architecture diagram, simulate controls, drift table
│
├── infrastructure/
│   ├── main.tf                    # Root module
│   ├── github_actions.tf          # OIDC provider, GitHub Actions role, DynamoDB table
│   └── modules/
│       ├── vpc/                   # VPC, public/private subnets, IGW
│       ├── ecs/                   # Fargate cluster, task def, ALB, IAM roles
│       ├── s3/                    # Terraform state bucket
│       ├── sns/                   # Drift alert topic + email subscription
│       └── events/                # CloudTrail trail, EventBridge rule, SQS + DLQ
│
├── .github/workflows/
│   ├── ci.yml                     # Lint → Test → OPA test → Docker build smoke test
│   ├── deploy.yml                 # Build → Push ECR → Deploy ECS → Health check
│   ├── docker.yml                 # Multi-arch (amd64 + arm64) → GHCR on main
│   └── drift-scan.yml             # Scheduled scan every 6 hours + manual trigger
│
├── docker-compose.nas.yml         # NAS deployment (non-root, read-only FS, Cloudflare Tunnel)
├── Dockerfile                     # Multi-stage, virtualenv, OPA binary, HEALTHCHECK
└── requirements.txt               # Production Python deps
```

---

## Running Tests

```bash
cd backend
pip install -r requirements-dev.txt
pytest tests/ -v --cov=app --cov=models

# Rego policy tests (requires OPA binary)
opa test policies/ -v
```

---

## Deployment

### Infrastructure

```bash
cd infrastructure
terraform init
terraform apply -var-file="terraform.tfvars"
```

Provisions: VPC, ECS Fargate, ALB, DynamoDB, S3, SNS, SQS, EventBridge rule, CloudTrail trail, GitHub Actions OIDC role.

### GitHub Actions Secrets / Variables

| Name | Type | Value |
|---|---|---|
| `AWS_ROLE_ARN` | Secret | IAM role ARN from `terraform output github_actions_role_arn` |
| `API_URL` | Variable | ALB base URL from `terraform output api_url` |

### NAS Demo Deployment

```bash
# Copy compose file
scp docker-compose.nas.yml user@nas:/volume1/docker/driftwatch/
# Create .env with tunnel token
echo "CLOUDFLARE_TUNNEL_TOKEN=<token>" > .env

# Start
sudo docker-compose -f docker-compose.nas.yml --env-file .env up -d
```

The NAS Task Scheduler runs `docker-compose pull && up -d` every 15 minutes — a push to `main` auto-updates the demo.

---

## CI/CD

| Workflow | Trigger | Jobs |
|---|---|---|
| `ci.yml` | Push / PR | Ruff lint → pytest (223 tests) → OPA test (13 rules) → Docker smoke test |
| `deploy.yml` | Push to `main` (backend files) | Build → ECR push → ECS deploy → health poll |
| `docker.yml` | Push to `main` | Multi-arch build (amd64 + arm64) → GHCR `latest` |
| `drift-scan.yml` | Cron every 6 h / manual | Full drift scan via `/api/v1/scan/trigger` |

All AWS access uses GitHub OIDC — no static credentials in repository secrets.

---

## Key Design Decisions

**Event-driven over polling** — a cron-based scan catches drift minutes later and can't tell you who caused it. The EventBridge → SQS → worker pipeline detects changes within seconds and captures the full CloudTrail actor context.

**Single-resource scanning** — the worker fetches only the changed resource by ID, not a full account scan. This keeps detection latency under one second and AWS API costs near zero.

**OPA for severity** — Rego rules are declarative, testable in isolation (`opa test`), and separated from application logic. The same policy runs in both production (OPA binary) and development (Python fallback).

**Swappable backends via protocols** — `IStore`, `IQueue`, and `INotifier` protocols let the demo substitute SQLite, an in-process queue, and a no-op notifier without touching the worker or OPA code. This is what makes the public demo possible without any AWS access.

**CloudTrail `eventID` as scan_id** — processing the same SQS message twice writes identical DynamoDB rows (put_item is a full overwrite for the same key). No separate dedup table needed.

---

## License

MIT — see [LICENSE](./LICENSE).
