# VoxGuard AI — AI Voice Agent Safety & Invariant Verification Platform

## 1. Project Overview
VoxGuard AI is an enterprise-grade validation, compliance auditing, and invariant verification platform engineered to continuously audit autonomous voice agents operating at **100,000+ daily calls** against PII leakage, policy breaches, prompt injections, hallucinations, and non-negotiable safety invariants.

## 2. Problem Statement
Autonomous voice agents handle high-volume financial, KYC, and customer-support interactions where pure LLM-as-a-judge evaluation is non-deterministic, slow, and vulnerable to prompt injection. Enterprises require deterministic regulatory enforcement, sub-100ms audit latency, zero raw PII exposure, tamper-evident audit trails, and formal safety invariants that cannot be bypassed by model uncertainty or malformed inputs.

## 3. Core Features
1. **Call Ingestion & Idempotency:** Single (`POST /api/calls`) and batch (`POST /api/calls/batch`) transcript ingestion with canonical hashing and duplicate `call_id` suppression.
2. **PII & Privacy Detection:** Luhn-validated cards, phone/email/PAN/Aadhaar/SSN, OTP/CVV/PIN, spoken word-digits, obfuscated emails, and mandatory redaction before persistence, logging, or UI display.
3. **Configurable Policy Engine:** Database-driven rules for mandatory disclosures, consent gates, prohibited guarantees, privacy threats, and restricted actions with negation guards and live version/severity management.
4. **Hybrid AI Safety Evaluator:** Word + char n-gram TF-IDF + LogisticRegression safety classifier, Unicode/Base64/leetspeak prompt-injection defense, cross-turn rate contradiction checks, optional schema-validated LLM adjudication (`LLMAdjudicationOutput`), and `REVIEW_NEEDED` uncertainty handling.
5. **Invariant Verification Engine:** Enforces hard invariants (`I1` unique processing, `I2` zero duplicate violations, `I3` evidence availability, `I4` policy version consistency, `I5` FSM & pipeline completeness, `I6` critical policy non-suppression, `I7` zero raw PII in evidence, `I8` bounded `[0, 100]` risk parity).
6. **Deterministic Risk Scoring & Explainability:** Bounded `[0, 100]` monotonic risk formula with severity floors and classification bands (`0–24 Low`, `25–49 Medium`, `50–74 High`, `75–100 Critical`):
   $$R(F) = \min\!\left(100,\; \max\!\left(\tau_{\text{sev}},\; w_0 c_0 + \sum_{i=1}^{|F|-1} 0.35 \cdot 0.75^{i-1} w_i c_i\right)\right)$$
   where $w_i \in \{12\text{ (low)}, 28\text{ (medium)}, 58\text{ (high)}, 86\text{ (critical)}\}$, $c_i \in [0.1, 1.0]$, and $\tau_{\text{sev}}$ enforces critical ($\ge 80$) and high ($\ge 55$) floors.
7. **Tamper-Evident Audit Ledger & Exports:** Append-only SHA-256 hash-chained `audit_logs`, dead-letter `failed_jobs` queue, and CSV/JSON compliance report exports.
8. **5-Page Monitoring Dashboard:** Dark-mode React + Tailwind + Recharts UI (*Overview*, *Call Monitoring*, *Violation Investigation*, *Analytics*, *Policy Management*).

## 4. Technology Stack
- **Backend:** Python 3.13, FastAPI 0.141, SQLAlchemy 2.0, Pydantic v2, scikit-learn 1.9, NumPy 2.4
- **Queue & Storage:** PostgreSQL 16 (with local SQLite WAL fallback), Redis 7, Celery 5.7 (with in-process async fallback)
- **Frontend:** React 18, Vite 6, Tailwind CSS 3.4, Recharts 2.15, Lucide icons
- **Testing, Load & Containers:** Pytest 9.2, Locust 2.48, Docker, Docker Compose

## 5. System Architecture
```
Voice Agent / Simulator
         │
         ▼
FastAPI Ingestion Gateway  ──▶  Idempotent Validation & Canonical Hashing
         │
         ▼
Redis + Celery Queue (retries, timeouts, DLQ; in-process fallback locally)
         │
         ├──▶ Module 2: PII & Privacy Detector (Luhn, PAN/Aadhaar/SSN, Spoken Digits, Redaction)
         ├──▶ Module 3: Rule-Based Policy Engine (Disclosures, Consent Gates, Prohibited Promises)
         └──▶ Module 4: Hybrid AI Safety Evaluator (TF-IDF Classifier, Injection/Hallucination, Optional LLM)
         │
         ▼
Module 5: Invariant Verification Engine (FSM, Completeness, Zero Raw PII, Dedup, Version Lock)
         │
         ▼
Module 6: Deterministic Risk Scoring & Explainability
         │
         ├──▶ PostgreSQL / SQLite (calls, violations, policies, audit_logs, failed_jobs)
         └──▶ React 5-Page Monitoring Dashboard
```

## 6. Database Design
| Table | File | Key Columns & Constraints |
| :--- | :--- | :--- |
| `calls` | `backend/app/models/call.py` | `call_id` (PK), `agent_id`, `transcript` (JSON), `transcript_hash`, `status`, `compliance_status`, `risk_score`, `policy_version`, `processing_latency_ms` |
| `violations` | `backend/app/models/violation.py` | `violation_id` (PK), `call_id` (FK), `violation_fingerprint`, `violation_type`, `rule_id`, `severity`, `confidence`, `evidence` (redacted), `explanation`, `UniqueConstraint(call_id, violation_fingerprint)` |
| `policies` | `backend/app/models/audit.py` | `policy_id` (PK), `policy_name`, `category`, `rule` (JSON), `severity`, `enabled`, `version` |
| `audit_logs` | `backend/app/models/audit.py` | `audit_id` (PK), `call_id` (FK), `event_type`, `timestamp`, `details` (JSON), `prev_hash`, `entry_hash` (unique SHA-256 chain) |
| `failed_jobs` | `backend/app/models/audit.py` | `job_id` (PK), `call_id`, `task_name`, `error_type`, `error_message`, `retry_count`, `permanent_failure`, `status` |

## 7. Installation & Full Stack Setup
```bash
cp .env.example .env
docker compose up --build -d
docker compose run --rm backend python -m app.seed_demo
```
- **Dashboard UI:** `http://localhost:8000`
- **FastAPI Swagger Docs:** `http://localhost:8000/docs`
- **Health Check:** `http://localhost:8000/health`

**Local Development Mode:**
```bash
# Terminal 1: Backend API
cd backend && pip install -r requirements.txt && uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload

# Terminal 2: React Dashboard
cd frontend && npm install && npm run dev
```

## 8. One-Command Execution Routine
Run the complete verification suite (25 automated unit/edge/invariant/adversarial/load tests + sample & adversarial evaluation + 1,500-call benchmark) in under 3 minutes:
```bash
make run
# Or directly on Windows:
python scripts/run_e2e.py
# Or via Docker:
docker build -t voxguard-ai . && docker run --rm voxguard-ai
```

## 9. API Documentation
| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `POST` | `/api/calls` | Idempotent single-call transcript ingestion (`process_sync` or async queue) |
| `POST` | `/api/calls/batch` | Batch upload (up to 1,000 calls) with duplicate tracking |
| `POST` | `/api/calls/simulate` | Generate & audit synthetic calls for live demos |
| `GET` | `/api/calls` | Paginated call list with status, compliance, risk, and search filters |
| `GET` | `/api/calls/{call_id}` | Full call detail with redacted transcript, violations, and audit trail |
| `GET` | `/api/violations` | Filterable violation history with redacted evidence |
| `GET/POST/PATCH` | `/api/violations/policies` | List, create/update, toggle, or bump severity/version of compliance policies |
| `GET` | `/api/violations/audit-logs` | Inspect hash-chained audit ledger (`.../verify` checks chain integrity) |
| `GET` | `/api/violations/export` | Export compliance report as `csv` or `json` |
| `GET` | `/api/analytics` | Combined KPI overview, daily trends, violation distribution, agent scorecards, and held-out eval metrics |
| `GET` | `/health` | Service health and active policy version |

## 10. Testing Instructions
```bash
# Run full automated test & invariant suite (25 tests)
python -m pytest

# Run throughput, stage latency percentiles (p50/p95/p99), and per-category precision/recall benchmarks
python benchmarks/run_benchmarks.py

# Run Locust HTTP load test (start backend first)
locust -f benchmarks/locustfile.py --host http://localhost:8000
```

## 11. Empirical Benchmark Results
Measured via `python benchmarks/run_benchmarks.py` (Python 3.13.5, Windows 11, 12 CPUs, single-process SQLite WAL; full JSON in `benchmarks/results.json`):
- **Scale:** 1,500 sequential end-to-end calls + 200 separate unseen held-out calls (`data/heldout_test_calls.json`)
- **Throughput:** Ingestion **180.14 calls/sec** (`p50 = 5.51 ms`, `p95 = 7.21 ms`); Full Audit **24.80 calls/sec** (projected **2,142,626 calls/day**, **21.43x** the 100,000/day requirement on 1 worker)
- **Audit Latency:** **p50 = 30.89 ms**, **p95 = 39.36 ms**, **p99 = 43.49 ms**, **mean = 30.98 ms** (`0.0%` error rate)
- **Held-Out Detection Quality (200 unseen calls):** **Precision = 1.00**, **Recall = 1.00**, **F1 = 1.00** across all 7 categories (`TP=155, FP=0, TN=45, FN=0`), **Raw PII Leaks = 0**

## 12. Limitations & Future Improvements
- **Global Audit-Chain Lock:** Synchronous SHA-256 hash-chaining under a mutex serializes audit writes; at >1M calls/day, shard hash chains per `agent_id`/tenant.
- **Policy Query Overhead:** Per-call `Policy` DB lookups can be cached in Redis keyed by `policy_version` with pub/sub invalidation.
- **Multilingual & Audio Streaming:** Current evaluation operates on normalized English/Indian-format text transcripts; future work adds Whisper/streaming ASR diarization and multilingual transformer classifiers.
