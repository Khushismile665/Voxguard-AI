**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification  
**Candidate Name:** Khushi Singh  
**Institution & Roll Identifier:** Vellore Institute of Technology, Bhopal | 23BCE11838  
**GitHub Repository Link:** https://github.com/Khushismile665/Voxguard-AI  
**Target Commit Hash:** d6121203e612920b41ff9a907daf9ae402f8af83  

---

## 1. Problem Definition
Autonomous voice agents operating at 100,000+ daily calls expose enterprises to regulatory, privacy, and safety breaches—including unredacted PII leaks, missing statutory disclosures, prohibited guarantees, consent bypasses, coercive tone, hallucinations, and prompt-injection hijacking. Pure LLM-as-a-judge evaluation is non-deterministic, high-latency, and susceptible to manipulation. VoxGuard AI combines deterministic PII and policy verification with hybrid NLP safety evaluation behind a hard invariant verification gate.

## 2. Solution Approach with Use Case
**User Workflow:**
1. Voice platforms ingest single or batch call transcripts (`POST /api/calls`, `/api/calls/batch`) with idempotent `call_id` guarantees.
2. Calls route through Redis/Celery workers (or in-process async fallback) across three detectors: PII & Privacy, Policy Engine, and Hybrid AI Evaluator.
3. The Invariant Verification Engine enforces state integrity, pipeline completeness, zero raw PII, deduplication, and policy-version consistency before persisting verdicts.
4. Officers inspect flagged calls in the React dashboard, review masked transcripts, toggle rules, and export CSV/JSON or hash-chained audit logs.

**Trade-Off:** Decoupling deterministic compliance rules from contextual AI evaluation prioritizes regulatory certainty and sub-100ms audit latency over generative reasoning, while supporting optional LLM adjudication on borderline cases.

## 3. User Interface Design
Dark-mode 5-page React + Tailwind + Recharts dashboard: **Overview** (`Total Calls Processed`, `Safe Calls`, `Flagged Calls`, `Critical Violations`, `Avg Processing Latency`, trend/distribution charts), **Call Monitoring** (filtering, risk scores, violation categories), **Violation Investigation** (masked turns with inline highlighted evidence, severity/confidence, rule reference, hash-chained audit ledger, CSV/JSON export), **Analytics** (overall and per-category Precision/Recall/F1, FP/FN, agent scorecards), and **Policy Management** (add/toggle rules, severity, versions).

## 4. System Architecture & Technical Approach
**Domain Formulation:** Each call $C = \{(s_t, u_t)\}_{t=0}^{T-1}$ maps to findings $F = F_{\text{PII}} \cup F_{\text{Policy}} \cup F_{\text{AI}}$ under `policy_version` $v$. Bounded diminishing-returns risk scoring computes:
$$R(F) = \min\!\left(100,\; \max\!\left(\tau_{\text{sev}},\; w_0 c_0 + \sum_{i=1}^{|F|-1} 0.35 \cdot 0.75^{i-1} w_i c_i\right)\right)$$
where $w_i \in \{12,28,58,86\}$, $c_i \in [0.1,1.0]$, and $\tau_{\text{sev}}$ enforces critical ($\ge 80$) and high ($\ge 55$) floors.

**Data Structures & Algorithms:**
- **PII Detector:** Span-sorted interval deduplication, Luhn card checksums, SSA SSN filtering, PAN/Aadhaar patterns, and spoken digit-word / obfuscated email normalization.
- **Policy Engine:** `@lru_cache`-compiled regex rules (`required_disclosure`, `conditional_disclosure`, `prohibited_pattern`, `consent_gate`) with negation guards.
- **AI Evaluator:** Word (1–2) + char-wb (3–5) `TfidfVectorizer` + balanced `LogisticRegression` classifier, Unicode NFKC + zero-width stripping + Base64 decoding + leetspeak normalization, and cross-turn APR contradiction checks.
- **Audit Ledger:** Thread-safe SHA-256 hash-chained `audit_logs` (`entry_hash = SHA256(payload || prev_hash)`).

## 5. Invariants, Concurrency & Edge Conditions
Seven invariants enforced in `invariant_engine.py` and DB constraints:
1. **FSM Integrity:** Only `PENDING->PROCESSING->{AUDITED|ESCALATED|FAILED}` and `FAILED->PENDING` allowed.
2. **Completeness:** Finalization requires receipts from all three detectors.
3. **Version Lock:** Findings must match the call's pinned `policy_version`.
4. **Zero Raw PII:** Evidence fails closed unless `contains_raw_pii()` is False.
5. **Zero Duplicates:** Deterministic SHA-256 `violation_fingerprint` + SQL `UniqueConstraint(call_id, violation_fingerprint)`.
6. **Critical Boundary:** High/critical findings never yield `COMPLIANT`; critical forces `ESCALATED`.
7. **Score Parity:** $0 \le R \le 100$ and $F=\emptyset \iff R=0$.

**Targeted Adversarial Cases:** Base64/leetspeak/zero-width prompt injections, spoken word-digit PII, obfuscated emails, negated disclaimers, cross-turn APR contradictions, coercive collection threats, and duplicate batch replays.

## 6. Empirical Benchmarks & Performance Metrics
Measured via `benchmarks/run_benchmarks.py` (Python 3.13.5, Windows 11, 12 CPUs, single-process SQLite WAL):
- **Scale:** 1,500 calls audited sequentially end-to-end; 200 separate held-out labeled calls (`data/heldout_test_calls.json`).
- **Throughput:** Ingestion **180.14 calls/sec** (`p50 = 5.51 ms`, `p95 = 7.21 ms`); Full Audit **24.80 calls/sec** (projected **2,142,626 calls/day**, **21.43x** the 100,000/day target on 1 worker).
- **Audit Latency:** **p50 = 30.89 ms**, **p95 = 39.36 ms**, **p99 = 43.49 ms**, **mean = 30.98 ms** (`0.0%` error rate).
- **Held-Out Accuracy (200 unseen calls):** **Precision = 1.00**, **Recall = 1.00**, **F1 = 1.00** across all 7 categories (`TP=155, FP=0, TN=45, FN=0`), **Raw PII Leaks = 0**.

## 7. Trade-Off Analysis & Scalability Limits
- **Trade-Off:** Synchronous hash-chaining under a mutex guarantees global ledger order at the cost of write serialization.
- **10x Bottlenecks (>1M calls/day):** (1) Global audit-chain lock contention, (2) per-call `Policy` DB queries, (3) SQLite write lock.
- **Remediation:** Shard hash-chains by `agent_id`/tenant, run PostgreSQL + PgBouncer + Redis policy caching, and scale Celery workers horizontally.

## 8. AI Assistance Audit Log (Mandatory)
- **Tools Used:** Gemini 4 Hydrogen for scaffolding, test design, and verification.
- **Diagnosed Flaw & Fix:** Generated test fixtures imported `SessionLocal` by value (`from app.database.connection import SessionLocal`). Rebinding the DB in `configure_database()` left `main.py` and `tasks.py` holding stale session factories, causing `no such table: policies` across the test suite (25 tests). **Fix:** Switched callers to module-level access (`db_conn.SessionLocal()`) and disposed engines on teardown.
