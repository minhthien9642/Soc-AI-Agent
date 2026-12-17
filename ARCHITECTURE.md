# SOC AI Agent Architecture and End-to-End Workflow

This document maps the current source code into a system model. It distinguishes the implemented main path from optional integrations and describes what each stage stores and displays. It is not a production deployment claim.

## System overview

![SOC AI Agent source-to-analyst flow](assets/architecture/soc-system-flow.svg)

SOC AI Agent is an analyst support and investigation layer behind a SIEM. OpenSearch Security Analytics performs rule based detection. The Python runtime accepts findings, keeps durable state, runs bounded LangGraph investigations, correlates alerts into cases, and serves the analyst interface. n8n handles webhook intake, optional external enrichment, waiting, routing, and notifications.

The application can only inspect telemetry already ingested into its database or a configured OpenSearch connector. It does not automatically collect every endpoint event, deploy detectors, provide high availability or SSO, or execute containment on hosts.

## End-to-end path: OpenSearch to n8n to LangGraph

| Step | Component and action | Output and state | Where an analyst or operator sees it |
| --- | --- | --- | --- |
| 1. Collect telemetry | Endpoint agents and other sources write records to OpenSearch indices. | Source documents, often using ECS, Winlogbeat, or Wazuh shaped fields. | OpenSearch. Source collection is outside this application. |
| 2. Detect | Configured OpenSearch Security Analytics detectors evaluate loaded rules, including Sigma rules, and create findings. | Detector and rule metadata, severity, matching document IDs. | OpenSearch Dashboards, Security Analytics. The findings poller does not create detectors or rules. |
| 3. Poll findings | `scripts/pull_security_analytics.py` reads detectors and findings. Its default rule level filter is `high` or more severe. `--dry-run` prints a preview without submitting. | Newly observed finding IDs in a local state file. | Connector logs. The SOC dashboard has no alert until submission is accepted. |
| 4. Restore rule context | The connector reads the exact matched documents. When a finding omits the document list, it fetches the listed IDs with `_mget`. It rechecks Sigma `logsource` against event IDs to avoid forwarding certain mismatched findings. | Matched source documents that pass the rule and event type checks. | Connector logs report filtered logsource mismatches. |
| 5. Map to an alert | `socai.ingest.security_analytics` maps fields such as host, user, IP, process, event time, severity, rule, and finding metadata into the intake envelope. | `{source_system, source_event_id, alert}`. The source ID is based on index, document ID, and rule ID. | `--dry-run` can preview a concise representation. |
| 6. Submit | By default, the poller POSTs to n8n `/webhook/soc-ai`. It can instead use `--direct` to submit to the Python API. | Stable event identity allows safe retries and duplicate suppression. | n8n execution and connector logs. |
| 7. Validate in n8n | `Validate Alert` checks the envelope, source system, nonempty alert, source event ID, and optional idempotency key. Invalid input receives an error response. | Validated envelope for the runtime. | n8n execution; the webhook response is returned to the sender. |
| 8. Persist and acknowledge | `Store Alert in SOC` calls `POST /api/alerts`. The API normalizes the event, extracts entities, assigns rule priority, deduplicates, attaches or creates a case, writes audit/trace events, and queues work in SQLite. | `run_id`, `alert_id`, `case_id`, priority, duplicate flag, and enrichment plan. HTTP 202 means accepted for processing, not that AI analysis has finished. | Overview, alert inbox, and case list after refresh. |
| 9. Enrich (optional) | When enabled, the runtime plans eligible IOC lookups. n8n can query AbuseIPDB for public IPs and VirusTotal for file hashes. Cached results may be reused. | Only requested results are accepted. They are stored as evidence/cache, then the held queue item is released. Reputation is context, not proof of compromise. | Alert evidence and execution history. |
| 10. Claim background work | A worker claims a queued run under a priority and lease. It renews the lease during work. The queue and run state are persisted in SQLite. | Run status changes from queued to running; events are appended as steps occur. | Alert inbox and Execution view. |
| 11. Investigate with LangGraph | The graph loads context, constructs a deterministic scope, asks the configured model for a schema constrained decision, checks policy for any requested tool, executes an approved read-only tool, saves its observation, and returns to the model or final validation. | Evidence records with IDs, source, timestamps, data quality, usability/errors, and trace parent/child IDs. | Alert detail and Execution view. |
| 12. Validate and report | The runtime validates the final response schema and cited evidence. Conclusive verdicts require usable event evidence; additional guards apply to benign conclusions. | AI verdict, summary, recommendations, limitations, and report. Outcomes can be completed, needs context/inconclusive, or failed. | Alert detail, report, and case summary. |
| 13. Resume n8n | The runtime calls the saved n8n resume URL when the run reaches a terminal status. The `Wait for AI Verdict` node resumes; its configured wait limit is three hours. | n8n chooses urgent, analyst queue, benign, or not assessed. Timeout and failure never become a benign route. | n8n execution; Telegram may be used when configured and due. |
| 14. Route and review | n8n records its route and notification receipt/error through the runtime API. An analyst separately records a human verdict and notes in the dashboard. | Playbook route, optional Telegram message ID, analyst verdict, and audit record. | Alert inbox, case workspace, and Audit view. |

### Important configuration behavior

The checked-in `.env.example` sets `SOC_OPENSEARCH_ENABLED=false`. The `run.ps1` launcher starts the Security Analytics poller only when this setting is enabled and OpenSearch is reachable. The documented full integration path therefore does not run in every default local session.

The `--direct` poller mode bypasses the n8n alert playbook. Other authenticated clients can also submit an alert using the API intake contract. n8n is the primary integrated workflow, not the only possible ingress path.

## n8n workflow responsibilities

### `SOC Alert Triage Playbook`

1. Accept a POST on `/webhook/soc-ai` using header authentication.
2. Validate the envelope and reject invalid input.
3. Call the runtime to persist the alert and verify the HTTP 202 acknowledgment.
4. End the enrichment branch for duplicate events.
5. For a new event, perform only the IOC lookups requested by the runtime plan: at most three IPs and two hashes. AbuseIPDB calls are spaced by one second; VirusTotal calls by fifteen seconds.
6. POST the results and n8n resume URL to `/api/runs/{run_id}/enrichment`. The runtime validates IOC correspondence, records evidence/cache, and releases the queued run.
7. Wait up to three hours for the runtime's terminal outcome callback.
8. Route outcomes:
   - **Urgent:** malicious, or P1/P2 and not assessed as benign.
   - **Benign:** benign verdict.
   - **Analyst queue:** analyst verification is still needed.
   - **Not assessed:** triage failed or did not return before the wait limit.
9. Send Telegram only when the runtime marks a notification due and notification settings are active.
10. Record routing, delivery receipt, or error through the runtime API. Workflow failures can reach `SOC Playbook Errors`.

### Supporting workflows

- **SOC Notify (Telegram):** validates and sends report text supplied by the runtime, including case report handoffs, using credentials held by n8n.
- **SOC Playbook Errors:** sends workflow and node failure details to Telegram when configured.

n8n owns the integration and orchestration steps above. It does not access SQLite directly, execute LangGraph, or author the evidence verdict.

## LangGraph alert investigation

The graph in `src/socai/triage/agent.py` is a bounded controller loop:

1. **Context:** load the alert and saved evidence; restore the persisted next step. If a model or tool call was interrupted, mark its outcome unknown and do not replay it automatically.
2. **Plan:** create a deterministic investigation scope and completion rule. The model chooses whether an available tool is useful; the controller defines the scope and limits.
3. **Decide:** call the configured model for either a tool request or a final JSON assessment.
4. **Policy:** for a tool request, validate the allowlisted tool, arguments, task scope, call budget, and duplicate-call signature. Denied calls become recorded observations.
5. **Execute:** dispatch to a named tool node. Tool results, errors, and provenance are saved as evidence.
6. **Loop:** return the observation to the model for another bounded decision.
7. **Validate:** check output schema and evidence references. Malicious/benign verdicts need usable local event evidence. Benign verdicts are additionally constrained by policy; a missing threat hit alone is not enough.
8. **Report:** persist the conclusion or a technical/inconclusive outcome, record limitations, and request analyst review.

The source tool catalog includes `get_related_events`, `get_event_timeline`, `query_siem_logs`, `get_finding_documents`, `get_process_chain`, `inspect_encoded_command`, `inspect_web_request`, `get_asset_authorization`, `retrieve_playbook`, `lookup_indicator`, and `lookup_security_reference`. Tools are omitted from the model contract when their connector, policy, or credentials are unavailable. They are read-only analysis tools; there is no general shell, arbitrary SQL, or arbitrary URL tool.

The base engine settings in `.env.example` are up to six decision rounds, five tool attempts, and a 300-second deadline. The regular alert triage workload overrides those values with a fast profile: one model decision round plus any configured TI decision budget, four tool attempts plus that TI budget, and a 60-second deadline. Case investigations use a separate profile of three decision rounds, three tool attempts, and a 180-second deadline. Prompt size, model context, output, and concurrency are also bounded. These are runtime limits, not model-quality measurements.

## Separate case investigation and assistant flows

### Case pipeline

Intake attaches alerts to cases using the configured correlation logic and available entities/time/evidence. After alert triage, the case pipeline updates case priority/SLA and may request a case investigation for a qualifying trigger, such as a high-priority or malicious result, if the case is open and the source version needs coverage. Analysts can also request a case investigation manually.

The case worker takes a versioned snapshot of case members when it claims the run. Snapshot limits and omitted/coalesced records are recorded. Case investigation uses a separate workload profile and tools are restricted to the captured case snapshot. It analyzes ingested alerts; it is not a full SIEM search. Case verdicts do not overwrite per-alert verdicts or reviews.

### Analyst assistant

`POST /api/assistant/chat` is a separate user-facing flow. Structured count/list/ranking questions may use scoped SQL; other questions use stored SOC data and hybrid retrieval with citations. The assistant is not a node in automated alert triage and cannot close a case or execute a response.

## What appears in the dashboard

| Dashboard area | What it presents |
| --- | --- |
| Overview | Counts for stored alerts, runs, open cases, review backlog, queue, priority, errors, SLA, and integration readiness. These operational counts do not measure AI accuracy. |
| Alert inbox | Alert identity, priority, AI status/verdict, review state, owner, filters, and age. |
| Alert detail | Normalized source fields, AI assessment, cited evidence, enrichment, run history, and role controlled review/reanalysis actions. |
| Case workspace | Case lifecycle, priority, SLA, owner, member alerts, comments, reports, and investigation requests. |
| Case evidence graph | Entities and relationships derived from observed alert fields. A shared entity is a lead, not proof of causation. |
| Execution | Pipeline and agent trace, actual tool invocations, redacted inputs/outputs, observations, evidence IDs, errors, timing, and saved replay. Replay does not call the model or tools again. |
| Analyst assistant | Scoped questions and answers with citations to saved records or references. |
| Responses and approvals | Proposals, approval state, handoff, and recorded verification where available. A proposal or approval is not proof that an external system acted. |
| Integrations and System | Model/OpenSearch/TI/n8n/Telegram readiness, workers, queue, database status, and runtime configuration. |
| Audit and Accounts | Actor, action, target, account and role administration, subject to permissions. |

The roles defined in `src/socai/auth/access.py` are `viewer`, `analyst`, `responder`, and `admin`. There is no role named `reviewer`; review permission is assigned to analyst, responder, and admin roles.

## Persistence and security boundaries

SQLite is the application source of state for alerts, runs, cases, snapshots, evidence, trace events, reviews, audit records, users/sessions, and integration work. Intake deduplicates by source event identity or payload hash. The OpenSearch Security Analytics connector uses `(index, document ID, rule ID)` as a stable source identity, so retries should reuse the same event identity.

Workers use atomic claims and leases. Application state is checkpointed before model/tool calls. n8n callback delivery is persisted and retried with backoff. Provider error details are sanitized before they enter investigation traces.

API access is role controlled. Secrets stay in `.env` and are not included in model prompts. Alert fields, logs, and command text are untrusted input. OpenSearch searches use configured indices, bounded time ranges and result limits. A negative search result means no matching record was found in that scope; it does not establish benign activity.

## Accurate claims for a thesis report

- OpenSearch Security Analytics and Sigma rules form the detection layer; LangGraph provides downstream investigation and triage.
- n8n coordinates intake, optional enrichment, waiting, routing, and notification; FastAPI and SQLite own application state and permissions.
- Alert triage, case investigation, and the analyst assistant are connected but distinct workflows.
- The OpenSearch findings poller can run periodically, but the sample environment disables it until configured.
- AI output is evidence linked and reviewable, but still requires human validation.
- Telegram is a notification channel. External response is a reviewed handoff; autonomous containment is not implemented in this runtime.
- Dashboard counts are operational telemetry. AI performance claims require a labeled evaluation set and a defined evaluation protocol.
- The current deployment model is local and single host; it does not claim HA, SSO, or complete enterprise telemetry coverage.
