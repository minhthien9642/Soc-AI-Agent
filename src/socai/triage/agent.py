from __future__ import annotations

import json
import hashlib
import os
import re
import time
import uuid
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from socai.inference.client import ModelAdapter, ModelError
from socai.triage.prompts import investigator_prompt, PROMPT_VERSION, SUPPORTED_OUTCOMES
from socai.triage.catalog import model_tool_catalog
from socai.storage.store import VERDICTS, encode, utcnow, LeaseLost
from socai.triage.tools import CATALOG, ToolDenied, ToolRegistry


OUTCOMES = SUPPORTED_OUTCOMES
SYSTEM = investigator_prompt()


class InvestigationState(TypedDict, total=False):
    run_id: str
    runtime: dict
    decision: dict
    error: dict
    parent_step: str | None
    denied: bool
    final: dict


def _redact(value, secrets=()):
    sensitive = {"password", "passwd", "pwd", "secret", "clientsecret", "apikey", "accesstoken", "refreshtoken", "authorization", "cookie", "privatekey", "token"}
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
            hidden = normalized in sensitive or normalized.endswith(("apikey", "password", "secret", "accesstoken", "refreshtoken", "privatekey"))
            result[str(key)] = "[REDACTED]" if hidden else _redact(item, secrets)
        return result
    if isinstance(value, list):
        return [_redact(item, secrets) for item in value]
    if isinstance(value, str):
        for secret in secrets:
            if secret:
                value = value.replace(secret, "[REDACTED]")
        value = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", value)
        value = re.sub(r"(?i)\b(password|passwd|api[_-]?key|access[_-]?token|client[_-]?secret)\s*([=:])\s*([^\s,;\"']+)", r"\1\2[REDACTED]", value)
        return value
    return value


class AgentEngine:
    _messages_supports_shrink = False     # profiles override _messages and honour runtime["prompt_shrink"]

    def __init__(self, store, settings, model=None):
        self.store, self.settings = store, settings
        self.model = model or ModelAdapter(settings)
        self.injected_model = model is not None
        self._secrets = tuple({value for value in [getattr(settings, name, "") for name in ("api_key", "service_key", "audit_key", "model_api_key", "vt_api_key", "abuseipdb_api_key", "notify_webhook_key", "opensearch_password", "opensearch_api_key")] + [os.environ.get(name, "") for name in ("N8N_API_KEY", "TELEGRAM_BOT_TOKEN", "SOC_RUNTIME_API_KEY", "SOC_INGEST_API_KEY", "SOC_RUNTIME_SERVICE_KEY", "SOC_RUNTIME_AUDIT_KEY")] if isinstance(value, str) and len(value) >= 8})
        self.tools = ToolRegistry(store, settings)
        self.max_rounds = max(1, min(int(getattr(settings, "max_rounds", 6)), 12))
        self.max_tool_attempts = max(0, min(int(getattr(settings, "max_tool_attempts", 5)), 12))
        self.max_model_calls = 2 * self.max_rounds
        self.tool_nodes = {item["name"]: "tool_" + item["name"] for item in CATALOG}
        graph = StateGraph(InvestigationState)
        for name in ("context", "plan", "decide", "policy", "tool", "validate", "report"):
            graph.add_node(name, getattr(self, "_" + name))
        for tool_name, node in self.tool_nodes.items():
            graph.add_node(node, self._tool_handler(tool_name))
            graph.add_conditional_edges(node, lambda state: "report" if state.get("error") else "decide", ["report", "decide"])
        graph.add_edge(START, "context")
        graph.add_conditional_edges("context", lambda state: "report" if state.get("error") else state["runtime"].get("next_node", "plan"), ["plan", "report", "decide", "policy", "validate"])
        graph.add_edge("plan", "decide")
        graph.add_conditional_edges("decide", self._after_decide, ["policy", "validate", "report"])
        graph.add_conditional_edges("policy", lambda state: "report" if state.get("error") else "decide" if state.get("denied") else "tool", ["report", "decide", "tool"])
        graph.add_conditional_edges("tool", self._dispatch_target, [*self.tool_nodes.values(), "report", "decide"])
        graph.add_edge("validate", "report")
        graph.add_edge("report", END)
        self.graph = graph.compile()

    def process(self, run_id):
        record = self.store.get_run(run_id)
        if record is None:
            raise KeyError(run_id)
        if record["analysis_status"] in {"completed", "needs_context", "failed", "cancelled"}:
            return
        if record["analysis_status"] == "queued":
            self.store.update_run(run_id, analysis_status="running")
        try:
            self.graph.invoke({"run_id": run_id, "runtime": record.get("runtime") or {}}, config={"recursion_limit": self.max_rounds * 5 + 12})
        except Exception:
            # Do not put provider exceptions (which may contain URLs or credentials) in traces.
            current = self.store.get_run(run_id)
            if current and current["analysis_status"] != "cancelled":
                runtime = current.get("runtime") or {}
                self._report({"run_id": run_id, "runtime": runtime, "parent_step": runtime.get("last_step"), "error": {"code": "runtime_error", "message": "Investigation failed unexpectedly; inspect local service logs without exposing secrets"}})

    def _event(self, state, kind, node, status, data, step_id=None):
        return self.store.append_event(state["run_id"], kind, node, status, self._safe(data), step_id=step_id, parent_step_id=state.get("parent_step"))

    def _safe(self, value):
        """Best-effort redaction; arbitrary secrets in free-form logs need source-side filtering."""
        return _redact(value, self._secrets)

    def _guard(self, state):
        if check := getattr(self.store, "assert_lease", None):
            try:
                check(state["run_id"])
            except LeaseLost:
                return {"code": "lease_lost", "message": "Investigation ownership changed; this worker must not persist its result"}
        record = self.store.get_run(state["run_id"])
        if record is None or record["analysis_status"] == "cancelled":
            return {"code": "cancelled", "message": "Analysis was cancelled"}
        if time.time() >= state["runtime"].get("deadline", float("inf")):
            return {"code": "deadline_exceeded", "message": "The persisted investigation deadline was reached"}
        return None

    def _save_runtime(self, state, runtime):
        self.store.update_run(state["run_id"], runtime=self._safe(runtime))

    def _context(self, state):
        started = time.monotonic()
        run_id = state["run_id"]
        record = self.store.get_run(run_id)
        runtime = dict(record.get("runtime") or {})
        state = {**state, "parent_step": state.get("parent_step") or runtime.get("last_step")}
        runtime.setdefault("rounds", 0)
        runtime.setdefault("tool_attempts", 0)
        runtime.setdefault("model_calls", 0)
        runtime.setdefault("deadline", time.time() + max(1, float(getattr(self.settings, "run_deadline", 180))))
        runtime.setdefault("history", [])
        runtime.setdefault("next_node", "plan")
        runtime["checkpoint_version"] = 3
        # A reserved read-only call may have been interrupted after dispatch. Never silently
        # repeat it: re-enter the decision step with unchanged counters and an explicit note.
        interrupted = runtime.pop("in_flight", None)
        if interrupted or runtime["next_node"] == "tool" or runtime["next_node"] in self.tool_nodes.values():
            runtime["history"] = list(runtime["history"]) + [{"recovery": "A reserved external call was interrupted; its outcome is unknown. It was not replayed. Inspect saved evidence before explicitly requesting another call.",
                                                           "interrupted_call": interrupted or {"kind": "tool", "node": runtime["next_node"]}}]
            runtime.pop("pending_decision", None)
            runtime["next_node"] = "decide"
            if interrupted and interrupted.get("step_id"):
                self._event({**state, "parent_step": interrupted.get("parent_step_id")},
                            "tool.interrupted" if interrupted.get("kind") == "tool" else "llm.interrupted",
                            interrupted.get("node", "decide"), "interrupted", {"outcome": "unknown", "replayed": False,
                            "message": "Worker recovery found a reserved call without a committed completion; its budget remains consumed."}, interrupted["step_id"])
        if runtime["next_node"] not in {"plan", "decide", "policy", "validate", "report"}:
            runtime["next_node"] = "decide"
        self._save_runtime(state, runtime)
        step = "context_" + uuid.uuid4().hex
        error = self._guard({**state, "runtime": runtime})
        if error:
            self._event(state, "context.failed", "context", "cancelled" if error["code"] == "cancelled" else "failed", {"error_code": error["code"], "message": error["message"], "duration_ms": round((time.monotonic() - started) * 1000)}, step)
            runtime["last_step"] = step
            self._save_runtime(state, runtime)
            return {"runtime": runtime, "error": error, "parent_step": step}
        existing = self.store.get_evidence(run_id)
        fresh_context = not any(item.get("tool") == "source_alert" for item in existing)
        if fresh_context:
            source = record["normalized"]
            evidence = self.store.save_evidence(run_id, {"tool": "source_alert", "source_system": source["source_system"],
                "source_event_id": source["source_event_id"], "event_time": source.get("event_time"), "data_quality": "observed", "usable": True,
                "evidence_kind": "event_evidence", "evidence_type": "event", "is_event_evidence": True,
                "data": self._safe(source), "scope": "The source alert is observed telemetry, not independent verification of its detection label"})
            self._event(state, "evidence.saved", "context", "completed", {"evidence_id": evidence["evidence_id"], "source_system": evidence["source_system"]}, step)
        self._event(state, "context.completed", "context", "completed", {"entities": record["normalized"]["entities"], "priority": record["priority"], "recovered": bool(interrupted) or not fresh_context,
                    "resume_node": runtime["next_node"], "duration_ms": round((time.monotonic() - started) * 1000),
                    "budgets": {key: runtime[key] for key in ("rounds", "tool_attempts", "model_calls", "deadline")}}, step)
        runtime["last_step"] = step
        self._save_runtime(state, runtime)
        restored = {"runtime": runtime, "parent_step": step, "error": {}, "denied": False}
        if runtime.get("pending_decision"):
            restored["decision"] = runtime["pending_decision"]
        if runtime.get("verified_final"):
            restored["final"] = runtime["verified_final"]
        return restored

    def _plan(self, state):
        """Build an explicit deterministic scope; the model still chooses its tools."""
        if error := self._guard(state):
            return {"error": error}
        started = time.monotonic()
        record = self.store.get_run(state["run_id"])
        normalized = record["normalized"]
        title = normalized.get("title", "").lower()
        topic = "powershell" if any(word in title for word in ("powershell", "script", "process")) else "authentication" if any(word in title for word in ("logon", "login", "authentication", "password")) else "network" if any(word in title for word in ("network", "connection", "firewall", "dns")) else "triage"
        plan = {"method": "deterministic_controller_scope", "topic": topic,
                "objectives": ["Inspect the original telemetry and its collection limits.", "Correlate observed entities and event times.",
                               "Obtain relevant process, asset and authorization context.", "Separate event evidence, derived analysis, context, reputation and reference guidance.",
                               "Return a supported verdict or state precisely what remains unknown."],
                "available_tools": list(self.tool_nodes), "collection_scope": "Only ingested alerts and explicitly configured read-only connectors are accessible.",
                "completion_rule": "A final assessment must cite existing evidence; missing context and tool errors do not prove benign activity."}
        runtime = dict(state["runtime"])
        runtime["investigation_plan"] = plan
        runtime["next_node"] = "decide"
        step = "plan_" + uuid.uuid4().hex
        self._event(state, "plan.completed", "plan", "completed", {"plan": plan, "duration_ms": round((time.monotonic() - started) * 1000)}, step)
        runtime["last_step"] = step
        self._save_runtime(state, runtime)
        return {"runtime": runtime, "parent_step": step}

    def _messages(self, state, *, repair=None):
        record = self.store.get_run(state["run_id"])
        runtime = state["runtime"]
        evidence = self.store.get_evidence(state["run_id"])
        # Bound the complete serialized messages, not just each observation. IDs,
        # provenance and quality remain present even when observation bodies shrink.
        budget = max(8000, min(int(getattr(self.settings, "max_prompt_chars", 32000)), 128000))
        compact = [self._safe(item) for item in evidence]
        original_data = [encode(item.get("data", {})) for item in compact]
        untrusted = self._safe({"alert": record["normalized"], "evidence": compact, "history": runtime["history"][-6:],
                                "prompt_limitations": []})
        if repair:
            untrusted["format_repair"] = {"validation_error": repair, "rejected_response_untrusted": encode(self._safe(runtime.get("last_model_output")))[:3000]}
        # Share one collection, so reducing entries updates the prompt directly.
        compact = untrusted["evidence"]
        available_tools, unavailable_tools = model_tool_catalog(self.settings)
        control = {"prompt_version": PROMPT_VERSION, "unavailable_tools": unavailable_tools, "allowed_tools": [{key: item[key] for key in ("name", "description", "input_schema", "category", "evidence_kind") if key in item} for item in available_tools], "decision_round": runtime["rounds"], "max_rounds": self.max_rounds,
                   "tool_attempts_used": runtime["tool_attempts"], "max_tool_attempts": self.max_tool_attempts,
                   "max_model_calls": self.max_model_calls, "investigation_plan": runtime.get("investigation_plan"),
                   "FINAL_ONLY": runtime["rounds"] >= self.max_rounds or runtime["tool_attempts"] >= self.max_tool_attempts}

        def render():
            prompt = "CONTROLLER_CONFIGURATION\n" + encode(control) + "\nBEGIN_UNTRUSTED_DATA\n" + encode(untrusted) + "\nEND_UNTRUSTED_DATA"
            if repair:
                prompt += "\nFORMAT_REPAIR: previous response was rejected: " + repair + ". Return a valid object following the system schema."
            return [{"role": "system", "content": investigator_prompt(final_only=control["FINAL_ONLY"])}, {"role": "user", "content": prompt}]

        def fits():
            return len(encode(render())) <= budget

        if not fits():
            untrusted["alert"].pop("raw", None)
            untrusted["alert"]["entities"] = {key: [str(value)[:256] for value in values[:20]] for key, values in untrusted["alert"]["entities"].items()}
            event_time = untrusted["alert"].get("event_time")
            if not isinstance(event_time, (str, type(None))):
                untrusted["alert"]["event_time"] = None
            untrusted["prompt_limitations"].append("Original raw alert and oversized entities were compacted; complete records remain in SQLite.")
        while not fits() and len(untrusted["history"]) > 2:
            untrusted["history"].pop(0)
            if "Older decision history was omitted; all evidence identities remain available." not in untrusted["prompt_limitations"]:
                untrusted["prompt_limitations"].append("Older decision history was omitted; all evidence identities remain available.")
        for data_budget in (6000, 3000, 1500, 600, 200, 0):
            if fits():
                break
            for item, serialized in zip(compact, original_data):
                if len(serialized) > data_budget:
                    item["data"] = {"truncated_text": serialized[:data_budget], "truncated": True, "full_record_available_in_evidence_store": True}
        while not fits() and untrusted["history"]:
            untrusted["history"].pop(0)
        if not fits():
            # A very small budget must never silently discard evidence provenance.
            raise ModelError("prompt_budget_exceeded", "Evidence identities, provenance and tool contracts exceed the configured prompt budget; increase the budget or narrow the investigation")
        return render()

    @staticmethod
    def _parse_decision(raw):
        if isinstance(raw, str):
            if len(raw) > 100000:
                raise ValueError("Decision is too large")
            def reject_constant(value):
                raise ValueError("Non-finite JSON constants are not allowed")
            raw = json.loads(raw, parse_constant=reject_constant)
        if not isinstance(raw, dict):
            raise ValueError("Decision must be an object")
        # Also reject overflow such as 1e309 and injected dicts containing NaN/Infinity.
        encode(raw)
        if raw.get("action") == "tool":
            if set(raw) != {"action", "tool", "arguments", "reason"} or not isinstance(raw["tool"], str) or not 1 <= len(raw["tool"]) <= 128 or not isinstance(raw["arguments"], dict) or not isinstance(raw["reason"], str) or not raw["reason"].strip() or len(raw["reason"]) > 2000:
                raise ValueError("Invalid tool decision schema")
        elif raw.get("action") == "final":
            if set(raw) != {"action", "verdict", "summary", "evidence_refs", "attack_outcome", "recommendations"}:
                raise ValueError("Invalid final decision fields")
            if raw["verdict"] not in VERDICTS or raw["attack_outcome"] not in OUTCOMES:
                raise ValueError("Invalid verdict or attack_outcome")
            if not isinstance(raw["summary"], str) or not 8 <= len(raw["summary"].strip()) <= 12000:
                raise ValueError("summary must be meaningful text")
            refs, recommendations = raw["evidence_refs"], raw["recommendations"]
            if not isinstance(refs, list) or len(refs) > 100 or any(not isinstance(item, str) or not item for item in refs):
                raise ValueError("Invalid evidence_refs")
            if not isinstance(recommendations, list) or len(recommendations) > 20 or any(not isinstance(item, str) or not item.strip() or len(item) > 2000 for item in recommendations):
                raise ValueError("Invalid recommendations")
        else:
            raise ValueError("action must be tool or final")
        return raw

    def _decide(self, state):
        if state.get("error"):
            return {"error": state["error"]}
        error = self._guard(state)
        if error:
            return {"error": error}
        runtime = dict(state["runtime"])
        if runtime["rounds"] >= self.max_rounds or runtime["model_calls"] >= self.max_model_calls:
            return {"error": {"code": "budget_exhausted", "message": "Decision budget exhausted without a valid final assessment"}}
        runtime["rounds"] += 1
        repair = None
        parent = state.get("parent_step")
        for attempt in range(2):
            guard = self._guard({**state, "runtime": runtime})
            if guard:
                return {"runtime": runtime, "error": guard}
            if runtime["model_calls"] >= self.max_model_calls:
                break
            runtime["model_calls"] += 1
            runtime["next_node"] = "decide"
            step = "decide_" + uuid.uuid4().hex
            runtime["in_flight"] = {"kind": "model", "node": "decide", "step_id": step, "parent_step_id": parent, "started_at": utcnow()}
            self._save_runtime(state, runtime)  # Reserve a call before invoking a potentially slow provider.
            attempt_state = {**state, "parent_step": parent}
            self._event(attempt_state, "llm.started", "decide", "running", {"round": runtime["rounds"], "attempt": attempt + 1, "model_call": runtime["model_calls"], "model": getattr(self.settings, "model_name", ""), "provider": getattr(self.settings, "model_provider", "none"), "configured_context_tokens": getattr(self.settings, "model_context_tokens", None)}, step)
            runtime["last_step"] = step
            self._save_runtime(state, runtime)
            denial = None
            call_started = time.monotonic()
            try:
                for shrink in range(4):
                    messages = self._messages({**state, "runtime": runtime}, repair=repair)
                    prompt_text = encode(messages)
                    self._event(attempt_state, "llm.input", "decide", "running", {"prompt_sha256": hashlib.sha256(prompt_text.encode()).hexdigest(), "prompt_chars": len(prompt_text), "messages": messages if getattr(self.settings, "store_redacted_prompts", False) else None, "redacted_prompt_stored": getattr(self.settings, "store_redacted_prompts", False)}, step)
                    try:
                        if self.injected_model:
                            raw = self.model(messages)
                        else:
                            timeout = max(0.1, min(float(getattr(self.settings, "request_timeout", 45)), runtime["deadline"] - time.time()))
                            raw = self.model(messages, timeout=timeout)
                        break
                    except ModelError as exc:
                        # The server's tokenizer counted more tokens than the packing estimate (dense JSON, base64): pack
                        # tighter and try again. Nothing was generated, so no model call is spent.
                        if exc.code != "prompt_context_exceeded" or shrink == 3 or not self._messages_supports_shrink:
                            raise
                        runtime["prompt_shrink"] = round(runtime.get("prompt_shrink", 1.0) * 0.8, 3)
                snapshot = self._safe(raw[:100000] if isinstance(raw, str) else raw)
                try:
                    encode(snapshot)
                except (ValueError, TypeError):
                    # Preserve a textual diagnostic without allowing invalid JSON numbers
                    # into the durable runtime, report, API response or SSE events.
                    snapshot = {"invalid_response_text": repr(snapshot)[:100000]}
                runtime["last_model_output"] = snapshot
                self._save_runtime(state, runtime)
                if error := self._guard({**state, "runtime": runtime}):
                    runtime.pop("in_flight", None)
                    self._save_runtime(state, runtime)
                    self._event(attempt_state, "llm.failed", "decide", "cancelled" if error["code"] == "cancelled" else "failed", {"error_code": error["code"], "message": error["message"], "duration_ms": round((time.monotonic() - call_started) * 1000)}, step)
                    return {"runtime": runtime, "error": error, "parent_step": step}
                decision = self._parse_decision(raw)
                constraints = runtime.get("verdict_constraints", {})
                benign_blocked = (decision["action"] == "final" and decision["verdict"] == "benign"
                                  and (decision["attack_outcome"] not in {"unknown", "not_applicable"}
                                       or (constraints.get("allowed_verdicts") and "benign" not in constraints["allowed_verdicts"])))
                if benign_blocked and attempt == 1:
                    # The repaired answer still claims benign without verified legitimacy context.
                    # Keep the assessment for an analyst instead of discarding the whole run.
                    decision = dict(decision, verdict="inconclusive", attack_outcome="unknown")
                    runtime["verdict_adjustment"] = {"from": "benign", "to": "inconclusive",
                        "reason": "Model judged the activity benign, but no verified legitimacy context supports a benign verdict"}
                authorized = runtime.get("authorized_source")
                if authorized and decision["action"] == "final" and decision["verdict"] == "malicious":
                    # Registered source inside an approved change window: authorized testing is
                    # kept for analyst review (P3), never closed, never left in the urgent queue.
                    decision = dict(decision, verdict="inconclusive", attack_outcome="unknown")
                    runtime["verdict_adjustment"] = {"from": "malicious", "to": "inconclusive", "authorized_source": authorized,
                        "reason": "Source is a registered asset inside an approved change window (" + str(authorized.get("change_reference")) + ")"}
                keywords_only = runtime.get("web_keywords_only")
                if keywords_only and not authorized and decision["action"] == "final" and decision["verdict"] == "malicious":
                    # inspect_web_request: SQL words without quotes/comments/operators/column lists or traversal. Not an
                    # injection attempt by itself; kept for analyst review (P3), never closed.
                    decision = dict(decision, verdict="inconclusive", attack_outcome="unknown")
                    runtime["verdict_adjustment"] = {"from": "malicious", "to": "inconclusive", "web_request_analysis": keywords_only,
                        "reason": "URL analysis found SQL keywords without exploit syntax (keywords_without_exploit_syntax)"}
                if decision["action"] == "final":
                    if decision["verdict"] == "benign" and decision["attack_outcome"] not in {"unknown", "not_applicable"}:
                        raise ValueError("Benign activity is not an attack attempt or block; use attack_outcome unknown or not_applicable with a benign verdict")
                    primary_ids = runtime.get("primary_evidence_ids", [])
                    if primary_ids and decision["verdict"] in {"benign", "malicious"} and not set(decision["evidence_refs"]) & set(primary_ids):
                        raise ValueError("Cite at least one primary event evidence ID: " + ",".join(primary_ids[:8]) + "; derived/context evidence cannot stand alone")
                    if constraints.get("allowed_verdicts") and decision["verdict"] not in constraints["allowed_verdicts"]:
                        if decision["verdict"] == "benign":
                            raise ValueError("Benign lacks affirmative legitimate context. Missing approval never proves malicious. Use inconclusive unless observed behavior itself decisively establishes an attack; preserve facts and name the gap")
                        raise ValueError("No decisive behavioral evidence supports this verdict. A title, image or descriptive note is not a command/action. Use inconclusive and name the missing behavioral evidence")
                    if constraints.get("allowed_outcomes") and decision["attack_outcome"] not in constraints["allowed_outcomes"]:
                        raise ValueError("Outcome exceeds supplied evidence constraints; unresolved intent without an observed attempt/block uses unknown")
                from socai.triage.prompts import controller_context
                offered, _ = controller_context(messages)
                final_only = offered.get("FINAL_ONLY", False) or runtime["rounds"] >= self.max_rounds or runtime["tool_attempts"] >= self.max_tool_attempts
                if final_only and decision["action"] != "final":
                    # Policy denials count as an attempted tool call, including final-only requests.
                    if runtime["tool_attempts"] < self.max_tool_attempts:
                        runtime["tool_attempts"] += 1
                    denial = {"reason": "Final-only decision round; tool requests are not permitted", "tool": decision["tool"], "tool_attempts": runtime["tool_attempts"]}
                    raise ValueError("FINAL_ONLY requires a final assessment")
                # Tools outside this task's offer are denied (and audited) by the policy node.
                runtime["offered_tools"] = [item["name"] for item in offered["allowed_tools"]] if "allowed_tools" in offered else None
                history = list(runtime["history"])
                history.append({"decision": self._safe(decision), "step_id": step})
                runtime["history"] = history
                runtime.pop("in_flight", None)
                runtime["pending_decision"] = decision
                runtime["next_node"] = "policy" if decision["action"] == "tool" else "validate"
                runtime["last_step"] = step
                self._save_runtime(state, runtime)
                self._event(attempt_state, "llm.decision", "decide", "completed", {"round": runtime["rounds"], "decision": decision, "duration_ms": round((time.monotonic() - call_started) * 1000), "usage": getattr(self.model, "last_usage", None), "provider_metadata": getattr(self.model, "last_metadata", None), "model": getattr(self.settings, "model_name", "")}, step)
                return {"runtime": runtime, "decision": decision, "error": {}, "denied": False, "parent_step": step}
            except ModelError as exc:
                runtime.pop("in_flight", None)
                self._save_runtime(state, runtime)
                self._event(attempt_state, "llm.failed", "decide", "failed", {"error_code": exc.code, "message": str(exc), "duration_ms": round((time.monotonic() - call_started) * 1000)}, step)
                return {"runtime": runtime, "error": {"code": exc.code, "message": str(exc)}, "parent_step": step}
            except (ValueError, TypeError) as exc:
                runtime.pop("in_flight", None)
                repair = str(exc)[:200]
                self._event(attempt_state, "llm.invalid", "decide", "failed", {"error_code": "invalid_model_output", "reason": repair, "repair_available": attempt == 0, "duration_ms": round((time.monotonic() - call_started) * 1000), "usage": getattr(self.model, "last_usage", None), "provider_metadata": getattr(self.model, "last_metadata", None)}, step)
                parent = step
                if denial:
                    policy_step = "policy_" + uuid.uuid4().hex
                    self._event({**state, "parent_step": step}, "policy.denied", "policy", "denied", denial, policy_step)
                    parent = policy_step
                runtime["last_step"] = parent
                self._save_runtime(state, runtime)
            except Exception:
                runtime.pop("in_flight", None)
                self._save_runtime(state, runtime)
                self._event(attempt_state, "llm.failed", "decide", "failed", {"error_code": "model_unavailable", "duration_ms": round((time.monotonic() - call_started) * 1000)}, step)
                return {"runtime": runtime, "error": {"code": "model_unavailable", "message": "Model invocation failed"}, "parent_step": step}
        return {"runtime": runtime, "error": {"code": "invalid_model_output", "message": "Model did not produce a valid decision after one format repair"}, "parent_step": parent}

    @staticmethod
    def _after_decide(state):
        return "report" if state.get("error") else "policy" if state["decision"]["action"] == "tool" else "validate"

    def _policy(self, state):
        started = time.monotonic()
        if error := self._guard(state):
            return {"error": error}
        runtime = dict(state["runtime"])
        if runtime["tool_attempts"] >= self.max_tool_attempts:
            return {"error": {"code": "tool_budget_exhausted", "message": "Tool attempt budget was exhausted"}}
        runtime["tool_attempts"] += 1
        runtime["next_node"] = "tool"
        self._save_runtime(state, runtime)
        step = "policy_" + uuid.uuid4().hex
        name = state["decision"]["tool"]
        decision = dict(state["decision"])
        try:
            offered = runtime.get("offered_tools")
            if offered is not None and name not in offered:
                raise ToolDenied("Tool is not offered in the current task; return a supported final assessment")
            self.tools.authorize(state["run_id"], name, decision["arguments"])
            if canonicalize := getattr(self.tools, "canonical_arguments", None):
                decision["arguments"] = canonicalize(name, decision["arguments"])
            signature = hashlib.sha256(encode({"tool": name, "arguments": decision["arguments"]}).encode()).hexdigest()
            if signature in runtime.get("completed_tool_calls", {}):
                raise ToolDenied("An identical tool call already completed in this investigation; reuse its saved evidence instead of repeating it")
        except ToolDenied as exc:
            observation = self.store.save_evidence(state["run_id"], self._safe(self.tools.observation(name, data={"reason": str(exc)}, quality="denied", usable=False, source="policy", error_code="tool_denied")))
            runtime["history"] = list(runtime["history"]) + [{"observation": observation["evidence_id"], "tool": name, "data_quality": "denied", "error_code": "tool_denied"}]
            runtime["next_node"] = "decide"
            runtime["last_step"] = step
            self._save_runtime(state, runtime)
            self._event(state, "policy.denied", "policy", "denied", {"tool": name, "reason": str(exc), "tool_attempt": runtime["tool_attempts"], "observation": observation, "duration_ms": round((time.monotonic() - started) * 1000)}, step)
            return {"runtime": runtime, "parent_step": step, "denied": True}
        runtime["approved_call_signature"] = signature
        runtime["pending_decision"] = decision
        self._event(state, "policy.checked", "policy", "completed", {"tool": name, "tool_attempt": runtime["tool_attempts"], "allowed": True, "target_node": self.tool_nodes[name], "duration_ms": round((time.monotonic() - started) * 1000)}, step)
        runtime["last_step"] = step
        self._save_runtime(state, runtime)
        return {"runtime": runtime, "decision": decision, "parent_step": step, "denied": False}

    def _tool(self, state):
        """Actual graph dispatch step; provider work happens in a named tool node."""
        if error := self._guard(state):
            return {"error": error}
        started = time.monotonic()
        name = state["decision"].get("tool")
        if name not in self.tool_nodes:
            return {"error": {"code": "tool_dispatch_invalid", "message": "Approved tool is not registered in this graph"}}
        runtime = dict(state["runtime"])
        step = "dispatch_" + uuid.uuid4().hex
        runtime["next_node"] = self.tool_nodes[name]
        self._event(state, "tool.dispatched", "tool", "completed", {"tool": name, "target_node": self.tool_nodes[name], "duration_ms": round((time.monotonic() - started) * 1000)}, step)
        runtime["last_step"] = step
        self._save_runtime(state, runtime)
        return {"runtime": runtime, "parent_step": step}

    def _dispatch_target(self, state):
        if state.get("error"):
            return "report"
        return self.tool_nodes.get(state.get("decision", {}).get("tool"), "decide")

    def _tool_handler(self, tool_name):
        def execute(state):
            return self._execute_tool(state, tool_name)
        return execute

    def _execute_tool(self, state, tool_name):
        if error := self._guard(state):
            return {"error": error}
        runtime = dict(state["runtime"])
        decision = state["decision"]
        node = self.tool_nodes[tool_name]
        if decision.get("tool") != tool_name:
            return {"error": {"code": "tool_dispatch_invalid", "message": "Tool node does not match the persisted approved decision"}}
        signature = hashlib.sha256(encode({"tool": tool_name, "arguments": decision["arguments"]}).encode()).hexdigest()
        if signature != runtime.get("approved_call_signature"):
            return {"error": {"code": "tool_dispatch_invalid", "message": "Tool call was not authorized for these arguments"}}
        step = "tool_" + uuid.uuid4().hex
        started = time.monotonic()
        runtime["in_flight"] = {"kind": "tool", "node": node, "tool": tool_name, "step_id": step, "parent_step_id": state.get("parent_step"), "started_at": utcnow()}
        self._save_runtime(state, runtime)
        self._event(state, "tool.started", node, "running", {"tool": tool_name, "arguments": decision["arguments"]}, step)
        runtime["last_step"] = step
        self._save_runtime(state, runtime)
        try:
            observation = self.tools.execute(state["run_id"], tool_name, decision["arguments"], timeout=max(0.1, min(float(getattr(self.settings, "request_timeout", 45)), runtime["deadline"] - time.time())))
        except ToolDenied as exc:
            observation = self.tools.observation(decision["tool"], data={"reason": str(exc)}, quality="denied", usable=False, source="policy", error_code="tool_denied")
            self._event({**state, "parent_step": step}, "policy.denied", "policy", "denied", {"tool": decision["tool"], "reason": str(exc)}, "policy_" + uuid.uuid4().hex)
        except Exception:
            observation = self.tools.observation(decision["tool"], quality="unavailable", usable=False, error_code="tool_failed")
        runtime.pop("in_flight", None)
        observation = self.store.save_evidence(state["run_id"], self._safe(observation))
        history = list(runtime["history"])
        history.append({"observation": observation["evidence_id"], "tool": decision["tool"], "data_quality": observation["data_quality"], "error_code": observation.get("error_code")})
        runtime["history"] = history
        runtime["next_node"] = "decide"
        runtime["last_step"] = step
        runtime.pop("pending_decision", None)
        if not observation.get("error_code"):
            runtime["completed_tool_calls"] = {**runtime.get("completed_tool_calls", {}), signature: observation["evidence_id"]}
        self._save_runtime(state, runtime)
        self._event(state, "tool.finished", node, "denied" if observation["data_quality"] == "denied" else "failed" if observation.get("error_code") else "completed", {"tool": decision["tool"], "observation": observation, "duration_ms": round((time.monotonic() - started) * 1000)}, step)
        if error := self._guard({**state, "runtime": runtime}):
            return {"runtime": runtime, "parent_step": step, "error": error}
        return {"runtime": runtime, "parent_step": step, "error": {}}

    def _validate(self, state):
        started = time.monotonic()
        if error := self._guard(state):
            return {"error": error}
        decision = state["decision"]
        evidence = {item["evidence_id"]: item for item in self.store.get_evidence(state["run_id"])}
        references = decision["evidence_refs"]
        reason = None
        if len(references) != len(set(references)):
            reason = "Evidence references contain duplicate identities"
        elif any(ref not in evidence for ref in references):
            reason = "Conclusion references nonexistent evidence"
        else:
            cited = [evidence[ref] for ref in references]
            telemetry_tools = {"source_alert", "get_related_events", "get_process_chain", "get_event_timeline", "query_siem_logs", "get_finding_documents"}
            local_event = any(item.get("usable") and item.get("tool") in telemetry_tools
                              and item.get("evidence_type", "event") == "event"
                              and item.get("evidence_kind", "event_evidence") == "event_evidence"
                              and item.get("data_quality") in {"observed", "partial"} for item in cited)
            if decision["verdict"] in {"malicious", "benign"} and not local_event:
                reason = "A conclusive verdict requires usable local event evidence"
            elif decision["verdict"] == "benign" and decision["attack_outcome"] not in {"not_applicable", "unknown"}:
                reason = "Benign verdict contradicts an attack outcome"
            elif decision["attack_outcome"] == "confirmed_compromise":
                # Source payload flags are untrusted. A trusted analyst/confirmation connector
                # is not yet implemented, so this MVP cannot emit this stronger outcome.
                reason = "Confirmed compromise is unavailable until a trusted confirmation record or connector is implemented; source alert flags cannot authorize it"
        step = "validate_" + uuid.uuid4().hex
        self._event(state, "validation.completed", "validate", "failed" if reason else "completed", {"valid": reason is None, "reason": reason, "evidence_refs": references, "duration_ms": round((time.monotonic() - started) * 1000),
                    "limitation": "Schema and provenance validation do not establish semantic truth; analyst review is required"}, step)
        if reason:
            return {"error": {"code": "evidence_validation_failed", "message": reason}, "parent_step": step}
        runtime = dict(state["runtime"])
        runtime["verified_final"] = dict(decision)
        runtime["next_node"] = "report"
        runtime["last_step"] = step
        self._save_runtime(state, runtime)
        return {"final": dict(decision), "runtime": runtime, "parent_step": step}

    def _report(self, state):
        started = time.monotonic()
        run_id = state["run_id"]
        record = self.store.get_run(run_id)
        if record is None or record["analysis_status"] == "cancelled":
            return {}
        final, error = self._safe(state.get("final")), self._safe(state.get("error"))
        if error and error.get("code") == "lease_lost":
            return {}
        if not final and not error:
            error = {"code": "assessment_missing", "message": "No verified final assessment is available; analyst investigation is required"}
        if error and error.get("code") == "cancelled":
            self.store.cancel_run(run_id)
            return {}
        status = "failed" if error else "needs_context" if final and final["verdict"] == "inconclusive" else "completed"
        verdict = final["verdict"] if final and not error else None
        evidence = self.store.get_evidence(run_id)
        limitations = ["Only ingested alerts and explicitly configured connectors were searched; this is not complete endpoint or SIEM coverage.",
                       "Schema and provenance checks do not establish semantic truth; an analyst must review the assessment."]
        if not record["normalized"].get("event_time"):
            limitations.append("The original alert has no usable source event timestamp.")
        missing = [{"tool": item.get("tool"), "quality": item.get("data_quality"), "error_code": item.get("error_code"),
                    "evidence_id": item["evidence_id"]} for item in evidence if item.get("error_code") or item.get("data_quality") in {"missing", "unavailable", "no_match", "denied"}]
        if missing:
            limitations.append("One or more evidence sources were missing, denied, unavailable or returned no match; these outcomes do not establish benign activity.")
        if adjustment := state.get("runtime", {}).get("verdict_adjustment"):
            limitations.append(("The model assessed this activity as benign; without verified legitimacy context (approved change matching the exact command) the verdict was recorded as inconclusive for analyst review."
                                if adjustment.get("from") == "benign" else
                                "The model assessed this activity as malicious; its source is a registered asset inside an approved change window, so the verdict was recorded as inconclusive for analyst review. A compromised authorized source would look the same."))
        mitre = record["normalized"].get("raw", {}).get("rule", {})
        mitre = mitre.get("mitre", {}) if isinstance(mitre, dict) else {}
        mitre_ids = mitre.get("id", []) if isinstance(mitre, dict) else []
        if isinstance(mitre_ids, str):
            mitre_ids = [mitre_ids]
        source_mappings = [{"technique_id": value, "source": "source_detection", "independently_verified": False} for value in mitre_ids[:50] if isinstance(value, str) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", value)] if isinstance(mitre_ids, list) else []
        result = {"run_id": run_id, "alert_id": record["alert_id"], "case_id": record["case_id"], "revision": record["revision"],
                  "analysis_status": status, "ai_verdict": verdict, "priority": record["priority"],
                  "error_code": error.get("code") if error else None, "error_message": error.get("message") if error else None,
                  "assessment": final if final and not error else None, "model_output": self._safe(state.get("runtime", {}).get("last_model_output", state.get("decision"))),
                  "budgets": {key: state.get("runtime", {}).get(key, 0) for key in ("rounds", "model_calls", "tool_attempts", "deadline")},
                  "evidence_refs": final.get("evidence_refs", []) if final and not error else [], "generated_at": utcnow(),
                  "investigation_plan": state.get("runtime", {}).get("investigation_plan"), "limitations": limitations, "missing_context": missing,
                  "source_attack_mappings": source_mappings, "controller": {"framework": "langgraph", "checkpointing": "application_managed_sqlite", "graph_version": "soc-v3"},
                  "review_required": True, "response_actions_executed": False}
        result.update(self._report_metadata(state, record))
        if adjustment:
            result["verdict_adjustment"] = adjustment
        if result.get("scope", record.get("scope", "alert")) == "alert":
            from socai.triage.priority import asset_criticality, triage_priority
            result["ai_priority"] = triage_priority(verdict, (final or {}).get("attack_outcome") if not error else None,
                                                    record["priority"], criticality=asset_criticality(evidence))
        if result.get("scope") == "case":
            coverage = result.get("snapshot_coverage") or {}
            limitations.append("Case snapshot version " + str(result.get("case_version")) + ": selected " +
                               str(coverage.get("selected_alerts", "unknown")) + " of " + str(coverage.get("total_alerts", "unknown")) +
                               " alerts; membership is frozen and later evidence is not silently included.")
        summary = final["summary"] if final and not error else error.get("message", "No assessment") if error else "No assessment"
        title = "# SOC case investigation" if result.get("scope") == "case" else "# SOC alert triage" if result.get("workload") == "alert_triage" else "# SOC alert analysis"
        lines = [title, "", f"Run: {run_id}", f"Case: {result['case_id']}", f"Status: {status}", f"Priority: {record['priority']}",
                 f"AI verdict: {verdict or 'not available'}", "", "## Assessment", "", summary, "", "## Evidence", ""]
        for item in evidence:
            lines.append(f"- {item['evidence_id']}: {item.get('tool')} | source={item.get('source_system')} | quality={item.get('data_quality')} | error={item.get('error_code') or 'none'}")
        lines.extend(["", "## Collection limits", ""] + ["- " + item for item in limitations])
        if missing:
            lines.extend(["", "## Missing context", ""] + [f"- {item['tool']}: {item['quality']} ({item['error_code'] or 'no additional matching records'})" for item in missing])
        if source_mappings:
            lines.extend(["", "## Source detection ATT&CK mappings", "", "These mappings came from the detection source and do not independently verify technique execution."] + ["- " + item["technique_id"] for item in source_mappings])
        lines.extend(["", "## Analyst review", "", "Review is required. AI output is preserved separately from the analyst verdict."])
        if final and not error:
            lines.extend(["", "## Recommended next steps", ""] + ["- " + item for item in final["recommendations"]])
        result["report_markdown"] = "\n".join(lines)
        result["report_generation_duration_ms"] = round((time.monotonic() - started) * 1000)
        step = "report_" + uuid.uuid4().hex
        self.store.finalize_run(run_id, result, step, state.get("parent_step"))
        return {}

    def _report_metadata(self, state, record):
        """Profile-specific scope metadata, committed with the terminal report."""
        return {}
