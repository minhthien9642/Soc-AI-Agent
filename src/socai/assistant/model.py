from __future__ import annotations

import json
import re
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from socai.inference.client import ModelAdapter, ModelError, NoRedirect
from socai.storage.store import encode
from socai.triage.catalog import CATALOG
from socai.triage.prompts import PROMPT_VERSION


def validate_qa_answer(parsed, *, mode, allowed, primary_ids, trace_ids, trace_required):
    """Validate provenance; repair only unambiguous presentation duplication.

    Inline markers are the citation authority. The redundant citation_ids array
    is reconciled only after every supplied ID has passed the allowlist. No
    missing source, inline marker, primary evidence or trace is invented here.
    """
    if not isinstance(parsed, dict) or set(parsed) != {"answer", "citation_ids"}:
        raise ModelError("invalid_response", "Return exactly answer:string and citation_ids:array, no other fields")
    answer, references = parsed["answer"], parsed["citation_ids"]
    if not isinstance(answer, str) or not answer.strip() or len(answer) > 10000 or not isinstance(references, list) or len(references) > 8 or any(not isinstance(ref, str) for ref in references):
        raise ModelError("invalid_response", "Invalid answer or citation_ids value types/lengths")
    normalizations = []
    if set(references) - allowed:
        raise ModelError("invalid_citations", "Unknown declared source IDs; available: " + ",".join(sorted(allowed)))
    tool_names = {item["name"] for item in CATALOG}
    def tool_literal(match):
        token = match.group(1)
        if token.rsplit(".", 1)[-1] in tool_names:
            normalizations.append("tool_brackets_to_literal")
            return "`" + token + "`"
        return match.group(0)
    answer = re.sub(r"\[([A-Za-z_][A-Za-z0-9_.]*)\]", tool_literal, answer)
    def grouped_markers(match):
        ids = re.findall(r"S\d+", match.group(1))
        if set(ids) - allowed:
            raise ModelError("invalid_citations", "Unknown grouped source IDs; available: " + ",".join(sorted(allowed)))
        normalizations.append("grouped_inline_markers")
        return "".join("[" + source_id + "]" for source_id in ids)
    answer = re.sub(r"\[\s*(S\d+(?:\s*[,;]\s*S\d+)+)\s*\]", grouped_markers, answer)
    inline_order = list(dict.fromkeys(re.findall(r"\[(S\d+)\]", answer)))
    inline = set(inline_order)
    if inline - allowed:
        raise ModelError("invalid_citations", "Unknown inline source IDs; available: " + ",".join(sorted(allowed)))
    if mode == "history" and not inline:
        raise ModelError("invalid_citations", "Missing inline citations: cite supported claims with literal [S1], [S2], etc")
    if mode == "general" and (references or inline):
        raise ModelError("invalid_citations", "General mode requires no source markers or declared source IDs")
    if primary_ids and not (inline & primary_ids):
        raise ModelError("insufficient_primary_citations", "Missing primary evidence citation; primary IDs: " + ",".join(sorted(primary_ids)))
    if trace_required and trace_ids and not (inline & trace_ids):
        raise ModelError("insufficient_primary_citations", "Missing execution-trace citation; trace IDs: " + ",".join(sorted(trace_ids)))
    if inline != set(references):
        normalizations.append("citation_ids_rebuilt_from_valid_inline")
    return answer, inline_order, list(dict.fromkeys(normalizations))


class QAModel:
    """Separate QA transport; does not reuse the triage action/final schema."""
    def __init__(self, settings):
        self.settings = settings
        self.last_content = None  # Ephemeral diagnostic only; never persisted or returned by the API.
        self.last_metadata = None
        self.context_guard = ModelAdapter(settings, verify_context=True)

    @staticmethod
    def output_schema(messages):
        ids = []
        try:
            context = json.loads(messages[1]["content"])
            ids = [source["id"] for source in context.get("sources_untrusted", [])]
        except (ValueError, KeyError, IndexError, TypeError):
            pass
        return {"type": "object", "additionalProperties": False, "required": ["answer", "citation_ids"],
                "properties": {"answer": {"type": "string", "minLength": 1, "maxLength": 10000},
                               "citation_ids": {"type": "array", "maxItems": min(8, len(ids)),
                                   "items": {"type": "string", **({"enum": ids} if ids else {})}}}}

    def __call__(self, messages, *, timeout=None):
        settings = self.settings
        if settings.model_provider == "none" or not settings.model_name:
            raise ModelError("not_configured", "No model is configured")
        settings.validate()
        base = settings.model_base_url.rstrip("/")
        parsed = urlsplit(base)
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        limit = max(256, min(4096, getattr(settings, "qa_output_max_tokens", 1800)))
        self.last_metadata = None
        schema = self.output_schema(messages)
        if settings.model_provider == "ollama":
            endpoint = base + "/api/chat"
            payload = {"model": settings.model_name, "messages": messages, "format": schema, "stream": False,
                       "options": {"temperature": 0, "num_predict": limit, "num_ctx": settings.model_context_tokens}}
        else:
            endpoint = base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")
            payload = {"model": settings.model_name, "messages": messages, "response_format": {"type": "json_object"},
                       "stream": False, "temperature": 0, "max_tokens": limit}
            # Pinned llama.cpp supports its documented json_object + schema
            # dialect. Keep generic remote OpenAI-compatible providers unchanged.
            if parsed.hostname in {"localhost", "127.0.0.1", "::1"} and settings.model_name.startswith("soc-"):
                payload["response_format"]["schema"] = schema
            if settings.model_api_key:
                headers["Authorization"] = "Bearer " + settings.model_api_key
        handlers = [NoRedirect()]
        if parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
            handlers.append(ProxyHandler({}))
        request = Request(endpoint, data=encode(payload).encode(), headers=headers, method="POST")
        began = time.monotonic()
        call_timeout = min(settings.request_timeout, timeout) if timeout is not None else settings.request_timeout
        context_check = self.context_guard._context_check(messages, limit, headers, call_timeout)
        remaining = call_timeout - (time.monotonic() - began)
        if remaining <= 0:
            raise ModelError("deadline_exceeded", "No generation budget remains after template/token validation")
        self.last_metadata = {"context_check": context_check, "prompt_version": PROMPT_VERSION}
        try:
            with build_opener(*handlers).open(request, timeout=remaining) as response:
                raw = response.read(512 * 1024 + 1)
            if len(raw) > 512 * 1024:
                raise ModelError("invalid_response", "Model response is too large")
            body = json.loads(raw)
            if settings.model_provider == "ollama":
                text = body["message"]["content"]
                finish = body.get("done_reason")
                if body.get("done") is False:
                    raise ModelError("invalid_response", "Model response is incomplete")
                usage = {"input_tokens": body.get("prompt_eval_count"), "output_tokens": body.get("eval_count")}
            else:
                choice = body["choices"][0]
                text, finish = choice["message"]["content"], choice.get("finish_reason")
                usage = {"input_tokens": body.get("usage", {}).get("prompt_tokens"), "output_tokens": body.get("usage", {}).get("completion_tokens")}
            timings = body.get("timings")
            if isinstance(timings, dict):
                self.last_metadata["server_timings"] = {key: value for key, value in timings.items()
                    if key in {"prompt_n", "prompt_ms", "prompt_per_second", "predicted_n", "predicted_ms", "predicted_per_second"}
                    and isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0}
            self.last_metadata["finish_reason"] = finish
            if finish in {"length", "max_tokens"}:
                raise ModelError("truncated", "Model output reached its token limit")
            if not isinstance(text, str):
                raise ValueError("Non-text response")
            self.last_content = text[:16000]
            usage = {k: v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None for k, v in usage.items()}
            return text, usage
        except HTTPError as error:
            raise ModelError("busy" if error.code in {429, 503} else "http_error", "Model endpoint rejected the request") from None
        except (URLError, OSError, TimeoutError):
            raise ModelError("unavailable", "Model is unavailable or timed out") from None
        except (ValueError, TypeError, KeyError, IndexError, AttributeError):
            raise ModelError("invalid_response", "Model endpoint returned an invalid response") from None
