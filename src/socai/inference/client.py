from __future__ import annotations

import json
import math
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from socai.triage.prompts import decision_schema, PROMPT_VERSION


# One schema factory is shared by prompt construction and both transports.
DECISION_SCHEMA = decision_schema()



class ModelError(RuntimeError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class ModelAdapter:
    def __init__(self, settings, *, verify_context=False):
        self.settings = settings
        self.last_usage = None
        self.last_metadata = None
        self.verify_context = verify_context
        self._token_counter_supported = None

    def _context_check(self, messages, output_tokens, headers, timeout):
        """Use local server tokenization when available; this never generates text."""
        parsed = urlsplit(self.settings.model_base_url)
        if not self.verify_context or self.settings.model_provider != "openai_compatible" or parsed.hostname.lower() not in {"localhost", "127.0.0.1", "::1"}:
            return {"status": "not_requested"}
        if self._token_counter_supported is False:
            return {"status": "unavailable", "reason": "metadata_endpoints_not_supported", "server_is_authoritative": True}
        base = self.settings.model_base_url.rstrip("/")
        if base.endswith("/v1"):
            base = base[:-3]
        def metadata(path, payload):
            request = Request(base + path, data=json.dumps(payload).encode(), headers=headers, method="POST")
            with build_opener(NoRedirect()).open(request, timeout=max(.1, min(timeout, 3))) as response:
                body = response.read(4*1024*1024+1)
            if len(body)>4*1024*1024:
                raise ValueError("Token metadata exceeded bounded response size")
            return json.loads(body)
        try:
            rendered = metadata("/apply-template", {"messages": messages, "add_generation_prompt": True})
            prompt = rendered.get("prompt")
            if not isinstance(prompt, str):
                raise ValueError("Server did not return a rendered prompt")
            encoded = metadata("/tokenize", {"content": prompt, "add_special": False})
            tokens = encoded.get("tokens")
            if not isinstance(tokens, list):
                raise ValueError("Server did not return token IDs")
            self._token_counter_supported = True
            context = int(getattr(self.settings, "model_context_tokens", 8192))
            check = {"status": "counted_local_template", "prompt_tokens": len(tokens),
                     "output_reserved_tokens": output_tokens, "configured_context_tokens": context,
                     "special_token_margin": 32,
                     "tokenizer": "same_local_model_server"}
            if len(tokens)+output_tokens+32>context:
                self.last_metadata = {"context_check": check}
                raise ModelError("prompt_context_exceeded", "Prompt plus reserved output exceeds configured model context; narrow case sources or increase verified server context")
            return check
        except ModelError:
            raise
        except HTTPError as error:
            if error.code in {404, 405, 501}:
                self._token_counter_supported = False
            return {"status": "unavailable", "reason": "metadata_http_"+str(error.code), "server_is_authoritative": True}
        except (URLError, OSError, ValueError, TypeError, AttributeError):
            return {"status": "unavailable", "reason": "metadata_unavailable", "server_is_authoritative": True}

    def __call__(self, messages, *, timeout=None):
        began = time.monotonic()
        self.last_usage = None
        self.last_metadata = None
        provider = getattr(self.settings, "model_provider", "none")
        name = getattr(self.settings, "model_name", "")
        if provider == "none" or not name:
            raise ModelError("model_not_configured", "Configure a model provider and model name before inference")
        base = getattr(self.settings, "model_base_url", "http://127.0.0.1:11434").rstrip("/")
        parsed = urlsplit(base)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ModelError("model_configuration_invalid", "Invalid configured model endpoint")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        output_tokens = max(256, min(int(getattr(self.settings, "output_max_tokens", 1800)), 8192))
        if provider == "ollama":
            endpoint = base + "/api/chat"
            payload = {"model": name, "messages": messages, "format": decision_schema(messages), "stream": False,
                       "options": {"temperature": 0, "num_predict": output_tokens,
                                   "num_ctx": max(2048, min(int(getattr(self.settings, "model_context_tokens", 8192)), 131072))}}
        elif provider == "openai_compatible":
            endpoint = base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")
            payload = {"model": name, "messages": messages, "temperature": 0, "max_tokens": output_tokens,
                       "response_format": {"type": "json_object"}, "stream": False}
            # Every local llama.cpp alias of this project ("soc-*": gemma, qwen, tini, fine-tuned soc-tuned...) gets the schema grammar.
            if parsed.hostname in {"localhost", "127.0.0.1", "::1"} and name.startswith("soc-"):
                payload["response_format"]["schema"] = decision_schema(messages)
            key = getattr(self.settings, "model_api_key", "")
            if key:
                headers["Authorization"] = "Bearer " + key
        else:
            raise ModelError("model_configuration_invalid", "Unsupported model provider")
        request = Request(endpoint, data=json.dumps(payload).encode(), headers=headers, method="POST")
        call_timeout = timeout or getattr(self.settings, "request_timeout", 45)
        context_check = self._context_check(messages, output_tokens, headers, call_timeout)
        remaining = call_timeout-(time.monotonic()-began)
        if remaining <= 0:
            raise ModelError("deadline_exceeded", "No request budget remains after context validation")
        try:
            with build_opener(NoRedirect()).open(request, timeout=remaining) as response:
                body = response.read(4 * 1024 * 1024 + 1)
            if len(body) > 4 * 1024 * 1024:
                raise ModelError("model_response_invalid", "Model response exceeded the allowed size")
            def reject_constant(_):
                raise ValueError("Non-finite provider JSON value")
            document = json.loads(body, parse_constant=reject_constant)
            if provider == "ollama":
                if document.get("done") is False:
                    raise ModelError("model_response_invalid", "Configured model endpoint returned an incomplete response")
                content = document["message"]["content"]
                finish_reason = document.get("done_reason")
                self.last_usage = {"input_tokens": document.get("prompt_eval_count"), "output_tokens": document.get("eval_count")}
                self.last_metadata = {"finish_reason": finish_reason, **{key + "_ms": round(value / 1000000) for key in ("total_duration", "load_duration", "prompt_eval_duration", "eval_duration") if isinstance(value := document.get(key), int) and not isinstance(value, bool) and value >= 0}}
            else:
                choice = document["choices"][0]
                if choice["message"].get("refusal"):
                    raise ModelError("model_refused", "Configured model refused this request")
                content = choice["message"]["content"]
                finish_reason = choice.get("finish_reason")
                self.last_metadata = {"finish_reason": finish_reason, "context_check": context_check, "prompt_version": PROMPT_VERSION, "schema_constrained": "schema" in payload.get("response_format", {})}
                timings = document.get("timings")
                if isinstance(timings, dict):
                    allowed_timings = ("prompt_n", "prompt_ms", "prompt_per_second", "predicted_n", "predicted_ms", "predicted_per_second")
                    self.last_metadata["server_timings"] = {field: value for field in allowed_timings
                        if isinstance(value := timings.get(field), (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0}
                usage = document.get("usage") or {}
                self.last_usage = {"input_tokens": usage.get("prompt_tokens"), "output_tokens": usage.get("completion_tokens")}
            if finish_reason in {"length", "max_tokens"}:
                raise ModelError("model_output_truncated", "Model response reached its output token limit; no assessment was accepted")
            if finish_reason == "content_filter":
                raise ModelError("model_refused", "Configured model filtered this request")
            if not isinstance(content, str):
                raise TypeError("content is not text")
            self.last_usage = {key: value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None for key, value in (self.last_usage or {}).items()}
            return content
        except HTTPError as exc:
            raise ModelError("model_http_error", f"Configured model endpoint returned HTTP {exc.code}") from None
        except (URLError, OSError, TimeoutError):
            raise ModelError("model_unavailable", "Configured model endpoint is unavailable or timed out") from None
        except (ValueError, KeyError, TypeError, IndexError, AttributeError):
            raise ModelError("model_response_invalid", "Configured model endpoint returned an invalid response") from None


def probe_model(settings):
    """Read server metadata without inference, model loading or model downloads."""
    if settings.model_provider == "none" or not settings.model_name:
        return {"status": "not_configured", "reachable": False, "model_available": False}
    settings.validate()
    base = settings.model_base_url.rstrip("/")
    endpoint = base + "/api/tags" if settings.model_provider == "ollama" else base + ("/models" if base.endswith("/v1") else "/v1/models")
    headers = {"Accept": "application/json"}
    if settings.model_provider == "openai_compatible" and settings.model_api_key:
        headers["Authorization"] = "Bearer " + settings.model_api_key
    try:
        with build_opener(NoRedirect()).open(Request(endpoint, headers=headers), timeout=min(5, settings.request_timeout)) as response:
            body = response.read(2 * 1024 * 1024 + 1)
        if len(body) > 2 * 1024 * 1024:
            raise ValueError("response too large")
        document = json.loads(body)
        rows = document.get("models", []) if settings.model_provider == "ollama" else document.get("data", [])
        names = {str(item.get("name") or item.get("id") or "") for item in rows if isinstance(item, dict)}
        available = settings.model_name in names or settings.model_name + ":latest" in names
        return {"status": "available" if available else "model_not_found", "reachable": True, "model_available": available, "model": settings.model_name, "inference_tested": False}
    except (HTTPError, URLError, OSError, ValueError, TypeError, AttributeError):
        return {"status": "unavailable", "reachable": False, "model_available": False, "inference_tested": False}
