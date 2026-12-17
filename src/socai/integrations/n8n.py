from __future__ import annotations

import json
import uuid
from urllib.parse import urlsplit

PLAYBOOK_NAME = "SOC Alert Triage Playbook"
NOTIFY_NAME = "SOC Notify (Telegram)"
ERRORS_NAME = "SOC Playbook Errors"
WORKFLOW_REVISION = "soc-playbook-v7"
VERDICT_WAIT_HOURS = 3
LEGACY_WORKFLOW_NAMES = {"SOC AI - Unified SOC Operations", "SOC AI - Alert Intake", "SOC AI - Case Status",
                         "SOC AI - Analyst Review", "SOC AI - Case Operations"}
ROUTES = ("urgent", "analyst_queue", "benign", "not_assessed")
UUID_RE = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"

VALIDATE_ALERT_JS = r"""
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const reject = message => ({valid: false, http_status: 400, response_body: {error: 'invalid_alert', message}});
let body = $json.body;
if (object(body) && body.operation === 'ingest' && object(body.payload)) body = body.payload;
if (!object(body)) return reject('JSON body must be an object.');
if (typeof body.source_system !== 'string' || !/^[A-Za-z0-9_.:-]{1,100}$/.test(body.source_system)) return reject('source_system is required.');
if (!object(body.alert) || !Object.keys(body.alert).length) return reject('alert must be a non-empty object.');
if (body.source_event_id !== undefined && (typeof body.source_event_id !== 'string' || !body.source_event_id.trim() || body.source_event_id.length > 256)) return reject('Invalid source_event_id.');
const key = ($json.headers || {})['idempotency-key'];
if (key !== undefined && (typeof key !== 'string' || !key.trim() || key.length > 200 || /[\x00-\x1f\x7f]/.test(key))) return reject('Invalid Idempotency-Key.');
const envelope = {source_system: body.source_system, alert: body.alert};
if (body.source_event_id !== undefined) envelope.source_event_id = body.source_event_id;
return {valid: true, envelope, idempotency_key: key || null};
""".strip()

CHECK_INTAKE_JS = r"""
const status = Number($json.statusCode), b = $json.body, uuid = /UUID_RE/i;
if (!Number.isInteger(status)) return {accepted: false, http_status: 502, response_body: {error: 'runtime_unavailable', message: 'SOC runtime could not be reached; retry the same alert.'}};
if (status < 200 || status >= 300) return {accepted: false, http_status: status >= 500 ? 502 : status, response_body: (b && typeof b === 'object') ? b : {error: 'runtime_rejected'}};
const valid = status === 202 && b && ['run_id', 'alert_id', 'case_id'].every(k => typeof b[k] === 'string' && uuid.test(b[k]))
  && typeof b.duplicate === 'boolean' && ['p1', 'p2', 'p3', 'p4'].includes(b.priority)
  && b.enrichment && Array.isArray(b.enrichment.lookups);
if (!valid) return {accepted: false, http_status: 502, response_body: {error: 'invalid_runtime_ack', message: 'The runtime did not return a valid acknowledgement; retry the same alert.'}};
return {accepted: true, run_id: b.run_id, alert_id: b.alert_id, case_id: b.case_id, priority: b.priority,
  analysis_status: b.analysis_status, duplicate: b.duplicate, lookups: b.enrichment.lookups};
""".strip().replace("UUID_RE", UUID_RE)

PLAN_LOOKUPS_JS = r"""
const lookups = ($json.lookups || []).filter(item => item && typeof item.indicator === 'string');
return {run_id: $json.run_id,
  ip_lookups: lookups.filter(item => item.provider === 'abuseipdb'),
  hash_lookups: lookups.filter(item => item.provider === 'virustotal'),
  results: []};
""".strip()

CLASSIFY_JS = r"""
const o = $json.body || {};
const notice = o.notification || {};
let route, reason;
if (!o.ready) { route = 'not_assessed'; reason = 'AI triage did not report back within the wait limit'; }
else if (o.status === 'failed' || !o.ai_verdict) { route = 'not_assessed'; reason = 'AI triage failed: ' + (o.error_code || 'unknown'); }
else if (o.ai_verdict === 'malicious' || (['p1', 'p2'].includes(o.effective_priority || o.rule_priority) && o.ai_verdict !== 'benign')) { route = 'urgent'; reason = 'Malicious, or unresolved at Critical/High priority after AI triage'; }
else if (o.ai_verdict === 'benign') { route = 'benign'; reason = 'Benign with verified legitimate context'; }
else { route = 'analyst_queue'; reason = 'Needs analyst verification'; }
return {route, reason, run_id: $('Check Intake').first().json.run_id, ai_verdict: o.ai_verdict || null,
  effective_priority: o.effective_priority || null, title: o.title || null,
  notify: notice.notify === true && (route === 'urgent' || route === 'not_assessed'),
  notify_reason: notice.reason || null, text: notice.text || null};
""".strip()


def _node_id(workflow, name):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"soc-playbook-v5:{workflow}:{name}"))


class Canvas:
    """Small builder: nodes in reading order, left to right, with explicit connections."""

    def __init__(self, workflow):
        self.workflow, self.nodes, self.edges = workflow, [], []

    def add(self, name, kind, parameters, position, version=1, **extra):
        self.nodes.append({"id": _node_id(self.workflow, name), "name": name, "type": "n8n-nodes-base." + kind,
                           "typeVersion": version, "position": list(position), "parameters": parameters, **extra})
        return name

    def link(self, source, target, output=0):
        self.edges.append((source, output, target))

    def connections(self):
        result = {}
        for source, output, target in self.edges:
            outputs = result.setdefault(source, {"main": []})["main"]
            while len(outputs) <= output:
                outputs.append([])
            outputs[output].append({"node": target, "type": "main", "index": 0})
        return result

    # typed helpers -----------------------------------------------------------------------------------------
    def code(self, name, script, position, *, per_item=True):
        if per_item:
            # The script returns one object per input item; pairing keeps downstream references exact.
            script = "return $input.all().map((item, index) => { const $json = item.json; const out = (() => {" + script + "})(); return {json: out, pairedItem: {item: index}}; });"
        return self.add(name, "code", {"mode": "runOnceForAllItems", "jsCode": script}, position, 2)

    def condition(self, name, expression, position):
        return self.add(name, "if", {"conditions": {"options": {"caseSensitive": True, "leftValue": "", "typeValidation": "loose", "version": 2},
                                                    "conditions": [{"id": str(uuid.uuid5(uuid.NAMESPACE_URL, self.workflow + name)), "leftValue": "={{ " + expression + " }}",
                                                                    "rightValue": True, "operator": {"type": "boolean", "operation": "true", "singleValue": True}}],
                                                    "combinator": "and"}, "options": {}}, position, 2.2)

    def respond(self, name, position, body="={{ $json.response_body }}", status="={{ $json.http_status }}"):
        return self.add(name, "respondToWebhook", {"respondWith": "json", "responseBody": body,
                        "options": {"responseCode": status, "responseHeaders": {"entries": [{"name": "Cache-Control", "value": "no-store"}]}}}, position, 1.4)

    def webhook(self, name, path, credential, position):
        return self.add(name, "webhook", {"httpMethod": "POST", "path": path, "authentication": "headerAuth", "responseMode": "responseNode", "options": {}},
                        position, 2.1, webhookId=str(uuid.uuid5(uuid.NAMESPACE_URL, "soc-v5:" + path)), credentials={"httpHeaderAuth": credential})

    def http(self, name, method, url, position, credential, *, body=None, headers=None, query=None, timeout=15000, retry=False, batch_interval=None):
        params = {"method": method, "url": url, "authentication": "genericCredentialType", "genericAuthType": "httpHeaderAuth",
                  "options": {"timeout": timeout, "redirect": {"redirect": {"followRedirects": False}},
                              "response": {"response": {"fullResponse": True, "neverError": True, "responseFormat": "json"}}}}
        if batch_interval:
            params["options"]["batching"] = {"batch": {"batchSize": 1, "batchInterval": batch_interval}}
        if headers:
            params.update(sendHeaders=True, specifyHeaders="json", jsonHeaders=headers)
        if query:
            params.update(sendQuery=True, specifyQuery="json", jsonQuery=query)
        if body is not None:
            params.update(sendBody=True, contentType="json", specifyBody="json", jsonBody=body)
        return self.add(name, "httpRequest", params, position, 4.2, credentials={"httpHeaderAuth": credential},
                        onError="continueRegularOutput", retryOnFail=retry, maxTries=3, waitBetweenTries=1000)

    def telegram(self, name, position, credential, chat_id, thread_id=None):
        fields = {"parse_mode": "HTML", "disable_web_page_preview": True, "appendAttribution": False}
        if thread_id:
            fields["message_thread_id"] = int(thread_id)
        return self.add(name, "telegram", {"resource": "message", "operation": "sendMessage", "chatId": str(chat_id),
                                           "text": "={{ $json.text }}", "additionalFields": fields},
                        position, 1.2, credentials={"telegramApi": credential}, onError="continueRegularOutput")


def _settings(error_workflow_id=None):
    settings = {"executionOrder": "v1", "saveManualExecutions": True, "saveExecutionProgress": False,
                "saveDataSuccessExecution": "all", "saveDataErrorExecution": "all", "executionTimeout": 600,
                "timezone": "Asia/Bangkok", "callerPolicy": "workflowsFromSameOwner"}
    if error_workflow_id:
        settings["errorWorkflow"] = str(error_workflow_id)
    return settings


def build_playbook(backend_url, credentials, telegram_chat_id, telegram_thread_id=None, error_workflow_id=None):
    base = backend_url.rstrip("/")
    run = "$('Check Intake').first().json.run_id"
    c = Canvas(PLAYBOOK_NAME)
    backend = credentials["backend"]
    # 1. Intake
    c.webhook("Alert Webhook", "soc-ai", credentials["ingest"], (0, 300))
    c.code("Validate Alert", VALIDATE_ALERT_JS, (220, 300))
    c.condition("Alert Valid?", "$json.valid === true", (440, 300))
    c.respond("Reject Alert", (660, 480))
    c.http("Store Alert in SOC", "POST", base + "/api/alerts", (660, 300), backend, retry=True, body="={{ JSON.stringify($json.envelope) }}",
           headers="={{ JSON.stringify(Object.assign({'X-SOC-Enrichment': 'external'}, $json.idempotency_key ? {'Idempotency-Key': $json.idempotency_key} : {})) }}")
    c.code("Check Intake", CHECK_INTAKE_JS, (880, 300))
    c.condition("Intake Accepted?", "$json.accepted === true", (1100, 300))
    c.respond("Return Intake Error", (1320, 480))
    c.respond("Acknowledge Alert", (1320, 300),
              body="={{ {run_id: $json.run_id, alert_id: $json.alert_id, case_id: $json.case_id, priority: $json.priority, analysis_status: $json.analysis_status, duplicate: $json.duplicate} }}",
              status=202)
    c.condition("New Alert?", "$json.duplicate === false", (1540, 300))
    c.add("Already Processed", "noOp", {}, (1760, 480))
    # 2. Enrichment: external reputation, one provider at a time, results handed back to the runtime
    c.code("Plan TI Lookups", PLAN_LOOKUPS_JS, (1760, 300))
    c.condition("Has Public IP?", "$json.ip_lookups.length > 0", (1980, 300))
    c.code("Split IP Lookups", "return $json.ip_lookups.map(item => ({json: {indicator: item.indicator}}));", (2200, 160), per_item=False)
    c.http("AbuseIPDB Check IP", "GET", "https://api.abuseipdb.com/api/v2/check", (2420, 160), credentials["abuseipdb"],
           query="={{ JSON.stringify({ipAddress: $json.indicator, maxAgeInDays: 30}) }}", batch_interval=1000)
    c.code("Collect IP Results", "const plan = $('Plan TI Lookups').first().json; const asked = $('Split IP Lookups').all();"
           " const results = $input.all().map((item, index) => ({provider: 'abuseipdb', indicator: asked[index].json.indicator,"
           " http_status: Number.isInteger(item.json.statusCode) ? item.json.statusCode : null, body: item.json.body || null}));"
           " return [{json: Object.assign({}, plan, {results})}];", (2640, 160), per_item=False)
    c.condition("Has File Hash?", "$json.hash_lookups.length > 0", (2860, 300))
    c.code("Split Hash Lookups", "return $json.hash_lookups.map(item => ({json: {indicator: item.indicator}}));", (3080, 160), per_item=False)
    c.http("VirusTotal File Report", "GET", "={{ 'https://www.virustotal.com/api/v3/files/' + encodeURIComponent($json.indicator) }}", (3300, 160),
           credentials["virustotal"], batch_interval=15000)
    c.code("Collect Hash Results", "const before = $('Has File Hash?').first().json; const asked = $('Split Hash Lookups').all();"
           " const added = $input.all().map((item, index) => ({provider: 'virustotal', indicator: asked[index].json.indicator,"
           " http_status: Number.isInteger(item.json.statusCode) ? item.json.statusCode : null, body: item.json.body || null}));"
           " return [{json: Object.assign({}, before, {results: (before.results || []).concat(added)})}];", (3520, 160), per_item=False)
    # The runtime calls this execution back (resume URL) once the AI verdict exists, so a burst of alerts holds no connection.
    c.http("Send TI Results to SOC", "POST", "={{ '" + base + "/api/runs/' + " + run + " + '/enrichment' }}", (3740, 300), backend,
           body="={{ JSON.stringify({results: $json.results, callback_url: $execution.resumeUrl}) }}", retry=True)
    # 3. AI verdict: the execution sleeps (stored by n8n, no thread or socket) until the runtime posts the outcome
    c.add("Wait for AI Verdict", "wait", {"resume": "webhook", "incomingAuthentication": "basicAuth", "httpMethod": "POST",
                                          "responseMode": "onReceived", "limitWaitTime": True, "limitType": "afterTimeInterval",
                                          "resumeAmount": VERDICT_WAIT_HOURS, "resumeUnit": "hours", "options": {}},
          (3960, 300), 1.1, webhookId=str(uuid.uuid5(uuid.NAMESPACE_URL, "soc-v7:verdict-callback")), credentials={"httpBasicAuth": credentials["callback"]})
    # 4. Classification and action
    c.code("Classify Alert", CLASSIFY_JS, (4400, 300))
    c.add("Route by Classification", "switch", {"mode": "rules", "rules": {"values": [
        {"conditions": {"options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict", "version": 2},
                        "conditions": [{"id": str(uuid.uuid5(uuid.NAMESPACE_URL, "route-" + route)), "leftValue": "={{ $json.route }}", "rightValue": route,
                                        "operator": {"type": "string", "operation": "equals"}}], "combinator": "and"},
         "renameOutput": True, "outputKey": label}
        for route, label in zip(ROUTES, ("Urgent", "Analyst queue", "Benign", "Not assessed"))]}, "options": {}}, (4620, 300), 3.2)
    c.condition("Notification Due?", "$json.notify === true", (4840, 140))
    c.telegram("Send Telegram Alert", (5060, 60), credentials["telegram"], telegram_chat_id, telegram_thread_id)
    classified = "$('Classify Alert').first().json"
    c.http("Record Playbook Route", "POST", "={{ '" + base + "/api/runs/' + " + run + " + '/playbook' }}", (5280, 300), backend, retry=True,
           body="={{ JSON.stringify({route: " + classified + ".route, notified: !!($json.result && $json.result.message_id), "
                "message_id: ($json.result && $json.result.message_id) ? String($json.result.message_id) : null, error: $json.error ? 'telegram_send_failed' : null}) }}")
    # connections
    for source, target in (("Alert Webhook", "Validate Alert"), ("Validate Alert", "Alert Valid?"), ("Store Alert in SOC", "Check Intake"),
                           ("Check Intake", "Intake Accepted?"), ("Acknowledge Alert", "New Alert?"), ("Plan TI Lookups", "Has Public IP?"),
                           ("Split IP Lookups", "AbuseIPDB Check IP"), ("AbuseIPDB Check IP", "Collect IP Results"), ("Collect IP Results", "Has File Hash?"),
                           ("Split Hash Lookups", "VirusTotal File Report"), ("VirusTotal File Report", "Collect Hash Results"),
                           ("Collect Hash Results", "Send TI Results to SOC"), ("Send TI Results to SOC", "Wait for AI Verdict"),
                           ("Wait for AI Verdict", "Classify Alert"), ("Classify Alert", "Route by Classification"),
                           ("Send Telegram Alert", "Record Playbook Route")):
        c.link(source, target)
    for source, true_target, false_target in (("Alert Valid?", "Store Alert in SOC", "Reject Alert"),
                                              ("Intake Accepted?", "Acknowledge Alert", "Return Intake Error"),
                                              ("New Alert?", "Plan TI Lookups", "Already Processed"),
                                              ("Has Public IP?", "Split IP Lookups", "Has File Hash?"),
                                              ("Has File Hash?", "Split Hash Lookups", "Send TI Results to SOC"),
                                              ("Notification Due?", "Send Telegram Alert", "Record Playbook Route")):
        c.link(source, true_target, 0)
        c.link(source, false_target, 1)
    c.link("Route by Classification", "Notification Due?", 0)
    c.link("Route by Classification", "Record Playbook Route", 1)
    c.link("Route by Classification", "Record Playbook Route", 2)
    c.link("Route by Classification", "Notification Due?", 3)
    # The wait node bounds the verdict wait; the active part of an execution is seconds.
    return {"name": PLAYBOOK_NAME, "nodes": c.nodes, "connections": c.connections(), "settings": _settings(error_workflow_id) | {"executionTimeout": -1}}


def build_notify(credentials, telegram_chat_id, telegram_thread_id=None):
    """Webhook used by the runtime for case investigation reports; n8n owns the Telegram credential."""
    c = Canvas(NOTIFY_NAME)
    c.webhook("Notify Webhook", "soc-notify", credentials["ingest"], (0, 300))
    c.code("Validate Message", "const b = $json.body || {}; const ok = typeof b.text === 'string' && b.text.trim().length > 0 && b.text.length <= 4096;"
           " return ok ? {valid: true, text: b.text} : {valid: false, http_status: 400, response_body: {ok: false, error: 'invalid_message'}};", (220, 300))
    c.condition("Message Valid?", "$json.valid === true", (440, 300))
    c.respond("Reject Message", (660, 480))
    c.telegram("Send Telegram Message", (660, 300), credentials["telegram"], telegram_chat_id, telegram_thread_id)
    c.code("Delivery Result", "if ($json.result && $json.result.message_id) return {http_status: 200, response_body: {ok: true, message_id: String($json.result.message_id)}};"
           " const text = String(($json.error && ($json.error.message || $json.error)) || ''); const retry = /retry after (\\d+)/i.exec(text);"
           " return {http_status: 200, response_body: {ok: false, error: retry || /too many requests/i.test(text) ? 'telegram_rate_limited' : 'telegram_rejected',"
           " retry_after: retry ? Number(retry[1]) : null}};", (880, 300))
    c.respond("Return Delivery Result", (1100, 300))
    for source, target in (("Notify Webhook", "Validate Message"), ("Validate Message", "Message Valid?"),
                           ("Send Telegram Message", "Delivery Result"), ("Delivery Result", "Return Delivery Result")):
        c.link(source, target)
    c.link("Message Valid?", "Send Telegram Message", 0)
    c.link("Message Valid?", "Reject Message", 1)
    return {"name": NOTIFY_NAME, "nodes": c.nodes, "connections": c.connections(), "settings": _settings()}


def build_errors(credentials, telegram_chat_id, telegram_thread_id=None):
    """Any failed playbook execution reaches the SOC chat with its node and error."""
    c = Canvas(ERRORS_NAME)
    c.add("Playbook Failed", "errorTrigger", {}, (0, 300))
    c.code("Compose Error Message", "const esc = v => String(v == null ? '' : v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');"
           " const e = $json.execution || {}; const w = $json.workflow || {};"
           " return {text: ['<b>SOC playbook lỗi</b>', 'Workflow: ' + esc(w.name), 'Node: ' + esc(e.lastNodeExecuted),"
           " 'Lỗi: ' + esc((e.error && e.error.message) || 'unknown').slice(0, 500), 'Execution: ' + esc(e.id)].join('\\n')};", (220, 300))
    c.telegram("Send Error to Telegram", (440, 300), credentials["telegram"], telegram_chat_id, telegram_thread_id)
    c.link("Playbook Failed", "Compose Error Message")
    c.link("Compose Error Message", "Send Error to Telegram")
    return {"name": ERRORS_NAME, "nodes": c.nodes, "connections": c.connections(), "settings": _settings()}


def build_workflows(backend_url, credentials, telegram_chat_id, telegram_thread_id=None, error_workflow_id=None):
    parsed = urlsplit(backend_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Invalid backend URL")
    if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Remote runtime endpoints require HTTPS")
    required = {"backend", "ingest", "callback", "abuseipdb", "virustotal", "telegram"}
    if set(credentials) != required or not all(set(ref) == {"id", "name"} and all(isinstance(v, str) and v for v in ref.values()) for ref in credentials.values()):
        raise ValueError("Credential references require id and name for: " + ", ".join(sorted(required)))
    if not str(telegram_chat_id or "").strip():
        raise ValueError("Telegram chat ID is required")
    return [build_errors(credentials, telegram_chat_id, telegram_thread_id),
            build_notify(credentials, telegram_chat_id, telegram_thread_id),
            build_playbook(backend_url, credentials, telegram_chat_id, telegram_thread_id, error_workflow_id)]


def describe(workflow):
    """Node names in order with their outgoing connections; used by tests and the deploy summary."""
    return {node["name"]: [target["node"] for output in workflow["connections"].get(node["name"], {}).get("main", []) for target in output]
            for node in workflow["nodes"]}


if __name__ == "__main__":
    refs = {key: {"id": "CONFIGURE_" + key.upper(), "name": key} for key in ("backend", "ingest", "abuseipdb", "virustotal", "telegram")}
    print(json.dumps(build_workflows("http://127.0.0.1:8000", refs, "-1001"), indent=1)[:2000])
