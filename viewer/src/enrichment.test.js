import test from 'node:test';
import assert from 'node:assert/strict';
import { checkSummary, decodedCommands, messageGist, siemDigest, traceSteps } from './enrichment.js';

// Shapes copied from stored runtime evidence.
const decode = { tool: 'inspect_encoded_command', data_quality: 'derived', usable: false, error_code: null,
  data: { findings: [{ decoded_text: 'IWR http://192.168.23.1:9200 -UseBasicParsing | Out-Null; Write-Host A09-ransom', encoding: 'utf-16-le', source_field: 'commandLine', status: 'decoded' }] } };
const siem = { tool: 'query_siem_logs', data_quality: 'partial', usable: true,
  data: { total_matching: 472, returned: 1, truncated: true, window: { window_minutes: 30 }, indices: { 'logs-sysmon-lab': 472 },
    window_counts: { 'event.action': { 'file-created': 122, 'process-access': 50, 'process-created': 156 }, 'user.name': { PC: 328 } },
    events: [{ document_id: 'S1', index: 'logs-sysmon-lab', timestamp: '2026-12-06T16:04:16Z', matched_entities: ['host:desktop-oauburi'],
      fields: { 'winlog.event_id': 5, message: 'Process terminated:\r\nRuleName: -\r\nProcessId: 5912\r\nImage: C:\\Windows\\System32\\backgroundTaskHost.exe\r\nUser: PC' } }] } };

test('a decoded command is reported as decoded, not as a failed check', () => {
  assert.equal(decodedCommands(decode.data)[0].text.startsWith('IWR http://192.168.23.1:9200'), true);
  const line = checkSummary(decode, (key, vars) => `${key}|${vars?.v ?? ''}`);
  assert.match(line, /^ck\.decoded\|IWR http:\/\/192\.168\.23\.1:9200/);
});

test('OpenSearch context shows the window volume and the busiest event types', () => {
  const digest = siemDigest(siem.data);
  assert.equal(digest.total, 472);
  assert.deepEqual(digest.actions[0], ['process-created', 156]);
  assert.equal(digest.events[0].text, 'Process terminated · Image: C:\\Windows\\System32\\backgroundTaskHost.exe');
  const line = checkSummary(siem, (key, vars) => `${key}|${vars?.n}|${vars?.w}|${vars?.top}`);
  assert.equal(line, 'ck.siem|472|30|process-created 156, file-created 122, process-access 50');
});

test('registry, URL and reputation checks read their own fields', () => {
  const t = (key, vars) => `${key}${vars ? JSON.stringify(vars) : ''}`;
  assert.equal(checkSummary({ tool: 'get_asset_authorization', data_quality: 'missing', usable: false, data: { assets: [], matching_change_context: [] } }, t), 'ck.assetNone');
  assert.match(checkSummary({ tool: 'inspect_web_request', data: { findings: [{ parameter: 'file', path_traversal: true, sensitive_target: 'etc/passwd' }] } }, t), /ck\.urlTraversalTarget/);
  assert.equal(checkSummary({ tool: 'inspect_web_request', data_quality: 'no_match', usable: false, data: { findings: [] } }, t), 'ck.urlClean');
  assert.match(checkSummary({ tool: 'lookup_indicator', data: { provider: 'virustotal', indicator: 'abc', attributes: { last_analysis_stats: { malicious: 7, undetected: 60 } } } }, t), /lv\.high/);
  assert.match(checkSummary({ tool: 'lookup_indicator', error_code: 'provider_unavailable', data: {} }, t), /ck\.failed.*provider_unavailable/);
});

test('message gist keeps the event name and the lines that say what happened', () => {
  assert.equal(messageGist('File created:\r\nRuleName: -\r\nImage: C:\\x.exe\r\nTargetFilename: C:\\LabData\\a.locked'), 'File created · Image: C:\\x.exe · TargetFilename: C:\\LabData\\a.locked');
  assert.equal(messageGist(''), '');
});

test('trace keeps decisions, checks and guards and drops bookkeeping', () => {
  const t = (key, vars) => `${key}${vars ? ':' + Object.values(vars).join('/') : ''}`;
  const events = [
    { kind: 'run.queued', created_at: '1' }, { kind: 'llm.input', created_at: '2', data: { prompt_sha256: 'x' } },
    { kind: 'tool.finished', created_at: '3', data: { tool: 'inspect_encoded_command', observation: { evidence_id: 'ev1' } } },
    { kind: 'llm.invalid', created_at: '4', status: 'failed', data: { reason: 'Invalid verdict' } },
    { kind: 'llm.decision', created_at: '5', data: { decision: { action: 'final', verdict: 'malicious', attack_outcome: 'attempted', evidence_refs: ['ev0', 'ev1'] } } },
    { kind: 'validation.completed', created_at: '6', data: { valid: true } },
  ];
  const steps = traceSteps(events, [{ ...decode, evidence_id: 'ev1' }], t);
  assert.deepEqual(steps.map(step => step.kind), ['run.queued', 'tool.finished', 'llm.invalid', 'llm.decision', 'validation.completed']);
  assert.match(steps[1].text, /ck\.decoded/);
  assert.equal(steps[2].status, 'failed');
  assert.match(steps[3].text, /tr\.final:.*attempted\/2/);
});
