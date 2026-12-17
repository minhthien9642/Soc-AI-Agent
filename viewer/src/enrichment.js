// Plain-language reading of enrichment checks and of a run's event log. Pure functions: no React, testable with node --test.
import { addMessages, t as translate } from './i18n.js';

addMessages({
  // What each check is for (shown before its result).
  'cp.inspect_encoded_command': ['Decodes Base64/-EncodedCommand text found in the command line, so the analyst and the AI read the real script. Decoding does not run it.',
    'Giải mã đoạn Base64 / -EncodedCommand trong dòng lệnh để analyst và AI đọc được script thật. Giải mã không chạy lệnh.'],
  'cp.inspect_web_request': ['Reads URL parameters for exploit syntax (SQL injection, path traversal) versus ordinary words.',
    'Đọc tham số URL để phân biệt cú pháp khai thác (SQL injection, path traversal) với chữ thường.'],
  'cp.get_asset_authorization': ['Looks up the host/IP in the asset registry and checks whether an approved change covers this exact command at this time.',
    'Tra host/IP trong danh mục tài sản và kiểm tra có change đã duyệt nào cho đúng lệnh này, đúng thời điểm này không.'],
  'cp.get_finding_documents': ['Reads the exact log document(s) the Sigma rule matched, straight from OpenSearch.',
    'Đọc đúng bản ghi log mà Sigma rule đã khớp, lấy trực tiếp từ OpenSearch.'],
  'cp.query_siem_logs': ['Searches OpenSearch for other logs of the same host/user/IP around the alert time, to see what happened before and after.',
    'Tìm trong OpenSearch các log khác cùng host / tài khoản / IP quanh thời điểm alert, để thấy chuyện gì xảy ra trước và sau.'],
  'cp.lookup_indicator': ['Asks AbuseIPDB (public IP) or VirusTotal (file hash) for reputation. Private IPs are never sent out.',
    'Hỏi AbuseIPDB (IP công khai) hoặc VirusTotal (hash file) về danh tiếng. IP nội bộ không bao giờ được gửi ra ngoài.'],
  'cp.get_related_events': ['Finds other stored alerts that share an entity or host with this one.', 'Tìm các alert đã lưu có chung thực thể hoặc host với alert này.'],
  'cp.get_event_timeline': ['Orders stored alerts of the same entities by event time.', 'Sắp xếp các alert đã lưu của cùng thực thể theo thời gian sự kiện.'],
  'cp.get_process_chain': ['Rebuilds the parent/child process chain from process GUIDs.', 'Dựng lại chuỗi tiến trình cha/con từ process GUID.'],
  // One-line results.
  'ck.failed': ['Check could not complete ({code})', 'Kiểm tra không hoàn tất ({code})'],
  'ck.notConfigured': ['Connector not configured', 'Chưa cấu hình kết nối'], 'ck.noKey': ['Provider key not configured', 'Chưa cấu hình API key'],
  'ck.rateLimited': ['Provider rate limit reached', 'Nhà cung cấp đang giới hạn lượt gọi'], 'ck.tiNotFound': ['{i}: unknown to {p}', '{i}: {p} chưa có dữ liệu'],
  'ck.changeNone': ['No approved change matches this command', 'Không có thay đổi đã duyệt khớp lệnh này'],
  'ck.changeMatch': ['Matches an approved change: {ref}', 'Khớp thay đổi đã duyệt: {ref}'],
  'ck.asset': ['Asset {name} ({role}, {crit}); {change}', 'Tài sản {name} ({role}, {crit}); {change}'],
  'ck.assetNone': ['Host/IP is not in the asset registry', 'Host/IP chưa có trong danh mục tài sản'],
  'ck.url': ['Parameter "{p}": {what}', 'Tham số "{p}": {what}'], 'ck.urlNatural': ['plain text with SQL words, no exploit syntax', 'văn bản thường có từ khóa SQL, không có cú pháp khai thác'],
  'ck.urlExploit': ['exploit syntax present ({m})', 'có cú pháp khai thác ({m})'], 'ck.urlTraversal': ['path traversal pattern', 'mẫu path traversal'],
  'ck.urlTraversalTarget': ['path traversal to {target}', 'path traversal tới {target}'], 'ck.urlClean': ['No exploit syntax in the URL', 'Không thấy cú pháp khai thác trong URL'],
  'ck.decoded': ['Decoded: {v}', 'Đã giải mã: {v}'], 'ck.decodeNone': ['No decodable encoded content', 'Không có nội dung mã hóa giải được'],
  'ck.siem': ['{n} logs of the same host/user within ±{w} min · {top}', '{n} log cùng host/tài khoản trong ±{w} phút · {top}'],
  'ck.siemNone': ['No other logs of these entities in the window', 'Không có log khác của các thực thể này trong cửa sổ thời gian'],
  'ck.findingDocs': ['{found}/{requested} matched log(s) read from {index}', 'Đã đọc {found}/{requested} log gốc từ {index}'],
  'ck.ti': ['{p} · {i}: {detail}', '{p} · {i}: {detail}'],
  'ck.related': ['{n} related stored alert(s)', '{n} alert liên quan đã lưu'], 'ck.timeline': ['{n} event(s) on the timeline', '{n} sự kiện trên timeline'],
  'ck.chain': ['{n} process node(s) linked by GUID', '{n} tiến trình nối được qua GUID'],
  'q.observed': ['Observed', 'Có dữ liệu'], 'q.partial': ['Partial', 'Một phần'], 'q.missing': ['Not found', 'Không có dữ liệu'], 'q.no_match': ['No match', 'Không khớp'],
  'q.derived': ['Derived', 'Suy ra từ dữ liệu'], 'q.unavailable': ['Unavailable', 'Không truy cập được'], 'q.denied': ['Denied by policy', 'Bị chính sách chặn'], 'q.reputation': ['Reputation', 'Danh tiếng'],
  'lv.high': ['high risk', 'rủi ro cao'], 'lv.medium': ['medium risk', 'rủi ro trung bình'], 'lv.low': ['low risk', 'rủi ro thấp'], 'lv.unknown': ['no signal', 'chưa có tín hiệu'],
  // Processing log.
  'tr.queued': ['Queued for analysis', 'Xếp hàng chờ phân tích'], 'tr.started': ['Worker started the analysis', 'Worker bắt đầu phân tích'],
  'tr.recovered': ['Analysis resumed after a restart', 'Phân tích được tiếp tục sau khi khởi động lại'],
  'tr.case.new_alert': ['New case {id} opened for this alert', 'Mở case mới {id} cho alert này'], 'tr.case': ['Grouped into case {id} ({method})', 'Gộp vào case {id} ({method})'],
  'tr.tiPlan': ['n8n will look up {n} indicator(s): {list}', 'n8n sẽ tra {n} chỉ số: {list}'], 'tr.tiNone': ['No public IP or file hash: no external reputation lookup', 'Không có IP công khai hay hash file: không tra danh tiếng bên ngoài'],
  'tr.tiCached': ['{n} reputation result(s) reused from cache', 'Dùng lại {n} kết quả danh tiếng từ cache'],
  'tr.tiDone': ['Reputation results: {list}', 'Kết quả danh tiếng: {list}'],
  'tr.context': ['Loaded the alert: {n} entities ({list})', 'Nạp alert: {n} thực thể ({list})'],
  'tr.check': ['{tool}: {summary}', '{tool}: {summary}'],
  'tr.gate': ['TI candidates offered to the AI: {list}', 'Ứng viên TI đưa cho AI chọn: {list}'],
  'tr.denied': ['Tool {tool} refused: {reason}', 'Từ chối tool {tool}: {reason}'],
  'tr.llm': ['Asked the model {model} (round {round})', 'Gọi model {model} (lượt {round})'],
  'tr.invalid': ['Model answer rejected: {reason} — asked once to correct it', 'Câu trả lời của model bị từ chối: {reason} — yêu cầu sửa một lần'],
  'tr.llmFailed': ['Model call failed: {code}', 'Gọi model thất bại: {code}'], 'tr.interrupted': ['A model/tool call was interrupted; not replayed', 'Một lượt gọi model/tool bị ngắt; không chạy lại'],
  'tr.wantsTool': ['Model asked for {tool}: {reason}', 'Model yêu cầu {tool}: {reason}'],
  'tr.final': ['Model concluded: {verdict}, outcome {outcome}, citing {n} evidence item(s)', 'Model kết luận: {verdict}, kết quả {outcome}, trích {n} bằng chứng'],
  'tr.validOk': ['Guards passed: the conclusion cites real event evidence', 'Guard đạt: kết luận trích đúng bằng chứng sự kiện có thật'],
  'tr.validFail': ['Guards rejected the conclusion: {reason}', 'Guard từ chối kết luận: {reason}'],
  'tr.saved': ['Report saved: {status}', 'Lưu báo cáo: {status}'], 'tr.routed': ['n8n routed it to "{route}"{sent}', 'n8n phân loại "{route}"{sent}'],
  'tr.sent': [', Telegram sent', ', đã gửi Telegram'], 'tr.review': ['Waiting for analyst review', 'Chờ analyst review'], 'tr.reviewed': ['Analyst decided: {verdict}', 'Analyst kết luận: {verdict}'],
  'tr.cancelled': ['Analysis cancelled', 'Đã hủy phân tích'], 'tr.contextFailed': ['Could not load the analysis context: {reason}', 'Không nạp được ngữ cảnh phân tích: {reason}'],
});

const short = (value, limit = 180) => { const text = String(value ?? '').replace(/\s+/g, ' ').trim(); return text.length > limit ? text.slice(0, limit - 1) + '…' : text; };
const top = (counts, n = 3) => Object.entries(counts || {}).filter(([, value]) => typeof value === 'number').sort((a, b) => b[1] - a[1]).slice(0, n);

/** Decoded command texts of an inspect_encoded_command observation (current and older shapes). */
export function decodedCommands(data) {
  const found = [];
  for (const item of data?.findings || []) {
    const text = item.decoded_text ?? item.decoded;
    if (text) found.push({ field: item.source_field || item.field || null, text: String(text), encoding: item.encoding || null, truncated: Boolean(item.decoded_text_truncated) });
  }
  const legacy = data?.decoded || data?.decoded_text || data?.decoded_commands?.[0]?.decoded || data?.results?.[0]?.decoded;
  if (!found.length && legacy) found.push({ field: null, text: String(legacy), encoding: null, truncated: false });
  return found;
}

// Sysmon/Windows messages: the first line names the event; a few labelled lines carry what it did.
const MESSAGE_KEYS = ['Image', 'CommandLine', 'TargetImage', 'TargetFilename', 'TargetObject', 'Details', 'QueryName', 'DestinationIp', 'GrantedAccess'];
export function messageGist(message) {
  const lines = String(message || '').split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  if (!lines.length) return '';
  const picked = MESSAGE_KEYS.map(key => lines.find(line => line.startsWith(key + ':'))).filter(Boolean);
  return short([lines[0].replace(/:$/, ''), ...picked].join(' · '), 260);
}

/** Readable digest of a query_siem_logs / get_finding_documents observation. */
export function siemDigest(data) {
  if (!data || typeof data !== 'object') return null;
  const counts = data.window_counts || {};
  const events = (data.events || []).map(event => {
    const fields = event.fields || {};
    const command = fields['process.command_line'] || fields['winlog.event_data.CommandLine'];
    return { time: event.timestamp || null, index: event.index || null, id: event.document_id || null,
      code: fields['winlog.event_id'] ?? fields['event.code'] ?? null, action: fields['event.action'] || null,
      text: command ? short(command, 260) : messageGist(fields.message) || short(fields['url.original'] || fields['event.original'] || '', 260),
      user: fields['user.name'] || null, matched: event.matched_entities || [] };
  });
  return { total: data.total_matching ?? data.found ?? events.length, returned: data.returned ?? events.length,
    requested: data.requested ?? null, window: data.window?.window_minutes ?? null, index: data.index || Object.keys(data.indices || {})[0] || null,
    correlatedOn: data.correlated_on || {}, actions: top(counts['event.action'], 6), users: top(counts['user.name'], 6),
    events, truncated: Boolean(data.truncated) };
}

/** Same reading as the runtime's reputation_signal; never a verdict. */
addMessages({ 'rs.vt': ['{m}/{n} engines flag it malicious', '{m}/{n} engine đánh dấu độc hại'], 'rs.vtNone': ['no analysis yet', 'chưa có kết quả phân tích'],
  'rs.abuse': ['abuse score {s}% · {r} reports', 'điểm lạm dụng {s}% · {r} báo cáo'], 'rs.abuseNone': ['no confidence score', 'không có điểm tin cậy'] });
export function reputationSignal(data, t = translate) {
  const attributes = data?.attributes || {};
  if (data?.provider === 'virustotal') {
    const stats = attributes.last_analysis_stats || {};
    const malicious = Number(stats.malicious || 0), suspicious = Number(stats.suspicious || 0);
    const total = Object.values(stats).reduce((sum, value) => sum + (typeof value === 'number' ? value : 0), 0);
    return { level: malicious >= 5 ? 'high' : malicious || suspicious >= 3 ? 'medium' : total ? 'low' : 'unknown',
      detail: total ? t('rs.vt', { m: malicious, n: total }) : t('rs.vtNone') };
  }
  if (data?.provider === 'abuseipdb') {
    const score = attributes.abuseConfidenceScore;
    if (typeof score !== 'number') return { level: 'unknown', detail: t('rs.abuseNone') };
    return { level: score >= 75 ? 'high' : score >= 25 ? 'medium' : 'low', detail: t('rs.abuse', { s: score, r: attributes.totalReports || 0 }) };
  }
  return { level: 'unknown', detail: '' };
}

const PROVIDERS = { virustotal: 'VirusTotal', abuseipdb: 'AbuseIPDB' };

/** One readable line describing what a check found. */
export function checkSummary(item, t = translate) {
  const data = item?.data || {}, tool = item?.tool;
  const code = item?.error_code;
  if (code === 'connector_not_configured') return t('ck.notConfigured');
  if (code === 'provider_key_not_configured') return t('ck.noKey');
  if (code === 'rate_limited' || code === 'local_provider_rate_limited' || code === 'local_daily_quota_exhausted') return t('ck.rateLimited');
  if (code === 'indicator_not_found') return t('ck.tiNotFound', { i: data.indicator || '', p: PROVIDERS[data.provider] || data.provider || '' });
  if (code && !['no_anchor_time', 'no_entities', 'no_finding_reference'].includes(code)) return t('ck.failed', { code });
  if (tool === 'get_asset_authorization') {
    const match = (data.matching_change_context || [])[0], asset = (data.assets || [])[0];
    const change = data.positive_scope_match && match ? t('ck.changeMatch', { ref: match.external_reference || match.description || '' }) : t('ck.changeNone');
    if (!asset) return data.positive_scope_match && match ? change : t('ck.assetNone');
    return t('ck.asset', { name: asset.name || asset.asset_id, role: asset.business_role || '—', crit: String(asset.criticality || '—').toUpperCase(), change });
  }
  if (tool === 'inspect_web_request') {
    const parts = (data.findings || []).slice(0, 3).map(finding => {
      const what = finding.path_traversal ? (finding.sensitive_target ? t('ck.urlTraversalTarget', { target: finding.sensitive_target }) : t('ck.urlTraversal'))
        : finding.sql_syntax_markers?.length ? t('ck.urlExploit', { m: finding.sql_syntax_markers.join(', ') })
        : finding.natural_language_text ? t('ck.urlNatural') : (finding.sql_keywords || []).join(', ');
      return t('ck.url', { p: finding.parameter || finding.field, what });
    });
    return parts.length ? parts.join(' · ') : t('ck.urlClean');
  }
  if (tool === 'inspect_encoded_command') {
    const decoded = decodedCommands(data)[0];
    return decoded ? t('ck.decoded', { v: short(decoded.text) }) : t('ck.decodeNone');
  }
  if (tool === 'query_siem_logs') {
    const digest = siemDigest(data);
    if (!digest || !digest.total) return t('ck.siemNone');
    return t('ck.siem', { n: digest.total, w: digest.window ?? '?', top: digest.actions.slice(0, 3).map(([name, count]) => `${name} ${count}`).join(', ') || `${digest.returned} shown` });
  }
  if (tool === 'get_finding_documents') {
    const digest = siemDigest(data);
    return t('ck.findingDocs', { found: data.found ?? digest?.returned ?? 0, requested: data.requested ?? '?', index: digest?.index || 'OpenSearch' });
  }
  if (tool === 'lookup_indicator') {
    const signal = reputationSignal(data, t);
    return t('ck.ti', { p: PROVIDERS[data.provider] || data.provider || 'TI', i: data.indicator || '', detail: `${t('lv.' + signal.level)} · ${signal.detail}` });
  }
  if (tool === 'get_related_events') return t('ck.related', { n: (data.events || []).length });
  if (tool === 'get_event_timeline') return t('ck.timeline', { n: (data.events || []).length });
  if (tool === 'get_process_chain') return t('ck.chain', { n: (data.nodes || []).length });
  return item?.data_quality ? t('q.' + item.data_quality) : '';
}

export function checkPurpose(tool, t = translate) {
  const key = 'cp.' + tool, text = t(key);
  return text === key ? '' : text;
}

const VERDICTS = { malicious: ['Malicious', 'Độc hại'], benign: ['Benign', 'Hợp lệ'], inconclusive: ['Needs verification', 'Cần xác minh'] };
addMessages(Object.fromEntries(Object.entries(VERDICTS).map(([key, pair]) => ['tv.' + key, pair])));
addMessages({ 'to.attempted': ['executed/attempted', 'đã thực thi / đã thử'], 'to.blocked': ['blocked', 'đã bị chặn'], 'to.unknown': ['unknown', 'chưa xác định'],
  'to.not_applicable': ['not applicable', 'không áp dụng'], 'tro.urgent': ['urgent', 'khẩn'], 'tro.analyst_queue': ['analyst queue', 'chờ analyst'],
  'tro.benign': ['benign', 'hợp lệ'], 'tro.not_assessed': ['not assessed', 'chưa đánh giá được'] });
const labelOf = (prefix, value, t) => { const key = prefix + value; return value && t(key) !== key ? t(key) : value || '—'; };
const verdictText = (value, t) => value ? (t('tv.' + value) === 'tv.' + value ? value : t('tv.' + value)) : '—';
const TOOL_NAMES = { inspect_encoded_command: ['Decode command', 'Giải mã lệnh'], inspect_web_request: ['URL analysis', 'Phân tích URL'],
  get_asset_authorization: ['Approved-change check', 'Kiểm tra thay đổi đã duyệt'], get_finding_documents: ['Finding source logs', 'Log gốc của finding'],
  query_siem_logs: ['OpenSearch query', 'Truy vấn OpenSearch'], lookup_indicator: ['IOC reputation', 'Danh tiếng IOC'], get_related_events: ['Related alerts', 'Alert liên quan'],
  get_event_timeline: ['Event timeline', 'Timeline sự kiện'], get_process_chain: ['Process chain', 'Chuỗi tiến trình'], retrieve_playbook: ['Playbook', 'Playbook'],
  lookup_security_reference: ['Security reference', 'Tài liệu bảo mật'] };
addMessages(Object.fromEntries(Object.entries(TOOL_NAMES).map(([key, pair]) => ['tn.' + key, pair])));
export const toolName = (tool, t = translate) => (t('tn.' + tool) === 'tn.' + tool ? String(tool || '') : t('tn.' + tool));

/**
 * The run's event log as readable steps: [{at, text, status, kind}]. Bookkeeping events
 * (prompt hashes, dispatch, lease) are left out; every decision, check and guard result stays.
 */
export function traceSteps(events, evidence = [], t = translate) {
  const byId = new Map((evidence || []).map(item => [item.evidence_id, item]));
  const steps = [];
  const push = (event, text, status = event.status) => steps.push({ at: event.created_at, text, status: status || 'completed', kind: event.kind });
  for (const event of events || []) {
    const data = event.data || {};
    switch (event.kind) {
      case 'run.queued': push(event, t('tr.queued'), 'completed'); break;
      case 'run.started': push(event, t('tr.started'), 'completed'); break;
      case 'run.recovered': push(event, t('tr.recovered'), 'completed'); break;
      case 'case.correlated': push(event, data.method === 'new_alert' ? t('tr.case.new_alert', { id: String(data.case_id || '').slice(0, 8) })
        : t('tr.case', { id: String(data.case_id || '').slice(0, 8), method: data.method || '' })); break;
      case 'enrichment.planned': {
        const lookups = data.lookups || [];
        if (lookups.length) push(event, t('tr.tiPlan', { n: lookups.length, list: lookups.map(item => item.indicator).join(', ') }));
        else if (data.cached) push(event, t('tr.tiCached', { n: data.cached }));
        else push(event, t('tr.tiNone'));
        break;
      }
      case 'enrichment.external': if ((data.results || []).length) push(event, t('tr.tiDone', { list: data.results.map(item => `${item.indicator} (${item.error_code || item.detail || item.level})`).join(' · ') })); break;
      case 'context.completed': {
        const values = Object.values(data.entities || {}).flat();
        push(event, t('tr.context', { n: values.length, list: short(values.join(', '), 120) || '—' }));
        break;
      }
      case 'context.failed': push(event, t('tr.contextFailed', { reason: data.message || data.error_code || '' }), 'failed'); break;
      case 'enrichment.gate': if ((data.candidates || []).length) push(event, t('tr.gate', { list: data.candidates.map(item => item.indicator).join(', ') })); break;
      case 'tool.finished': {
        const observation = data.observation || {}, item = byId.get(observation.evidence_id) || observation;
        push(event, t('tr.check', { tool: toolName(data.tool || item.tool, t), summary: checkSummary(item, t) || '—' }));
        break;
      }
      case 'policy.denied': push(event, t('tr.denied', { tool: toolName(data.tool, t), reason: short(data.reason, 160) }), 'denied'); break;
      case 'llm.started': push(event, t('tr.llm', { model: data.model || 'model', round: data.round ?? 1 }), 'completed'); break;
      case 'llm.invalid': push(event, t('tr.invalid', { reason: short(data.reason, 160) }), 'failed'); break;
      case 'llm.failed': push(event, t('tr.llmFailed', { code: data.error_code || '' }), 'failed'); break;
      case 'llm.interrupted': case 'tool.interrupted': push(event, t('tr.interrupted'), 'failed'); break;
      case 'llm.decision': {
        const decision = data.decision || {};
        if (decision.action === 'tool') push(event, t('tr.wantsTool', { tool: toolName(decision.tool, t), reason: short(decision.reason, 200) }));
        else push(event, t('tr.final', { verdict: verdictText(decision.verdict, t), outcome: labelOf('to.', decision.attack_outcome, t), n: (decision.evidence_refs || []).length }));
        break;
      }
      case 'validation.completed': push(event, data.valid ? t('tr.validOk') : t('tr.validFail', { reason: short(data.reason, 200) }), data.valid ? 'completed' : 'failed'); break;
      case 'report.saved': push(event, t('tr.saved', { status: data.ai_verdict ? verdictText(data.ai_verdict, t) : data.error_code || data.analysis_status || '' }),
        data.error_code ? 'failed' : 'completed'); break;
      case 'playbook.routed': push(event, t('tr.routed', { route: labelOf('tro.', data.route, t), sent: data.notified ? t('tr.sent') : '' })); break;
      case 'review.requested': push(event, t('tr.review'), 'pending'); break;
      case 'review.completed': push(event, t('tr.reviewed', { verdict: verdictText(data.analyst_verdict, t) })); break;
      case 'run.cancelled': push(event, t('tr.cancelled'), 'cancelled'); break;
      default: break;
    }
  }
  return steps;
}
