import { useEffect, useMemo, useRef, useState } from 'react';
import { api, items } from './api.js';
import AnalystFields from './AnalystFields.jsx';
import EnrichmentDetail from './EnrichmentDetail.jsx';
import { checkSummary, toolName, traceSteps } from './enrichment.js';
import { NODE_LABELS, PRIORITY_LABELS, statusLabel, VERDICT_LABELS } from './graph.js';
import { addMessages, formatTime, useT } from './i18n.js';
import { Severity, VerdictMark } from './Marks.jsx';
import { effectivePriority } from './triage.js';
import './pipeline.css';

addMessages({
  'pl.flow': ['This alert', 'Cảnh báo này'], 'pl.arch': ['System architecture', 'Kiến trúc hệ thống'], 'pl.search': ['Search alert, host, IP…', 'Tìm cảnh báo, host, IP…'],
  'pl.all': ['All', 'Tất cả'], 'pl.pick': ['Choose an alert on the left to see how it was processed.', 'Chọn một cảnh báo bên trái để xem nó được xử lý thế nào.'],
  'pl.took': ['Processed in {d}', 'Xử lý trong {d}'], 'pl.live': ['Flow animation', 'Hiệu ứng luồng'], 'pl.play': ['Walk through', 'Xem từng bước'], 'pl.stop': ['Stop', 'Dừng'],
  'pl.reset': ['Reset view', 'Bỏ chọn'], 'pl.up': ['Comes from', 'Đến từ'], 'pl.down': ['Goes to', 'Đi tới'], 'pl.time': ['Time', 'Thời gian'], 'pl.status': ['Status', 'Trạng thái'],
  'pl.result': ['Result', 'Kết quả'], 'pl.step': ['Step {n}', 'Bước {n}'], 'pl.noAlerts': ['No alerts match.', 'Không có cảnh báo phù hợp.'], 'pl.same': ['{n} identical alerts (same rule, host and event time)', '{n} cảnh báo giống hệt (cùng rule, host, thời điểm)'],
  'g.ingest': ['Ingest', 'Tiếp nhận'], 'g.enrich': ['Enrichment', 'Làm giàu'], 'g.route': ['Route & notify · n8n', 'Phân loại & thông báo · n8n'], 'g.ai': ['Local AI', 'AI cục bộ'], 'g.store': ['Validate & store', 'Kiểm tra & lưu'], 'g.analyst': ['Analyst', 'Analyst'],
  'n.finding': ['SIEM finding', 'Finding từ SIEM'], 'n.gateway': ['n8n playbook', 'n8n playbook'], 'n.case': ['Stored · case', 'Lưu · gắn case'], 'n.context': ['Context', 'Ngữ cảnh'],
  'n.model': ['Gemma verdict', 'Gemma kết luận'], 'n.validate': ['Guards & validation', 'Guard & kiểm tra'], 'n.report': ['Report saved', 'Lưu báo cáo'], 'n.review': ['Analyst review', 'Analyst review'],
  'n.route': ['Playbook route', 'Phân loại playbook'], 'n.telegram': ['Telegram', 'Telegram'], 'n.sent': ['sent', 'đã gửi'], 'n.notNeeded': ['not needed', 'không cần'],
  'n.ti': ['IOC reputation · n8n', 'Danh tiếng IOC · n8n'], 'n.noIoc': ['no public IP / hash', 'không có IP công khai / hash'], 'n.intel': ['TI candidates', 'Ứng viên TI'],
  'r.urgent': ['Urgent', 'Khẩn'], 'r.analyst_queue': ['Analyst queue', 'Chờ analyst'], 'r.benign': ['Benign', 'Hợp lệ'], 'r.not_assessed': ['Not assessed', 'Chưa đánh giá được'], 'n.newCase': ['new case {id}', 'case mới {id}'], 'n.joined': ['joined case {id}', 'gộp vào case {id}'],
  'n.entities': ['{n} entities', '{n} thực thể'], 'n.adjusted': ['verdict adjusted', 'đã điều chỉnh kết luận'], 'n.passed': ['passed', 'đạt'], 'n.pending': ['waiting', 'đang chờ'], 'n.queued': ['queued', 'đã xếp hàng'],
  'e.finding': ['finding JSON', 'finding JSON'], 'e.post': ['POST /api/alerts', 'POST /api/alerts'], 'e.alert': ['alert', 'alert'], 'e.result': ['result', 'kết quả'],
  'e.evidence': ['evidence', 'bằng chứng'], 'e.verdict': ['verdict JSON', 'JSON kết luận'], 'e.ok': ['checked', 'đã kiểm'], 'e.report': ['report', 'báo cáo'], 'e.notify': ['event', 'sự kiện'],
  'a.region': ['Local host · one GPU', 'Máy cục bộ · một GPU'], 'a.runtime': ['SOC runtime (Python)', 'SOC runtime (Python)'],
  'a.os': ['OpenSearch', 'OpenSearch'], 'a.osd': ['Security Analytics · Sigma', 'Security Analytics · Sigma'], 'a.n8n': ['n8n alert playbook', 'n8n alert playbook'], 'a.n8nd': ['validate · TI · route', 'kiểm tra · TI · phân loại'],
  'a.ti': ['TI providers', 'Nguồn TI'], 'a.tid': ['AbuseIPDB · VirusTotal', 'AbuseIPDB · VirusTotal'], 'a.notify': ['n8n notify', 'n8n notify'], 'a.notifyd': ['Telegram · errors', 'Telegram · lỗi'],
  'a.api': ['API & queue', 'API & hàng đợi'], 'a.apid': ['dedup · case grouping', 'chống trùng · gom case'],
  'a.triage': ['Triage worker', 'Worker phân loại'], 'a.triaged': ['checks + 1 model call', 'kiểm tra + 1 lượt model'], 'a.case': ['Case worker', 'Worker điều tra case'], 'a.cased': ['multi-alert cases', 'case nhiều alert'],
  'a.guard': ['Guards', 'Guard'], 'a.guardd': ['injection · approved source', 'injection · nguồn được phép'], 'a.model': ['Gemma 4 E4B', 'Gemma 4 E4B'], 'a.modeld': ['llama.cpp :8082', 'llama.cpp :8082'],
  'a.db': ['SQLite', 'SQLite'], 'a.dbd': ['alerts · cases · audit', 'alert · case · audit'], 'a.fts': ['Search index', 'Chỉ mục tìm kiếm'], 'a.ftsd': ['FTS5 · redacted', 'FTS5 · đã ẩn dữ liệu nhạy cảm'],
  'a.ui': ['Analyst console', 'Giao diện analyst'], 'a.uid': ['review · decide', 'review · quyết định'], 'a.tg': ['Telegram', 'Telegram'], 'a.tgd': ['alerts · case reports', 'alert · báo cáo case'],
  'a.rag': ['Assistant', 'Trợ lý'], 'a.ragd': ['answers with sources', 'trả lời có nguồn'],
  'ae.f': ['finding', 'finding'], 'ae.a': ['alert', 'alert'], 'ae.q': ['job', 'việc'], 'ae.p': ['prompt', 'prompt'], 'ae.v': ['verdict', 'kết luận'], 'ae.s': ['records', 'bản ghi'],
  'ae.r': ['read', 'đọc'], 'ae.i': ['index', 'lập chỉ mục'], 'ae.ret': ['retrieve', 'truy xuất'], 'ae.n': ['notify', 'thông báo'], 'ae.l': ['lookup', 'tra cứu'], 'ae.o': ['verdict', 'kết luận'], 'ae.c': ['case report', 'báo cáo case'],
  'pl.what': ['What this step does', 'Bước này làm gì'], 'pl.conclusion': ['AI conclusion', 'Kết luận của AI'], 'pl.recs': ['Suggested actions', 'Đề xuất xử lý'],
  'pl.cited': ['Evidence cited', 'Bằng chứng được trích'], 'pl.log': ['Processing log', 'Nhật ký xử lý'], 'pl.logIntro': ['Every decision, check and guard of this run, in order.', 'Mọi quyết định, bước kiểm tra và guard của phiên này, theo thứ tự.'],
  'pl.noConclusion': ['No valid AI conclusion for this run.', 'Phiên này chưa có kết luận AI hợp lệ.'], 'pl.caseRun': ['Case investigation run', 'Phiên điều tra case'],
  'pl.error': ['Stopped: {code}', 'Dừng: {code}'], 'pl.source': ['source alert', 'alert nguồn'],
  'np.finding': ['A Sigma rule in OpenSearch Security Analytics matched a log and produced a finding.', 'Một Sigma rule trong OpenSearch Security Analytics khớp log và sinh finding.'],
  'np.gateway': ['n8n received the finding, checked its shape and stored it in the runtime.', 'n8n nhận finding, kiểm tra cấu trúc rồi lưu vào runtime.'],
  'np.case': ['The runtime de-duplicated the alert and grouped it into a case (same entities / process chain / time window).', 'Runtime khử trùng lặp alert và gom vào case (cùng thực thể / chuỗi tiến trình / cửa sổ thời gian).'],
  'np.ti': ['n8n looked up public IPs (AbuseIPDB) and file hashes (VirusTotal). Private IPs are never sent out, so a lab alert often has nothing to look up.', 'n8n tra IP công khai (AbuseIPDB) và hash file (VirusTotal). IP nội bộ không được gửi ra ngoài, nên alert trong lab thường không có gì để tra.'],
  'np.context': ['The worker loaded the alert and its entities (host, account, IP, hash).', 'Worker nạp alert và các thực thể (host, tài khoản, IP, hash).'],
  'np.intel': ['Indicators the AI could choose to look up.', 'Các chỉ số AI có thể chọn để tra cứu.'],
  'np.model': ['The local model read the alert and every check result, then returned a verdict, an outcome and the evidence it relied on.', 'Model cục bộ đọc alert và toàn bộ kết quả kiểm tra, rồi trả về kết luận, kết quả hành vi và các bằng chứng làm căn cứ.'],
  'np.validate': ['Fixed rules check the answer: it must cite real event evidence; benign needs an approved change; scanners in an approved window are downgraded.', 'Luật cố định kiểm tra câu trả lời: phải trích bằng chứng sự kiện có thật; hợp lệ cần change đã duyệt; nguồn quét được phép bị hạ mức.'],
  'np.report': ['The verdict, priority and report were saved; the AI verdict is kept separate from the analyst decision.', 'Lưu kết luận, mức ưu tiên và báo cáo; kết luận AI tách riêng với quyết định của analyst.'],
  'np.route': ['n8n routed the result (urgent / analyst queue / benign / not assessed).', 'n8n phân loại kết quả (khẩn / chờ analyst / hợp lệ / chưa đánh giá được).'],
  'np.telegram': ['Urgent results are sent to Telegram, with a cooldown against repeats.', 'Kết quả khẩn được gửi Telegram, có thời gian chờ để không gửi lặp.'],
  'np.review': ['An analyst confirms or corrects the AI verdict. The AI never closes an alert.', 'Analyst xác nhận hoặc sửa kết luận AI. AI không bao giờ tự đóng alert.'],
  'c.ingest': ['Ingest', 'Tiếp nhận'], 'c.orch': ['Orchestration', 'Điều phối'], 'c.backend': ['Runtime', 'Runtime'], 'c.check': ['Check / guard', 'Kiểm tra / guard'], 'c.ai': ['AI model', 'Model AI'],
  'c.store': ['Storage', 'Lưu trữ'], 'c.people': ['Analyst / output', 'Analyst / đầu ra'],
});

const W = 176, H = 62, COL = 232, ROW = 96, PAD = 40;
const duration = ms => ms == null || Number.isNaN(ms) ? null : ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(1)} s`;
const CAT = ['ingest', 'orch', 'backend', 'check', 'ai', 'store', 'people'];

// Columns of nodes, laid out left to right; inside a column nodes run top-down. Edges connect node ids.
function layout(columns, groups = []) {
  const nodes = [], byId = {};
  columns.forEach((column, c) => column.nodes.forEach((node, r) => {
    const placed = { ...node, x: PAD + c * COL + (column.offset || 0), y: PAD + 40 + r * ROW + (column.top || 0), col: c };
    nodes.push(placed); byId[placed.id] = placed;
  }));
  const width = Math.max(...nodes.map(node => node.x + W)) + PAD, height = Math.max(...nodes.map(node => node.y + H)) + PAD + 10;
  const boxes = groups.map(group => {
    const members = group.ids.map(id => byId[id]).filter(Boolean);
    if (!members.length) return null;
    const x = Math.min(...members.map(n => n.x)) - (group.pad || 16), y = Math.min(...members.map(n => n.y)) - (group.pad || 16) - 14;
    return { ...group, x, y, w: Math.max(...members.map(n => n.x + W)) + (group.pad || 16) - x, h: Math.max(...members.map(n => n.y + H)) + (group.pad || 16) - y };
  }).filter(Boolean);
  return { nodes, byId, width, height, boxes };
}

function edgePath(a, b) {
  if (a.col === b.col) {   // same column: straight down (or up)
    const x = a.x + W / 2, y1 = a.y < b.y ? a.y + H : a.y, y2 = a.y < b.y ? b.y : b.y + H;
    return { d: `M ${x} ${y1} V ${y2}`, lx: x, ly: (y1 + y2) / 2 };
  }
  if (b.x > a.x) {          // forward: right side -> elbow in the gutter -> left side
    const sx = a.x + W, sy = a.y + H / 2, ex = b.x, ey = b.y + H / 2, mx = Math.round(ex - (COL - W) / 2);
    return { d: sy === ey ? `M ${sx} ${sy} H ${ex}` : `M ${sx} ${sy} H ${mx} V ${ey} H ${ex}`, lx: sy === ey ? (sx + ex) / 2 : mx, ly: sy === ey ? sy : (sy + ey) / 2 };
  }
  const sx = a.x + W / 2, sy = a.y + H, ex = b.x + W / 2, ey = b.y + H, low = Math.max(sy, ey) + 26;   // backward: under the cards
  return { d: `M ${sx} ${sy} V ${low} H ${ex} V ${ey}`, lx: (sx + ex) / 2, ly: low };
}

function Diagram({ graph, edges, selected, onSelect, live, current }) {
  const t = useT();
  const related = useMemo(() => {
    if (!selected) return null;
    const ids = new Set([selected]);
    edges.forEach(edge => { if (edge.from === selected) ids.add(edge.to); if (edge.to === selected) ids.add(edge.from); });
    return ids;
  }, [selected, edges]);
  const active = current || selected;
  return <svg className={`pl-svg ${live ? 'is-live' : ''}`} viewBox={`0 0 ${graph.width} ${graph.height}`} style={{ maxWidth: graph.width, minWidth: Math.round(graph.width * 0.86) }} role="img">
    <defs>
      <pattern id="pl-grid" width="32" height="32" patternUnits="userSpaceOnUse"><path d="M 32 0 L 0 0 0 32" className="pl-grid-line"/></pattern>
      <marker id="pl-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0 L10 5 L0 10 z" className="pl-arrowhead"/></marker>
    </defs>
    <rect width={graph.width} height={graph.height} fill="url(#pl-grid)"/>
    {graph.boxes.map(box => <g key={box.label} className={`pl-group is-${box.kind || 'zone'}`}><rect x={box.x} y={box.y} width={box.w} height={box.h} rx="12"/><text x={box.x + 12} y={box.y + 17}>{box.label}</text></g>)}
    {edges.map((edge, index) => {
      const a = graph.byId[edge.from], b = graph.byId[edge.to];
      if (!a || !b) return null;
      const { d, lx, ly } = edgePath(a, b);
      const dim = related && !(related.has(edge.from) && related.has(edge.to));
      const lit = current && (edge.to === current);
      return <g key={index} className={`pl-edge is-${edge.kind || 'default'} ${dim ? 'is-dim' : ''} ${lit ? 'is-lit' : ''}`} style={{ '--step': edge.step ?? index }}>
        <path d={d} className="pl-edge-under"/><path d={d} className="pl-edge-line" markerEnd="url(#pl-arrow)"/>
        <path d={d} className="pl-comet" pathLength="100"/>
        {edge.label && <g className="pl-edge-label" transform={`translate(${lx} ${ly})`}><rect x={-(edge.label.length * 3.1 + 7)} y="-9" width={edge.label.length * 6.2 + 14} height="18" rx="4"/><text textAnchor="middle" y="4">{edge.label}</text></g>}
      </g>;
    })}
    {graph.nodes.map(node => {
      const dim = related && !related.has(node.id);
      return <g key={node.id} className={`pl-node cat-${node.cat} is-${node.status || 'static'} ${dim ? 'is-dim' : ''} ${active === node.id ? 'is-active' : ''}`} transform={`translate(${node.x} ${node.y})`}
        onMouseDown={event => event.preventDefault()} onClick={() => onSelect(selected === node.id ? null : node.id)} tabIndex={0} role="button" aria-label={node.label}
        onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); onSelect(node.id); } }} style={{ '--step': node.step ?? 0 }}>
        <title>{node.sub ? `${node.label} — ${node.sub}` : node.label}</title>
        <rect width={W} height={H} rx="9" className="pl-card"/>
        <rect width="4" height={H - 16} x="0" y="8" rx="2" className="pl-cat-bar"/>
        {node.step != null && <g className="pl-step"><circle cx={W - 14} cy="14" r="9"/><text x={W - 14} y="18" textAnchor="middle">{node.step}</text></g>}
        <text x="14" y="25" className="pl-node-label">{node.label.length > 21 ? node.label.slice(0, 20) + '…' : node.label}</text>
        {node.sub && <text x="14" y="45" className="pl-node-sub">{node.sub.length > 27 ? node.sub.slice(0, 26) + '…' : node.sub}</text>}
        {node.status && node.status !== 'static' && <circle cx="14" cy={H - 8} r="0" className="pl-status"/>}
      </g>;
    })}
  </svg>;
}

// Flat facts as label/value rows; nested structures fall back to the generic field viewer.
const VALUE_LABELS = { verdict: v => VERDICT_LABELS[v] || v, ai_verdict: v => VERDICT_LABELS[v] || v };
const keyLabel = key => key.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase());
function Facts({ value }) {
  if (!value || typeof value !== 'object') return null;
  const rows = Object.entries(value).filter(([, v]) => v != null && v !== '' && !(Array.isArray(v) && !v.length));
  const flat = rows.every(([, v]) => typeof v !== 'object' || (Array.isArray(v) && v.every(x => typeof x !== 'object')));
  if (!flat) return <AnalystFields value={value} compact/>;
  return <dl className="pl-facts">{rows.slice(0, 14).map(([k, v]) => <div key={k}><dt>{keyLabel(k)}</dt><dd>{Array.isArray(v) ? v.join(', ') : VALUE_LABELS[k] ? VALUE_LABELS[k](v) : String(v)}</dd></div>)}</dl>;
}

function alertGraph(record, events, evidence, t) {
  const find = kind => events.find(event => event.kind === kind);
  const all = kind => events.filter(event => event.kind === kind);
  const normalized = record?.normalized || {};
  const correlated = find('case.correlated'), context = find('context.completed'), gate = find('enrichment.gate'), llmStart = find('llm.started');
  const decision = all('llm.decision').at(-1), validate = find('validation.completed'), saved = find('report.saved'), review = find('review.requested');
  const planned = find('enrichment.planned'), external = find('enrichment.external'), routed = all('playbook.routed').at(-1);
  const adjusted = record?.result?.controller?.verdict_adjustment || record?.result?.verdict_adjustment;
  const st = event => event ? (event.status === 'running' ? 'running' : event.status === 'failed' ? 'failed' : 'completed') : 'idle';
  const caseId = String(correlated?.data?.case_id || '').slice(0, 8);
  // One node per check: a run resumed after a restart or analysed again repeats its tools; show the last result and the count.
  const byTool = new Map();
  all('tool.finished').forEach(event => {
    const tool = event.data?.tool || String(event.node).replace(/^tool_/, '');
    byTool.set(tool, { event, runs: (byTool.get(tool)?.runs || 0) + 1 });
  });
  const checks = [...byTool].map(([tool, { event, runs }]) => {
    const item = evidence.filter(entry => entry.tool === tool).at(-1), summary = item ? checkSummary(item, t) : duration(event.data?.duration_ms);
    return { id: 'tool-' + tool, cat: 'check', label: NODE_LABELS['tool_' + tool] || tool, sub: runs > 1 ? `${summary || ''} · ×${runs}` : summary, status: event.status === 'completed' ? 'completed' : st(event), time: event.created_at, data: item?.data || event.data, item, detail: item ? checkSummary(item, t) : null };
  });
  // Reputation lookups: performed by the n8n playbook before triage; the runtime only offers them itself as a fallback.
  const reputation = (external?.data?.results || []).map(item => `${item.indicator}: ${item.error_code || item.detail || item.level}`);
  const ti = planned ? [{ id: 'ti', cat: 'orch', label: t('n.ti'), sub: reputation.length ? reputation.join(' · ') : planned.data?.lookups?.length ? t('n.pending') : planned.data?.cached ? `cache · ${planned.data.cached}` : t('n.noIoc'),
    status: external || !planned.data?.lookups?.length ? 'completed' : 'running', time: (external || planned).created_at, data: external?.data || planned.data }] : [];
  if (!planned && gate?.data?.candidates?.length) checks.push({ id: 'intel', cat: 'check', label: t('n.intel'), sub: gate.data.candidates.map(c => c.indicator).join(', '), status: 'completed', time: gate.created_at, data: gate.data });
  const enrich = [...ti, { id: 'context', cat: 'backend', label: t('n.context'), sub: context ? t('n.entities', { n: Object.values(context.data?.entities || {}).flat().length }) : null, status: st(context), time: context?.created_at, data: context?.data?.entities }, ...checks];
  const route = routed?.data?.route;
  const columns = [
    { nodes: [
      { id: 'finding', cat: 'ingest', label: t('n.finding'), sub: String(normalized.source_system || '').startsWith('opensearch') ? 'OpenSearch Security Analytics' : normalized.source_system, status: record ? 'completed' : 'idle', time: normalized.event_time, data: { rule: normalized.title, event_time: normalized.event_time } },
      { id: 'gateway', cat: 'orch', label: t('n.gateway'), sub: planned ? 'webhook · validate' : 'POST /api/alerts', status: record ? 'completed' : 'idle', time: record?.received_at },
      { id: 'case', cat: 'backend', label: t('n.case'), sub: correlated ? t(correlated.data?.method === 'new_alert' ? 'n.newCase' : 'n.joined', { id: caseId }) : null, status: st(correlated), time: correlated?.created_at, data: correlated?.data },
    ] },
    { nodes: enrich },
    { nodes: [{ id: 'model', cat: 'ai', label: t('n.model'), sub: decision ? `${VERDICT_LABELS[decision.data?.decision?.verdict] || ''} · ${duration(Date.parse(decision.created_at) - Date.parse(llmStart?.created_at)) || ''}` : null,
      status: decision ? 'completed' : llmStart ? 'running' : 'idle', time: decision?.created_at, data: decision?.data?.decision ? { verdict: decision.data.decision.verdict, attack_outcome: decision.data.decision.attack_outcome, model: llmStart?.data?.model } : null }], top: ROW },
    { nodes: [
      { id: 'validate', cat: 'check', label: t('n.validate'), sub: adjusted ? t('n.adjusted') : validate ? t('n.passed') : null, status: st(validate), time: validate?.created_at, data: adjusted || null },
      { id: 'report', cat: 'store', label: t('n.report'), sub: saved ? VERDICT_LABELS[saved.data?.ai_verdict] : null, status: st(saved), time: saved?.created_at },
    ], top: ROW / 2 },
    { nodes: [
      { id: 'route', cat: 'orch', label: t('n.route'), sub: route ? t('r.' + route) : null, status: routed ? 'completed' : 'idle', time: routed?.created_at, data: routed?.data },
      { id: 'telegram', cat: 'people', label: t('n.telegram'), sub: routed ? (routed.data?.notified ? t('n.sent') : t('n.notNeeded')) : null, status: routed?.data?.notified ? 'completed' : 'idle', time: routed?.created_at },
      { id: 'review', cat: 'people', label: t('n.review'), sub: record?.review_status === 'completed' ? VERDICT_LABELS[record.analyst_verdict] : t('n.pending'), status: record?.review_status === 'completed' ? 'completed' : review ? 'pending' : 'idle', time: review?.created_at },
    ] },
  ];
  let step = 1;
  columns.forEach(column => column.nodes.forEach(node => { if (node.status !== 'idle') node.step = step++; }));
  const edges = [
    { from: 'finding', to: 'gateway', label: t('e.finding') }, { from: 'gateway', to: 'case', label: t('e.post') }, { from: 'case', to: enrich[0].id, label: t('e.alert') },
    ...enrich.slice(1).map((node, index) => ({ from: enrich[index].id, to: node.id, kind: 'check' })),
    { from: enrich.at(-1).id, to: 'model', label: t('e.evidence'), kind: 'emphasis' }, { from: 'model', to: 'validate', label: t('e.verdict'), kind: 'emphasis' },
    { from: 'validate', to: 'report', kind: 'default' }, { from: 'report', to: 'route', label: t('ae.o') }, { from: 'route', to: 'telegram', kind: 'async' }, { from: 'telegram', to: 'review', kind: 'async' },
  ].map((edge, index) => ({ ...edge, step: index }));
  const graph = layout(columns, [
    { ids: ['finding', 'gateway', 'case'], label: t('g.ingest') }, { ids: enrich.map(n => n.id), label: t('g.enrich') },
    { ids: ['model'], label: t('g.ai'), kind: 'ai' }, { ids: ['validate', 'report'], label: t('g.store') }, { ids: ['route', 'telegram', 'review'], label: t('g.route') },
  ]);
  return { graph, edges };
}

function archGraph(t) {
  const columns = [
    { nodes: [{ id: 'os', cat: 'ingest', label: t('a.os'), sub: t('a.osd') }, { id: 'ti', cat: 'check', label: t('a.ti'), sub: t('a.tid') }], top: ROW / 2 },
    { nodes: [{ id: 'n8n', cat: 'orch', label: t('a.n8n'), sub: t('a.n8nd') }, { id: 'notify', cat: 'orch', label: t('a.notify'), sub: t('a.notifyd') }], top: ROW / 2 },
    { nodes: [{ id: 'api', cat: 'backend', label: t('a.api'), sub: t('a.apid') }, { id: 'triage', cat: 'backend', label: t('a.triage'), sub: t('a.triaged') }, { id: 'caseW', cat: 'backend', label: t('a.case'), sub: t('a.cased') }, { id: 'guard', cat: 'check', label: t('a.guard'), sub: t('a.guardd') }] },
    { nodes: [{ id: 'gemma', cat: 'ai', label: t('a.model'), sub: t('a.modeld') }, { id: 'db', cat: 'store', label: t('a.db'), sub: t('a.dbd') }, { id: 'fts', cat: 'store', label: t('a.fts'), sub: t('a.ftsd') }], top: ROW / 2 },
    { nodes: [{ id: 'ui', cat: 'people', label: t('a.ui'), sub: t('a.uid') }, { id: 'rag', cat: 'people', label: t('a.rag'), sub: t('a.ragd') }, { id: 'tg', cat: 'people', label: t('a.tg'), sub: t('a.tgd') }], top: ROW / 2 },
  ];
  const edges = [
    { from: 'os', to: 'n8n', label: t('ae.f') }, { from: 'n8n', to: 'ti', label: t('ae.l'), kind: 'check' }, { from: 'n8n', to: 'api', label: t('ae.a') }, { from: 'api', to: 'triage', label: t('ae.q') },
    { from: 'triage', to: 'gemma', label: t('ae.p'), kind: 'emphasis' }, { from: 'triage', to: 'guard', kind: 'check' }, { from: 'caseW', to: 'gemma', kind: 'emphasis' },
    { from: 'guard', to: 'db', label: t('ae.s') }, { from: 'db', to: 'fts', label: t('ae.i'), kind: 'async' }, { from: 'db', to: 'ui', label: t('ae.r') },
    { from: 'fts', to: 'rag', label: t('ae.ret') }, { from: 'api', to: 'notify', label: t('ae.c'), kind: 'async' }, { from: 'notify', to: 'tg', label: t('ae.n'), kind: 'async' },
  ].map((edge, index) => ({ ...edge, step: index }));
  const graph = layout(columns, [
    { ids: ['n8n', 'notify', 'api', 'triage', 'caseW', 'guard', 'gemma', 'db', 'fts'], label: t('a.region'), kind: 'region', pad: 30 },
    { ids: ['api', 'triage', 'caseW', 'guard'], label: t('a.runtime'), kind: 'security' },
  ]);
  return { graph, edges };
}

function Conclusion({ record, evidence }) {
  const t = useT();
  const result = record?.result || {}, assessment = result.assessment;
  if (!assessment) return <p className="pl-muted">{result.error_code ? t('pl.error', { code: result.error_code }) + (result.error_message ? ' — ' + result.error_message : '') : t('pl.noConclusion')}</p>;
  const byId = new Map(evidence.map(item => [item.evidence_id, item]));
  const cited = (assessment.evidence_refs || []).map(id => byId.get(id)).filter(Boolean)
    .map(item => item.tool === 'source_alert' ? t('pl.source') : toolName(item.tool, t));
  return <div className="pl-conclusion">
    <p>{assessment.summary}</p>
    {assessment.recommendations?.length > 0 && <><h4>{t('pl.recs')}</h4><ol>{assessment.recommendations.map((text, index) => <li key={index}>{text}</li>)}</ol></>}
    {cited.length > 0 && <p className="pl-muted">{t('pl.cited')}: {[...new Set(cited)].join(', ')}</p>}
  </div>;
}

function ProcessingLog({ events, evidence }) {
  const t = useT();
  const steps = useMemo(() => traceSteps(events, evidence, t), [events, evidence, t]);
  if (!steps.length) return null;
  return <ol className="pl-log">{steps.map((step, index) => <li key={index} className={`is-${step.status}`}><time>{formatTime(step.at, { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</time><span>{step.text}</span></li>)}</ol>;
}

export default function Pipeline({ initialRunId }) {
  const t = useT();
  const [runs, setRuns] = useState([]), [runId, setRunId] = useState(initialRunId || null), [mode, setMode] = useState('flow');
  const [query, setQuery] = useState(''), [level, setLevel] = useState('');
  const [record, setRecord] = useState(null), [events, setEvents] = useState([]), [evidence, setEvidence] = useState([]), [selected, setSelected] = useState(null), [error, setError] = useState('');
  const [live, setLive] = useState(() => !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches), [playing, setPlaying] = useState(false), [cursor, setCursor] = useState(0);
  const timer = useRef(null);
  useEffect(() => { api('/api/alerts?limit=200&sort=received_desc').then(value => { const list = items(value); setRuns(list); if (!initialRunId && list[0]) setRunId(list[0].run_id); }).catch(problem => setError(problem.message)); }, [initialRunId]);
  useEffect(() => { if (initialRunId) setRunId(initialRunId); }, [initialRunId]);
  useEffect(() => {
    if (!runId) return;
    let live = true; setSelected(null); setPlaying(false);
    Promise.all([api(`/api/runs/${runId}`), api(`/api/runs/${runId}/events`), api(`/api/runs/${runId}/evidence`).catch(() => [])]).then(([run, ev, evd]) => {
      if (!live) return; setRecord(run); setEvents(items(ev)); setEvidence(items(evd)); setError('');
    }).catch(problem => { if (live) setError(problem.message); });
    return () => { live = false; };
  }, [runId]);
  const { graph, edges } = useMemo(() => mode === 'flow' ? alertGraph(record, events, evidence, t) : archGraph(t), [mode, record, events, evidence, t]);
  const ordered = graph.nodes.filter(node => node.step != null).sort((a, b) => a.step - b.step);
  useEffect(() => {
    clearInterval(timer.current);
    if (!playing) return;
    setCursor(0);
    timer.current = setInterval(() => setCursor(value => { if (value + 1 >= ordered.length) { setPlaying(false); return value; } return value + 1; }), 1100);
    return () => clearInterval(timer.current);
  }, [playing, ordered.length]);
  const current = playing ? ordered[cursor]?.id : null;
  const focus = graph.byId[current || selected];
  const upstream = focus ? edges.filter(edge => edge.to === focus.id).map(edge => graph.byId[edge.from]).filter(Boolean) : [];
  const downstream = focus ? edges.filter(edge => edge.from === focus.id).map(edge => graph.byId[edge.to]).filter(Boolean) : [];
  const q = query.trim().toLowerCase();
  // Identical alerts (same rule, host and event time: a repeated delivery or one action logged many times) are one row.
  const visible = [];
  const groups = new Map();
  runs.filter(run => (!level || (effectivePriority(run) || 'p4') === level)
    && (!q || `${run.normalized?.title} ${(run.normalized?.entities?.hosts || []).join(' ')} ${(run.normalized?.entities?.ips || []).join(' ')} ${run.source_ip || ''}`.toLowerCase().includes(q)))
    .forEach(run => {
      const key = [run.normalized?.title, run.normalized?.entities?.hosts?.[0], String(run.normalized?.event_time || '').slice(0, 16)].join('|');
      if (groups.has(key)) groups.get(key).count += 1;
      else { const entry = { run, count: 1 }; groups.set(key, entry); visible.push(entry); }
    });
  const first = events[0], last = events.at(-1), normalized = record?.normalized || {};
  return <div className={`pl ${mode === 'flow' ? 'has-picker' : ''}`}>
    {mode === 'flow' && <aside className="pl-picker">
      <input type="search" value={query} placeholder={t('pl.search')} onChange={event => setQuery(event.target.value)}/>
      <div className="pl-levels">{['', 'p1', 'p2', 'p3', 'p4'].map(value => <button type="button" key={value || 'all'} className={level === value ? 'active' : ''} onClick={() => setLevel(value)}>{value ? PRIORITY_LABELS[value] : t('pl.all')}</button>)}</div>
      <ul>{visible.map(({ run, count }) => <li key={run.run_id}><button type="button" className={run.run_id === runId ? 'active' : ''} onClick={() => setRunId(run.run_id)}>
        <Severity level={effectivePriority(run)} row={run}/><strong>{run.normalized?.title || 'Alert'}</strong>{count > 1 && <span className="pl-count" title={t('pl.same', { n: count })}>×{count}</span>}
        <small>{run.normalized?.entities?.hosts?.[0] || '—'} · {formatTime(run.normalized?.event_time || run.received_at, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })}</small>
      </button></li>)}{!visible.length && <li className="pl-muted">{t('pl.noAlerts')}</li>}</ul>
    </aside>}
    <div className="pl-main">
      <header className="pl-head">
        <div className="pl-seg" role="tablist">{[['flow', t('pl.flow')], ['arch', t('pl.arch')]].map(([id, label]) => <button type="button" role="tab" key={id} aria-selected={mode === id} className={mode === id ? 'active' : ''} onClick={() => { setMode(id); setSelected(null); setPlaying(false); }}>{label}</button>)}</div>
        <div className="pl-tools">
          {ordered.length > 0 && <button type="button" className="c-button" onClick={() => setPlaying(value => !value)}>{playing ? t('pl.stop') : '▶ ' + t('pl.play')}</button>}
          <label className="pl-toggle"><input type="checkbox" checked={live} onChange={event => setLive(event.target.checked)}/>{t('pl.live')}</label>
          {selected && <button type="button" className="c-button" onClick={() => setSelected(null)}>{t('pl.reset')}</button>}
        </div>
      </header>
      {error && <p className="c-error" role="alert">{error}</p>}
      {mode === 'flow' && record && <div className="pl-summary"><h2>{normalized.title}</h2><Severity level={effectivePriority({ ...record, ai_priority: record.result?.ai_priority?.priority })}/>{record.ai_verdict && <VerdictMark verdict={record.ai_verdict}/>}{first && last && <span className="pl-muted">{t('pl.took', { d: duration(Date.parse(last.created_at) - Date.parse(first.created_at)) })}</span>}</div>}
      {mode === 'flow' && !runId ? <p className="pl-muted">{t('pl.pick')}</p> : <div className="pl-stage">
        <div className="pl-canvas"><Diagram graph={graph} edges={edges} selected={selected} onSelect={id => { setPlaying(false); setSelected(id); }} live={live} current={current}/></div>
        <div className="pl-legend">{CAT.map(cat => <span key={cat}><i className={`cat-${cat}`}/>{t('c.' + cat)}</span>)}</div>
        {focus && <aside className="pl-detail"><div className="pl-detail-main">
          <div className="pl-detail-head">{focus.step != null && <span className="pl-badge">{t('pl.step', { n: focus.step })}</span>}<h3>{focus.label}</h3></div>
          {!focus.item && t('np.' + focus.id) !== 'np.' + focus.id && <p className="pl-what"><b>{t('pl.what')}:</b> {t('np.' + focus.id)}</p>}
          <dl>{focus.status && focus.status !== 'static' && <><dt>{t('pl.status')}</dt><dd>{statusLabel(focus.status)}</dd></>}{focus.time && <><dt>{t('pl.time')}</dt><dd>{formatTime(focus.time)}</dd></>}{(focus.detail || focus.sub) && <><dt>{t('pl.result')}</dt><dd>{focus.detail || focus.sub}</dd></>}
            {upstream.length > 0 && <><dt>{t('pl.up')}</dt><dd>{upstream.map(node => node.label).join(', ')}</dd></>}{downstream.length > 0 && <><dt>{t('pl.down')}</dt><dd>{downstream.map(node => node.label).join(', ')}</dd></>}</dl></div>
          {!playing && (focus.item ? <div className="pl-detail-body"><EnrichmentDetail item={focus.item}/></div> : focus.id === 'model' && mode === 'flow' ? <div className="pl-detail-body"><Conclusion record={record} evidence={evidence}/></div> : focus.data ? <Facts value={focus.data}/> : null)}
        </aside>}
      </div>}
      {mode === 'flow' && record && <div className="pl-explain">
        <section className="pl-card"><h3>{record.scope === 'case' ? t('pl.caseRun') + ' · ' : ''}{t('pl.conclusion')}</h3><Conclusion record={record} evidence={evidence}/></section>
        <section className="pl-card"><h3>{t('pl.log')}</h3><p className="pl-muted">{t('pl.logIntro')}</p><ProcessingLog events={events} evidence={evidence}/></section>
      </div>}
    </div>
  </div>;
}
