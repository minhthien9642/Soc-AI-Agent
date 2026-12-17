import { localized } from './i18n.js';

export const NODE_LABELS = localized({
  en: { __start__: 'Start', __end__: 'End', intake: 'Alert received', normalize: 'Normalise', correlate: 'Link to case', enqueue: 'Store & queue',
    context: 'Collect context', plan: 'Plan checks', decide: 'AI assessment', policy: 'Tool policy', tool: 'Run check', validate: 'Validate verdict',
    report: 'Save report', review: 'Analyst review', complete: 'Done', dispatch: 'Dispatch', response_plan: 'Propose response', approval: 'Independent approval',
    response_verify: 'Verify external result', case_close: 'Resolve / close case', outbox: 'Handoff queue',
    tool_get_related_events: 'Related logs', tool_get_process_chain: 'Process chain', tool_get_asset_authorization: 'Approved-change check',
    tool_retrieve_playbook: 'Playbook', tool_lookup_indicator: 'IOC reputation', tool_get_event_timeline: 'Event timeline',
    tool_query_siem_logs: 'OpenSearch query', tool_inspect_web_request: 'URL analysis', tool_get_finding_documents: 'Finding source logs',
    tool_inspect_encoded_command: 'Decode command', tool_lookup_security_reference: 'Security reference' },
  vi: { __start__: 'Bắt đầu', __end__: 'Kết thúc', intake: 'Nhận cảnh báo', normalize: 'Chuẩn hóa', correlate: 'Liên kết case', enqueue: 'Lưu & xếp hàng',
    context: 'Thu thập ngữ cảnh', plan: 'Lập kế hoạch kiểm tra', decide: 'AI đánh giá', policy: 'Kiểm soát tool', tool: 'Chạy kiểm tra', validate: 'Xác minh kết luận',
    report: 'Lưu báo cáo', review: 'Analyst review', complete: 'Hoàn tất', dispatch: 'Giao việc', response_plan: 'Đề xuất phản ứng', approval: 'Phê duyệt độc lập',
    response_verify: 'Xác minh kết quả ngoài', case_close: 'Xử lý / đóng case', outbox: 'Hàng đợi chuyển giao',
    tool_get_related_events: 'Log liên quan', tool_get_process_chain: 'Chuỗi tiến trình', tool_get_asset_authorization: 'Kiểm tra thay đổi đã duyệt',
    tool_retrieve_playbook: 'Playbook', tool_lookup_indicator: 'Danh tiếng IOC', tool_get_event_timeline: 'Timeline sự kiện',
    tool_query_siem_logs: 'Truy vấn OpenSearch', tool_inspect_web_request: 'Phân tích URL', tool_get_finding_documents: 'Log gốc của finding',
    tool_inspect_encoded_command: 'Giải mã lệnh', tool_lookup_security_reference: 'Tài liệu bảo mật' },
});

export const STATUS_LABELS = localized({
  en: { queued: 'Queued', running: 'Running', completed: 'Completed', needs_context: 'Needs verification', failed: 'Failed', cancelled: 'Cancelled',
    pending: 'Pending', in_review: 'In review', denied: 'Denied', skipped: 'Skipped', started: 'Running', success: 'Succeeded', error: 'Error',
    timeout: 'Timed out', allowed: 'Allowed', idle: 'Not reached', interrupted: 'Interrupted', recorded: 'Recorded', awaiting_review: 'Awaiting review',
    pending_delivery: 'Awaiting handoff', ready: 'Ready', unavailable: 'Unavailable', routed: 'Routed', leased: 'Handing off', deadletter: 'Needs retry',
    delivered: 'Receipt recorded', new: 'New', triaging: 'Triaging', investigating: 'Investigating', awaiting_context: 'Awaiting context',
    contained: 'Contained', resolved: 'Resolved', closed: 'Closed' },
  vi: { queued: 'Đang chờ', running: 'Đang chạy', completed: 'Hoàn tất', needs_context: 'Chờ xác minh', failed: 'Lỗi xử lý', cancelled: 'Đã hủy',
    pending: 'Đang chờ', in_review: 'Đang review', denied: 'Bị từ chối', skipped: 'Bỏ qua', started: 'Đang chạy', success: 'Thành công', error: 'Lỗi',
    timeout: 'Hết thời gian', allowed: 'Được phép', idle: 'Chưa đi qua', interrupted: 'Bị gián đoạn', recorded: 'Đã ghi nhận', awaiting_review: 'Chờ analyst review',
    pending_delivery: 'Chờ chuyển giao', ready: 'Sẵn sàng', unavailable: 'Chưa khả dụng', routed: 'Đã định tuyến', leased: 'Đang chuyển giao', deadletter: 'Cần xử lý lại',
    delivered: 'Có biên nhận', new: 'Mới', triaging: 'Đang phân loại', investigating: 'Đang điều tra', awaiting_context: 'Chờ bổ sung',
    contained: 'Đã cô lập', resolved: 'Đã xử lý', closed: 'Đã đóng' },
});

export const VERDICT_LABELS = localized({
  en: { malicious: 'Malicious', benign: 'Benign', inconclusive: 'Needs verification', merged: 'Merged' },
  vi: { malicious: 'Độc hại', benign: 'Hợp lệ', inconclusive: 'Cần xác minh', merged: 'Đã gộp' },
});
// Severity is shown in words; the p1..p4 codes stay internal (API, filters, SLA).
export const PRIORITY_LABELS = localized({
  en: { p1: 'Critical', p2: 'High', p3: 'Medium', p4: 'Low' },
  vi: { p1: 'Khẩn cấp', p2: 'Cao', p3: 'Trung bình', p4: 'Thấp' },
});
// Review deadlines configured in the runtime (operations.SLA_MINUTES).
export const PRIORITY_SLA = localized({
  en: { p1: 'review within 15 min', p2: 'review within 1 h', p3: 'review within 4 h', p4: 'review within 24 h' },
  vi: { p1: 'review trong 15 phút', p2: 'review trong 1 giờ', p3: 'review trong 4 giờ', p4: 'review trong 24 giờ' },
});
export const ISSUE_STATUSES = new Set(['failed', 'error', 'timeout', 'denied', 'interrupted']);

// This component map describes responsibilities, not observed run activity.
// Keep it independent of a selected case and never paint it with run statuses.
export const SYSTEM_COMPONENTS = [
  { id: 'source', label: 'Nguồn alert', category: 'NGUỒN DỮ LIỆU', position: { x: 0, y: 0 }, subtitle: 'SIEM / OpenSearch đẩy alert',
    description: 'Nguồn phát hiện gửi alert vào gateway. Hệ thống hiện nhận dữ liệu đẩy vào; sơ đồ không khẳng định có kết nối hay polling OpenSearch đang chạy.',
    steps: ['Nguồn phát hiện tạo alert.', 'Gửi envelope alert đến webhook n8n với thông tin xác thực.'], source: 'n8n/workflow generator · authenticated webhook' },
  { id: 'gateway', label: 'Gateway n8n', category: 'TÍCH HỢP', position: { x: 265, y: 0 }, subtitle: 'Xác thực · định tuyến · chuyển tiếp',
    description: 'Workflow n8n kiểm tra request và chuyển alert sang Python. n8n còn nhận báo cáo và chuyển giao công việc; không điều khiển vòng lặp suy luận của AI.',
    steps: ['Kiểm tra xác thực và cấu trúc request.', 'Gọi API intake Python.', 'Trả biên nhận bền vững; xử lý retry và định tuyến báo cáo.'], source: 'src/soc_runtime/n8n_workflow.py' },
  { id: 'intake_service', label: 'Python intake', category: 'TIẾP NHẬN', position: { x: 530, y: 0 }, subtitle: 'Chuẩn hóa · chống trùng · gắn case',
    description: 'Python xác thực, chuẩn hóa alert và chống trùng. Alert, case và phiên phân tích được ghi xuống SQLite trước khi trả thành công.',
    steps: ['Chuẩn hóa dữ liệu và mức ưu tiên theo rule.', 'Liên kết hoặc tạo case; nhận diện alert trùng.', 'Lưu run vào hàng đợi bền vững.'], source: 'src/soc_runtime/api.py · operations.py · store.py' },
  { id: 'storage', label: 'SQLite & hàng đợi', category: 'LƯU TRỮ & HÀNG ĐỢI', position: { x: 795, y: 0 }, subtitle: 'Case · run · evidence · trace · review',
    description: 'SQLite giữ từng event gốc, nhóm hành vi lặp và phiên bản case. Hàng đợi phân biệt triage alert với điều tra case; snapshot và trace được lưu để truy vết.',
    steps: ['Lưu từng event; gửi lại cùng identity dùng ACK cũ.', 'Gộp xử lý AI cho hành vi lặp, giữ số lần và nguồn.', 'Chụp snapshot khi nhận điều tra case; dữ liệu mới tạo phiên bản mới.'], source: 'src/soc_runtime/store.py · case_pipeline.py · operations.py' },
  { id: 'controller', label: 'Worker / LangGraph', category: 'ĐIỀU KHIỂN AGENT', position: { x: 265, y: 175 }, subtitle: 'Ngữ cảnh → quyết định → kiểm chứng',
    description: 'Worker tách triage alert ngắn với điều tra case có điều kiện. LangGraph điều khiển vòng tool hữu hạn trên snapshot; một lời gọi model đang chạy không bị ngắt giữa chừng.',
    steps: ['Triage alert: đánh giá ngắn, tối đa một lượt sửa format.', 'Case có trigger: snapshot → quyết định → policy → tool → observation.', 'Kiểm chứng, lưu báo cáo và giữ quyền review cho analyst.', 'Mở tab Trace để xem đúng các invocation đã xảy ra.'], source: 'src/soc_runtime/profiles.py · agent.py · case_pipeline.py' },
  { id: 'local_model', label: 'Model AI local', category: 'SUY LUẬN', position: { x: 0, y: 175 }, subtitle: 'Model được cấu hình · triage / điều tra',
    description: 'Model nhận ngữ cảnh đã giới hạn và trả quyết định có cấu trúc. Model chỉ đề xuất; Python kiểm soát việc gọi tool và analyst quyết định kết luận case.',
    steps: ['Nhận prompt, ngữ cảnh và danh mục tool được phép.', 'Đề xuất tool hoặc kết luận benign / malicious / inconclusive.', 'Kết quả model không tự trở thành kết luận của analyst.'], source: 'src/soc_runtime/models.py · localhost model API' },
  { id: 'safe_tools', label: 'Policy & tool chỉ đọc', category: 'THU THẬP BẰNG CHỨNG', position: { x: 265, y: 350 }, subtitle: 'Log · timeline · asset · playbook · IOC',
    description: 'Tool nằm trong allowlist. Python kiểm tra tham số, giới hạn và chính sách trước khi thực thi. Web tool chỉ hoạt động khi được cấu hình cho phép; không có tool chạy lệnh tùy ý.',
    steps: ['Tra sự kiện liên quan, timeline và process chain.', 'Tra asset / thay đổi được duyệt; đọc playbook.', 'Decode command chỉ để phân tích; không thực thi.', 'Tra IOC / tài liệu ngoài chỉ theo cấu hình và policy.'], source: 'src/soc_runtime/tools.py · agent.py' },
  { id: 'ai_report', label: 'Báo cáo phân loại AI', category: 'KẾT QUẢ HỖ TRỢ', position: { x: 530, y: 175 }, subtitle: 'Đề xuất · evidence · phần còn thiếu',
    description: 'Runtime kiểm tra cấu trúc và tham chiếu bằng chứng, lưu báo cáo và chuyển sang chờ analyst review. Lỗi kỹ thuật hoặc thiếu dữ liệu không được tự xem là benign.',
    steps: ['Kiểm tra đầu ra có cấu trúc và evidence_refs.', 'Lưu report, trace và trạng thái phân tích.', 'Đưa case vào luồng analyst; AI không tự đóng case.'], source: 'src/soc_runtime/agent.py · operations.py' },
  { id: 'analyst_case', label: 'Analyst L1 xử lý case', category: 'QUYẾT ĐỊNH CỦA ANALYST', position: { x: 795, y: 175 }, subtitle: 'Đọc evidence · review · cập nhật case',
    description: 'Analyst đối chiếu alert và bằng chứng, lưu kết luận review riêng với kết luận AI, nhận case, ghi chú và cập nhật trạng thái case theo quyền.',
    steps: ['Kiểm tra bằng chứng và phần ngữ cảnh còn thiếu.', 'Ghi review benign / malicious / inconclusive.', 'Cập nhật người xử lý, ưu tiên và trạng thái case.', 'Quyết định xử lý hoặc chuyển cấp theo quy trình SOC.'], source: 'viewer/src/Console.jsx · App.jsx · operations.py' },
  { id: 'analyst_rag', label: 'Trợ lý analyst / RAG', category: 'HỎI ĐÁP CHỈ ĐỌC', position: { x: 795, y: 350 }, subtitle: 'SQL / FTS5 → model → trả lời + nguồn',
    description: 'Luồng hỏi đáp riêng nhận câu hỏi, truy hồi dữ liệu đã xử lý từ SQLite, giới hạn ngữ cảnh và gọi model để trả lời kèm nguồn. Câu hỏi không cập nhật case.',
    steps: ['Tiếp nhận câu hỏi và phạm vi tìm kiếm.', 'SQL/FTS5 truy xuất đúng scope alert hoặc case đã lưu.', 'Model trả lời từ ngữ cảnh có trích nguồn; thiếu dữ liệu thì nêu rõ.', 'Yêu cầu điều tra case là thao tác riêng; chat không tự mở investigation.'], source: 'src/soc_runtime/rag.py · viewer/src/AnalystAssistant.jsx' },
];

export function createSystemMap(selectedId) {
  const nodes = SYSTEM_COMPONENTS.map(component => ({
    id: component.id, type: 'soc', position: component.position, selected: component.id === selectedId,
    data: { ...component, status: 'design', architecture: true, node: component.id },
  }));
  const paths = [
    ['source', 'gateway', 'Alert'], ['gateway', 'intake_service', 'API'],
    ['intake_service', 'storage', 'Ghi bền vững'], ['storage', 'controller', 'Worker nhận run'],
    ['controller', 'local_model', 'Prompt / quyết định', true],
    ['controller', 'safe_tools', 'Theo policy', true], ['controller', 'ai_report', 'Validate / report'],
    ['ai_report', 'analyst_case', 'Chờ review'], ['analyst_case', 'analyst_rag', 'Hỏi đáp + nguồn', true],
  ];
  const byId = new Map(nodes.map(node => [node.id, node]));
  const edges = paths.map(([source, target, label, bidirectional]) => {
    const handles = source === 'storage' && target === 'controller'
      ? { sourceHandle: 'source-bottom', targetHandle: 'target-top' }
      : edgeHandles(byId.get(source), byId.get(target));
    // Adjacent horizontal cards have intentionally small gaps. Put the
    // explanation in the inspector instead of hiding long labels under cards.
    const visibleLabel = ['storage', 'controller', 'analyst_case'].includes(source) && ['controller', 'safe_tools', 'analyst_rag'].includes(target) ? label : undefined;
    return { id: `system-${source}-${target}`, source, target, ...handles, label: visibleLabel, type: 'smoothstep',
      style: { stroke: 'var(--edge)', strokeWidth: 1.7 }, labelStyle: { fill: 'var(--text)', fontSize: 11 },
      labelBgStyle: { fill: 'var(--surface)', fillOpacity: 0.95 }, labelBgPadding: [7, 4],
      markerEnd: { type: 'arrowclosed', color: 'var(--edge)' },
      ...(bidirectional ? { markerStart: { type: 'arrowclosed', color: 'var(--edge)' } } : {}),
    };
  });
  // Shared read-only dependencies are routed outside the component rows:
  // right→right passes beside the right column; bottom→bottom passes below
  // the tool/RAG row, then up the empty space beneath the model card.
  for (const [target, side, label] of [['storage', 'right', 'Đọc SQLite'], ['local_model', 'bottom', 'Gọi model']]) {
    edges.push({ id: `system-rag-${target}`, source: 'analyst_rag', target,
      sourceHandle: `source-${side}`, targetHandle: `target-${side}`, type: 'smoothstep',
      pathOptions: { offset: 24, borderRadius: 7 }, label,
      data: { relationship: 'rag_dependency', readonly: true },
      style: { stroke: 'var(--info)', strokeWidth: 1.4, strokeDasharray: '5 5', opacity: 0.85 },
      labelStyle: { fill: 'var(--info)', fontSize: 10 },
      labelBgStyle: { fill: 'var(--surface)', fillOpacity: 0.97 }, labelBgPadding: [6, 3],
      markerEnd: { type: 'arrowclosed', color: 'var(--info)' },
    });
  }
  return { nodes, edges, steps: [] };
}

function edgeHandles(source, target) {
  const dx = target.position.x - source.position.x;
  const dy = target.position.y - source.position.y;
  const vertical = Math.abs(dy) > Math.abs(dx) * 0.55;
  return vertical
    ? { sourceHandle: `source-${dy >= 0 ? 'bottom' : 'top'}`, targetHandle: `target-${dy >= 0 ? 'top' : 'bottom'}` }
    : { sourceHandle: `source-${dx >= 0 ? 'right' : 'left'}`, targetHandle: `target-${dx >= 0 ? 'left' : 'right'}` };
}

export function nodeLabel(node) {
  return NODE_LABELS[node] || String(node || 'Sự kiện');
}

export function statusLabel(status) {
  return STATUS_LABELS[status] || status || '—';
}

export function eventStatus(event) {
  if (event.status) return event.status;
  const kind = event.kind || '';
  if (kind.endsWith('.started')) return 'running';
  if (kind.endsWith('.failed') || kind.endsWith('.error')) return 'failed';
  if (kind.endsWith('.denied')) return 'denied';
  if (kind.endsWith('.completed') || kind.endsWith('.finished')) return 'completed';
  return 'pending';
}

export function eventTitle(event) {
  const tool = [event.data?.tool_name, event.data?.tool].find(value => typeof value === 'string' && value);
  if (tool && (event.node === 'policy' || event.node === 'tool')) {
    return `${nodeLabel(event.node)} · ${tool}`;
  }
  return tool || event.data?.label || nodeLabel(event.node);
}

export function durationLabel(milliseconds) {
  if (!Number.isFinite(milliseconds) || milliseconds < 0) return '—';
  return milliseconds >= 1000 ? `${(milliseconds / 1000).toFixed(1)} s` : `${Math.round(milliseconds)} ms`;
}

export function groupSteps(events, analysisStatus) {
  const steps = new Map();
  for (const event of events) {
    if (!event.step_id) continue;
    const previous = steps.get(event.step_id);
    const stepEvents = [...(previous?.events || []), event];
    const first = stepEvents[0];
    const start = Date.parse(first.created_at);
    const end = Date.parse(event.created_at);
    const measured = event.data?.duration_ms ?? event.data?.observation?.duration_ms;
    // run.done describes the overall analysis, not whether report persistence failed.
    const status = event.kind === 'run.done' && previous ? previous.status : eventStatus(event);
    steps.set(event.step_id, {
      id: event.step_id, node: event.node || previous?.node,
      parent: event.parent_step_id ?? previous?.parent ?? null,
      events: stepEvents, latest: event, label: eventTitle(event), status,
      started_at: first.created_at, finished_at: status === 'running' ? null : event.created_at,
      duration_ms: Number.isFinite(measured) ? measured
        : stepEvents.length > 1 && Number.isFinite(start) && Number.isFinite(end) ? Math.max(0, end - start) : null,
    });
  }
  const terminal = analysisStatus && !['queued', 'running'].includes(analysisStatus);
  return [...steps.values()].map(step => {
    if (!['running', 'started', 'queued', 'pending'].includes(step.status)) return step;
    if (step.node === 'review') return { ...step, status: 'awaiting_review' };
    if (step.node === 'outbox') return { ...step, status: 'pending_delivery' };
    if (!terminal) return step;
    return { ...step, status: ['intake', 'normalize', 'correlate', 'enqueue', 'worker'].includes(step.node) ? 'recorded' : 'interrupted' };
  });
}

// Forward phases keep feedback edges visible without turning cycles into layout depth.
const PHASE = {
  __start__: 0, intake: 1, normalize: 2, correlate: 3, enqueue: 4,
  context: 5, plan: 6, decide: 7, policy: 8, tool: 9, validate: 11, report: 12,
  review: 13, response_plan: 14, approval: 15, response_verify: 16,
  case_close: 17, outbox: 18, complete: 19, __end__: 20,
};

function designLayout(records) {
  const agentOnly = !records.some(record => record.id === 'intake');
  if (agentOnly) {
    const main = {
      __start__: [0, 0], context: [1, 0], plan: [2, 0], decide: [3, 0], policy: [4, 0],
      tool: [4, 1], validate: [3, 1], report: [2, 1], __end__: [1, 1],
    };
    let toolIndex = 0;
    let extraIndex = 0;
    return records.map(record => {
      if (record.position && Number.isFinite(record.position.x) && Number.isFinite(record.position.y)) return record;
      const pair = main[record.id] || (record.id.startsWith('tool_')
        ? [toolIndex++ % 6, 2 + Math.floor((toolIndex - 1) / 6)]
        : [extraIndex++ % 4, 5 + Math.floor((extraIndex - 1) / 4)]);
      return { ...record, position: { x: pair[0] * 270, y: pair[1] * 150 } };
    });
  }
  const lanes = new Map();
  const usedPhases = [...new Set(records.map(record => PHASE[record.id]
    ?? (record.id.startsWith('tool_') ? 10 : 11)))].sort((a, b) => a - b);
  const phaseCounts = new Map();
  records.forEach(record => {
    const phase = PHASE[record.id] ?? (record.id.startsWith('tool_') ? 10 : 11);
    phaseCounts.set(phase, (phaseCounts.get(phase) || 0) + 1);
  });
  const rowOffsets = [0];
  for (let row = 0; row < Math.ceil(usedPhases.length / 5); row++) {
    const height = Math.max(...usedPhases.slice(row * 5, row * 5 + 5).map(phase => phaseCounts.get(phase))) * 132 + 120;
    rowOffsets.push(rowOffsets[row] + height);
  }
  return records.map(record => {
    if (record.position && Number.isFinite(record.position.x) && Number.isFinite(record.position.y)) return record;
    const phase = PHASE[record.id] ?? (record.id.startsWith('tool_') ? 10 : 11);
    const lane = lanes.get(phase) || 0;
    lanes.set(phase, lane + 1);
    const index = usedPhases.indexOf(phase);
    const row = Math.floor(index / 5);
    return { ...record, position: { x: (row % 2 ? 4 - index % 5 : index % 5) * 270, y: rowOffsets[row] + lane * 132 } };
  });
}

function invocationLayout(records) {
  // Each card is one real invocation. Parent IDs determine branching and depth;
  // chronological adjacency alone never creates a link or a shared tool stage.
  const byID=new Map(records.map(record=>[record.id,record]));
  const children=new Map(records.map(record=>[record.id,[]]));
  for(const record of records)if(byID.has(record.data.step.parent)&&record.data.step.parent!==record.id)children.get(record.data.step.parent).push(record.id);
  const depths=new Map(),rows=new Map(),visiting=new Set();let nextRow=0;
  const depth=id=>{if(depths.has(id))return depths.get(id);if(visiting.has(id))return 0;visiting.add(id);const parent=byID.get(id).data.step.parent;const value=byID.has(parent)&&parent!==id?depth(parent)+1:0;visiting.delete(id);depths.set(id,value);return value;};
  const place=id=>{if(rows.has(id))return rows.get(id);if(visiting.has(id))return null;visiting.add(id);const branch=children.get(id).map(place).filter(row=>row!==null);visiting.delete(id);const row=branch.length?(Math.min(...branch)+Math.max(...branch))/2:nextRow++;rows.set(id,row);return row;};
  records.filter(record=>!byID.has(record.data.step.parent)).forEach(record=>place(record.id));
  records.forEach(record=>place(record.id));
  const occupied=new Set();
  return records.map(record=>{const x=depth(record.id)*326;let y=rows.get(record.id)*182;while(occupied.has(`${x}:${y}`))y+=182;occupied.add(`${x}:${y}`);return {...record,position:{x,y}};});
}

export function createGraph(definition, events, mode, selectedId, filter = 'all', analysisStatus) {
  const steps = groupSteps(events, analysisStatus);
  let records;
  let relations;
  if (mode === 'expanded') {
    records = steps.map((step, index) => ({
      id: step.id, type: 'soc',
      data: { label: step.label, status: step.status,
        subtitle: `Lần ${index + 1} · ${durationLabel(step.duration_ms)}`, step, node: step.node },
    }));
    relations = steps.filter(step => step.parent).map(step => ({ source: step.parent, target: step.id }));
  } else {
    records = (definition?.nodes || []).map(node => {
      const matching = steps.filter(step => step.node === node.id);
      const last = matching.at(-1);
      const nodeEvents = events.filter(event => event.node === node.id);
      const latest = nodeEvents.at(-1);
      return {
        id: node.id, type: 'soc', position: node.position,
        data: { label: NODE_LABELS[node.id] || node.label || nodeLabel(node.id),
          status: ['__start__', '__end__'].includes(node.id) ? 'boundary' : last?.status || (latest ? eventStatus(latest) : 'idle'),
          subtitle: matching.length ? `${matching.length} lần · ${durationLabel(last?.duration_ms)}`
            : nodeEvents.length ? `${nodeEvents.length} sự kiện` : ['__start__', '__end__'].includes(node.id) ? 'Ranh giới · không có event riêng' : 'Chưa đi qua', node: node.id, step:last },
      };
    });
    relations = definition?.edges || [];
  }

  if (filter === 'executed') records = records.filter(record => record.data.status !== 'idle');
  if (filter === 'issues') records = records.filter(record => ISSUE_STATUSES.has(record.data.status));
  const ids = new Set(records.map(record => record.id));
  const nodes = (mode === 'expanded' ? invocationLayout(records) : designLayout(records))
    .map(node => ({ ...node, selected: node.id === selectedId }));
  const causalEdges = new Set(steps.filter(step => step.parent).map(step => {
    const parent = steps.find(candidate => candidate.id === step.parent);
    return `${parent?.node}->${step.node}`;
  }));
  const seen = new Set();
  const edges = relations.filter(edge => {
    const key = `${edge.source}->${edge.target}`;
    if (!ids.has(edge.source) || !ids.has(edge.target) || seen.has(key)) return false;
    seen.add(key);
    return true;
  }).map((edge, index) => {
    const traversed = mode === 'expanded' || causalEdges.has(`${edge.source}->${edge.target}`);
    const running = nodes.find(node => node.id === edge.target)?.data.status === 'running';
    const color = traversed ? 'var(--accent)' : 'var(--edge-possible)';
    return {
      id: `${edge.source}-${edge.target}-${index}`, source: edge.source, target: edge.target,
      ...edgeHandles(nodes.find(node => node.id === edge.source), nodes.find(node => node.id === edge.target)),
      type: 'default', animated: traversed && running, className:traversed?(running?'edge-running':'edge-traversed'):'edge-possible',
      label: edge.label || undefined,
      style: { stroke: color, strokeWidth: traversed ? 2 : 1.3,
        strokeDasharray: !traversed ? '5 5' : undefined },
      labelStyle: { fill: 'var(--muted)', fontSize: 10 }, labelBgStyle:{fill:'var(--surface)',fillOpacity:.97},
      markerEnd: { type: 'arrowclosed', color },
    };
  });
  return { nodes, edges, steps };
}
