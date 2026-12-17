import { L } from './i18n.js';
// Presentation helpers only. Stored observations and analyst decisions remain separate.
const LABELS = {
  alert_id: L('Mã alert'), case_id: L('Mã case'), run_id: L('Mã phiên phân tích'), scope: L('Phạm vi'), workload: L('Loại công việc'),
  analysis_status: L('Trạng thái phân tích'), ai_verdict: L('Nhận định AI'), ai_verdict_unverified: L('Nhận định AI · chưa xác nhận'),
  analyst_verdict: L('Kết luận analyst'), review_status: L('Trạng thái review'), priority: L('Ưu tiên'), title: L('Sự kiện'),
  summary: L('Tóm tắt'), recommendations: L('Việc cần kiểm tra'), attack_outcome: L('Kết quả tấn công được ghi nhận'),
  source_system: L('Nguồn dữ liệu'), source_event_id: L('Mã sự kiện nguồn'), event_time: L('Thời gian sự kiện'),
  event_time_utc: L('Thời gian sự kiện (UTC)'), created_at: L('Tiếp nhận lúc'), updated_at: L('Cập nhật lúc'),
  generated_at: L('Báo cáo lúc'), fetched_at: L('Thu thập lúc'), ingested_at: L('Tiếp nhận lúc'),
  evidence_id: L('Mã bằng chứng'), evidence_refs: L('Bằng chứng tham chiếu'), tool: L('Kiểm tra đã thực hiện'),
  data_quality: L('Chất lượng dữ liệu'), usable: L('Có thể đối chiếu'), error_code: L('Vấn đề xử lý'), error_message: L('Chi tiết vấn đề'),
  data: L('Thông tin ghi nhận'), normalized: L('Sự kiện đã chuẩn hóa'), raw: L('Các trường từ nguồn'),
  hosts: L('Máy / thiết bị'), hostname: L('Máy / thiết bị'), hostnames: L('Tên máy'), ips: L('Địa chỉ IP'), ip: L('Địa chỉ IP'),
  domains: L('Tên miền'), hashes: L('Mã băm'), users: L('Tài khoản'), user: L('Tài khoản'), account: L('Tài khoản'),
  entities: L('Thực thể liên quan'), image: L('Tiến trình'), parentImage: L('Tiến trình cha'), commandLine: L('Dòng lệnh được log ghi nhận'),
  command_line: L('Dòng lệnh được log ghi nhận'), processGuid: L('Định danh tiến trình'), parentProcessGuid: L('Định danh tiến trình cha'),
  destinationIp: L('IP đích'), sourceIp: L('IP nguồn'), srcip: L('IP nguồn'), dstip: L('IP đích'), action: L('Hành động ghi nhận'),
  success: L('Trạng thái thành công từ nguồn'), bytesSent: L('Số byte gửi'), outcome: L('Kết quả ghi nhận'),
  name: L('Tên'), description: L('Mô tả'), message: L('Nội dung sự kiện'), rule: L('Quy tắc phát hiện'), agent: L('Thiết bị gửi log'),
  id: L('Định danh'), level: L('Mức phát hiện'), win: L('Sự kiện Windows'), eventdata: L('Trường sự kiện'),
  note: L('Ghi chú'), reason: L('Căn cứ'), resolution_note: L('Căn cứ xử lý case'), owner: L('Người phụ trách'), status: L('Trạng thái'),
  limitations: L('Giới hạn cần lưu ý'), missing_context: L('Thông tin còn thiếu'), assessment: L('Đánh giá'),
  first_event_at: L('Sự kiện đầu tiên'), last_event_at: L('Sự kiện gần nhất'), total_alerts: L('Tổng event trong case'),
  selected_alerts: L('Event đại diện đã đọc'), represented_alerts: L('Số lần xuất hiện được đại diện'), omitted_alerts: L('Event không gửi nguyên bản'),
  behavior_groups: L('Nhóm hành vi'), omitted_behavior_groups: L('Nhóm ngoài phạm vi lần này'), truncated: L('Phạm vi bị giới hạn'),
  snapshot_id: L('Mã snapshot'), snapshot_version: L('Phiên bản dữ liệu'), version: L('Phiên bản'), snapshot_coverage: L('Phạm vi bằng chứng'),
  coverage: L('Phạm vi dữ liệu'), repeat_group: L('Nhóm hành vi lặp'), alert_count: L('Số alert'), occurrence_count: L('Số lần xuất hiện'),
  representative_alert_id: L('Alert đại diện'), triage_disposition: L('Cách xử lý triage'), coalesced_repeat: L('Đã gộp xử lý AI'),
  queued: L('Chờ xử lý'), running: L('Đang xử lý'), failed: L('Chưa xử lý được'), completed: L('Hoàn tất'),
  started_at: L('Bắt đầu xử lý'), finished_at: L('Kết thúc xử lý'), duration_ms: L('Thời gian (ms)'),
  model_calls: L('Lượt gọi AI'), tool_attempts: L('Lượt kiểm tra'), recorded_tool_starts: L('Lượt tool thực sự bắt đầu'),
  recorded_tool_finishes: L('Lượt tool kết thúc'), recorded_denials: L('Kiểm tra bị từ chối'),
  queues: L('Hàng đợi'), expired_leases: L('Công việc cần phục hồi'), queue_wait_ms: L('Chờ hàng đợi (ms)'),
  execution_scope: L('Phạm vi của phiên'), response_actions_executed: L('Đã thực hiện phản ứng'), review_required: L('Cần analyst review'),
  external_delivery: L('Bàn giao bên ngoài'), routing_status: L('Trạng thái bàn giao'), route: L('Luồng bàn giao'),
  external_reference: L('Tham chiếu bên ngoài'), automatically_executed: L('Tự thực hiện'),
};

const VALUES = {
  benign: L('Có dấu hiệu hợp lệ'), malicious: L('Có dấu hiệu độc hại'), inconclusive: L('Chưa đủ bằng chứng'),
  unknown: L('Chưa xác định'), not_applicable: L('Không áp dụng'), attempted: L('Ghi nhận dấu hiệu thử thực hiện'),
  blocked: L('Nguồn ghi nhận đã chặn'), confirmed_compromise: L('Xâm nhập đã được xác nhận'),
  queued: L('Chờ worker'), running: L('Đang xử lý'), completed: L('Hoàn tất'), needs_context: L('Cần bổ sung thông tin'),
  failed: L('Lỗi xử lý'), cancelled: L('Đã hủy'), pending: L('Chờ review / xử lý'), ready: L('Sẵn sàng'),
  observed: L('Dữ liệu từ nguồn'), derived: L('Kết quả biến đổi dữ liệu'), partial: L('Dữ liệu một phần'),
  missing: L('Chưa có dữ liệu'), unavailable: L('Chưa truy cập được'), denied: L('Không được phép'), no_match: L('Không có bản ghi phù hợp'),
  alert: L('Một alert'), case: L('Snapshot của case'), alert_triage: 'Triage alert', case_investigation: L('Điều tra case'),
  legacy_alert: L('Phiên điều tra alert cũ'), coalesced_repeat: L('Gộp với hành vi đã nhận'), pending_triage: L('Chờ đánh giá'),
  assessed: L('Đã đánh giá'), event: L('Sự kiện'), event_evidence: L('Bằng chứng sự kiện'), context: L('Thông tin bổ sung'),
  // Giá trị "Hành động từ nguồn" / outcome: dịch sang tiếng Việt thay vì in thô key log.
  process_created: L('Tạo tiến trình'), process_create: L('Tạo tiến trình'), process_terminated: L('Kết thúc tiến trình'),
  ssh_login: L('Đăng nhập SSH'), ssh_logout: L('Đăng xuất SSH'), network_connection: L('Kết nối mạng'), dns_query: L('Truy vấn DNS'),
  file_created: L('Tạo tệp'), file_create: L('Tạo tệp'), file_deleted: L('Xóa tệp'), file_delete: L('Xóa tệp'), file_modified: L('Sửa tệp'),
  registry_set: L('Ghi giá trị registry'), registry_value_set: L('Ghi giá trị registry'), registry_key_created: L('Tạo khóa registry'),
  image_loaded: L('Nạp thư viện (DLL)'), scheduled_task: L('Tác vụ theo lịch'), service_installed: L('Cài đặt dịch vụ'),
  logon: L('Đăng nhập'), logout: L('Đăng xuất'), login: L('Đăng nhập'), logon_success: L('Đăng nhập thành công'),
  logon_failed: L('Đăng nhập thất bại'), login_failed: L('Đăng nhập thất bại'), account_locked: L('Khóa tài khoản'),
  success: L('Thành công'), failure: L('Thất bại'), allowed: L('Được cho phép'),
  not_configured: L('Chưa cấu hình'), queued_local: L('Đã lưu công việc bàn giao'), audit_only: L('Chỉ ghi nhận kiểm toán'),
  model_output_truncated: L('AI chưa trả lời xong trong giới hạn output'), evidence_validation_failed: L('Kết luận chưa khớp bằng chứng'),
  model_unavailable: L('Model chưa phản hồi hoặc hết thời gian'), invalid_model_output: L('AI trả lời chưa đúng cấu trúc'),
  prompt_budget_exceeded: L('Dữ liệu vượt ngân sách của lượt phân tích'), model_queue_timeout: L('Hết thời gian chờ model'),
  source_alert: L('Đối chiếu alert gốc'), get_asset_authorization: L('Đối chiếu tài sản và thay đổi đã duyệt'),
  get_process_chain: L('Đối chiếu cây tiến trình'), get_event_timeline: L('Dựng dòng thời gian'),
  query_siem_logs: L('Truy vấn log OpenSearch quanh cảnh báo'), inspect_web_request: L('Phân tích tham số URL'), get_finding_documents: L('Lấy log gốc khớp Sigma rule'),
  get_related_events: L('Tra sự kiện liên quan'), inspect_encoded_command: L('Đọc nội dung command mã hóa'),
  retrieve_playbook: L('Tra hướng dẫn điều tra'), lookup_indicator: L('Tra thông tin IOC'), lookup_security_reference: L('Tra tài liệu bảo mật'),
};

export function humanLabel(key) {
  return LABELS[key] || String(key).replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_.-]+/g, ' ').replace(/^./, c => c.toUpperCase());
}

export function displayScalar(value) {
  if (value === null || value === undefined || value === '') return L('Chưa có thông tin');
  if (value === true) return L('Có');
  if (value === false) return L('Không');
  if (typeof value === 'number') return new Intl.NumberFormat('vi-VN').format(value);
  return VALUES[value] || String(value);
}

export function decodeDisplayValue(value) {
  if (typeof value !== 'string') return value;
  const text = value.trim();
  if (/^[\[{]/.test(text)) {
    try { return JSON.parse(text); } catch { /* Excerpts may be incomplete. */ }
  }
  return value;
}

export function readableText(value) {
  const decoded = decodeDisplayValue(value);
  if (decoded !== value) return L('Nguồn chứa các trường dữ liệu; mở phần thông tin để đối chiếu.');
  return displayScalar(value);
}

export function summarizeEvidence(observation = {}) {
  return {
    title: displayScalar(observation.tool || L('Bằng chứng đã lưu')),
    quality: displayScalar(observation.data_quality),
    problem: observation.error_code ? displayScalar(observation.error_code) : null,
    usable: observation.usable !== false,
  };
}

export function moveWidget(order, source, target) {
  if (!Array.isArray(order) || !order.includes(source) || !order.includes(target) || source === target) return order;
  const next = order.filter(id => id !== source);
  next.splice(next.indexOf(target), 0, source);
  return next;
}

export function shiftWidget(order, source, direction) {
  if (!Array.isArray(order) || ![-1, 1].includes(direction)) return order;
  const index = order.indexOf(source), target = index + direction;
  if (index < 0 || target < 0 || target >= order.length) return order;
  const next = [...order];
  [next[index], next[target]] = [next[target], next[index]];
  return next;
}

export function alertPhase(run = {}) {
  if (run.analysis_status === 'queued') return L('Đã tiếp nhận · đang chờ worker');
  if (run.analysis_status === 'running') return L('Đang đọc bằng chứng và chờ AI đánh giá');
  if (run.analysis_status === 'failed') return L('Chưa tạo được đánh giá · cần analyst xem dữ liệu');
  if (run.analysis_status === 'needs_context') return run.ai_verdict ? L('Đã đánh giá · cần bổ sung bằng chứng') : L('Đã lưu · chưa có nhận định AI riêng');
  return displayScalar(run.analysis_status);
}

export function observedFacts(normalized = {}) {
  const wanted = new Map([
    ['commandline', L('Dòng lệnh được ghi nhận')], ['image', L('Tiến trình')], ['parentimage', L('Tiến trình cha')],
    ['user', L('Tài khoản')], ['username', L('Tài khoản')], ['destinationip', L('IP đích')], ['srcip', L('IP nguồn')],
    ['action', L('Hành động từ nguồn')], ['success', L('Thành công theo nguồn')], ['outcome', L('Kết quả từ nguồn')],
  ]);
  const found = [], seen = new Set();
  let visited = 0;
  function walk(value, path = '', depth = 0) {
    if (!value || typeof value !== 'object' || depth > 10 || ++visited > 3000) return;
    for (const [key, child] of Object.entries(value)) {
      const name = key.toLowerCase().replace(/[^a-z0-9]/g, '');
      if (/password|secret|authorization|cookie|token|privatekey/.test(name)) continue;
      const label = wanted.get(name);
      if (label && !seen.has(label) && child !== undefined && child !== null && typeof child !== 'object') {
        found.push({ label, value: child, path: path ? `${path}.${key}` : key });
        seen.add(label);
      }
      if (typeof child === 'object') walk(child, path ? `${path}.${key}` : key, depth + 1);
    }
  }
  walk(normalized.raw);
  return found;
}
