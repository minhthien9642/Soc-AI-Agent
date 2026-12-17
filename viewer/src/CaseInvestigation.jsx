import { L, B } from './i18n.js';
import { useState } from 'react';
import { post } from './api.js';
import { VERDICT_LABELS, statusLabel } from './graph.js';

const short = value => value ? String(value).slice(0, 8) : '—';
const when = value => value ? new Date(value).toLocaleString('vi-VN') : '—';

export default function CaseInvestigation({ caseData, identity, onUpdated, go }) {
  const [reason, setReason] = useState('');
  const [urgent, setUrgent] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const state = caseData.pipeline || {};
  const investigations = caseData.investigations || [];
  const canRun = identity?.permissions?.includes('run_control');
  const closed = ['closed', 'resolved'].includes(caseData.status);
  const submit = async event => {
    event.preventDefault();
    setBusy(true); setError(''); setNotice('');
    try {
      const result = await post(`/api/cases/${caseData.case_id}/investigate`, { reason: reason.trim(), urgent });
      setNotice(result.deferred === 'queue_full'
        ? L('Yêu cầu đã được lưu. Hệ thống sẽ xếp lịch điều tra khi hàng đợi có chỗ.')
        : result.coalesced ? L('Yêu cầu đã được gộp vào phiên điều tra đang chờ/chạy.') : L('Đã đưa điều tra case vào hàng đợi.'));
      setReason(''); onUpdated?.();
    } catch (problem) { setError(problem.message); }
    finally { setBusy(false); }
  };
  return <section className="c-case-investigation">
    <h3>{L("Điều tra case")}</h3>
    <div className="c-filters">
      <span>{state.distinct_alert_count ?? caseData.members?.length ?? 0} alert</span>
      <span>{state.behavior_groups ?? 0} {B('nhóm hành vi', 'behaviour groups')}</span>
      <span>{state.coalesced_count ?? 0} {B('lượt lặp đã gộp xử lý AI', 'repeats merged into one AI run')}</span>
      <span>{B('Phiên bản dữ liệu:', 'Data version:')} {state.content_version ?? 0}</span>
      <span>{B('Phiên bản đã phân tích:', 'Analysed version:')} {state.covered_version ?? 0}</span>
      {state.content_version > state.covered_version && <strong>{L("Có dữ liệu chưa được bao phủ")}</strong>}
      {state.active_run_id && <button type="button" className="c-button" onClick={() => go('execution', { runId: state.active_run_id })}>{L("Mở phiên đang chờ/chạy")}</button>}
    </div>
    {investigations.length ? <div className="c-stack">{investigations.slice(0, 20).map(run =>
      <button type="button" className="c-run-link" key={run.run_id} onClick={() => go('execution', { runId: run.run_id })}>
        <span>{B('Điều tra case', 'Case investigation')} · {short(run.run_id)}</span>
        <span>{statusLabel(run.analysis_status)}</span>
        <span>{VERDICT_LABELS[run.ai_verdict] || L('Chưa có nhận định AI')}</span>
        <small>{when(run.created_at)} · {run.snapshot_id ? `Snapshot ${short(run.snapshot_id)}` : L('Chưa chụp snapshot')}</small>
    </button>)}</div> : <p>{L("Chưa có phiên điều tra case.")}</p>}
    {canRun && !closed && <form className="c-case-investigation-form" onSubmit={submit}>
      <textarea aria-label={L("Lý do điều tra case")} value={reason} onChange={event => setReason(event.target.value)}
        minLength={8} maxLength={2000} rows={2} required placeholder={L("Câu hỏi cần làm rõ hoặc bằng chứng mới cần điều tra…")} />
      <button className="c-button primary" disabled={busy || reason.trim().length < 8}>{L("Yêu cầu điều tra case")}</button>
      <label className="c-urgent-option"><input type="checkbox" checked={urgent} onChange={event=>setUrgent(event.target.checked)}/> {L("Bỏ thời gian chờ gom thêm dữ liệu")}</label>
    </form>}
    {closed && <p>{L("Case đã đóng.")}</p>}
    {notice && <p role="status" className="c-callout">{notice}</p>}
    {error && <p role="alert" className="c-error">{error}</p>}
  </section>;
}
