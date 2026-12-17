import { useEffect, useRef, useState } from 'react';
import { api, items, post } from './api.js';
import EnrichmentDetail from './EnrichmentDetail.jsx';
import { checkSummary, toolName } from './enrichment.js';
import Icon from './Icon.jsx';
import { displayScalar } from './analystPresentation.js';
import { NODE_LABELS, VERDICT_LABELS, statusLabel } from './graph.js';
import { addMessages, formatTime, useT } from './i18n.js';
import { Severity, VerdictMark } from './Marks.jsx';
import { effectivePriority } from './triage.js';
import './alert-detail.css';

addMessages({
  'ad.review': ['Review', 'Review'], 'ad.updateReview': ['Update review', 'Cập nhật review'], 'ad.openCase': ['Open case', 'Mở case'],
  'ad.ask': ['Ask AI', 'Hỏi AI'], 'ad.more': ['More', 'Thêm'], 'ad.pipeline': ['Processing pipeline', 'Luồng xử lý'],
  'ad.copyRun': ['Copy run ID', 'Sao chép mã phiên'], 'ad.reanalyze': ['Re-analyse', 'Phân tích lại'], 'ad.cancel': ['Cancel analysis', 'Hủy phân tích'],
  'ad.tab.overview': ['Overview', 'Tổng quan'], 'ad.tab.checks': ['Checks ({n})', 'Kiểm tra ({n})'], 'ad.tab.history': ['History', 'Lịch sử'],
  'ad.description': ['Description', 'Mô tả'], 'ad.outcome': ['Outcome', 'Kết quả'], 'ad.actions': ['Suggested actions', 'Đề xuất xử lý'],
  'ad.gaps': ['Still unknown', 'Còn thiếu'], 'ad.pending': ['Analysis in progress…', 'Đang phân tích…'], 'ad.noResult': ['No valid analysis yet.', 'Chưa có kết quả phân tích hợp lệ.'],
  'ad.connection': ['Connection', 'Kết nối'], 'ad.process': ['Process', 'Tiến trình'], 'ad.detection': ['Detection', 'Phát hiện'],
  'ad.analyst': ['Analyst decision', 'Kết luận analyst'], 'ad.awaiting': ['Awaiting review', 'Chờ review'],
  'ad.notReviewed': ['Not reviewed yet. The AI only suggests; the analyst decides.', 'Chưa review. AI chỉ đề xuất, analyst quyết định.'],
  'f.sourceIp': ['Source IP', 'IP nguồn'], 'f.sourcePort': ['Source port', 'Port nguồn'], 'f.destIp': ['Destination IP', 'IP đích'], 'f.destPort': ['Destination port', 'Port đích'],
  'f.url': ['URL', 'URL'], 'f.method': ['Method', 'Method'], 'f.status': ['HTTP status', 'HTTP status'], 'f.ua': ['User agent', 'User agent'],
  'f.host': ['Host', 'Host'], 'f.user': ['User', 'Tài khoản'], 'f.image': ['Executable', 'Tệp thực thi'], 'f.parent': ['Parent process', 'Tiến trình cha'],
  'f.command': ['Command line', 'Dòng lệnh'], 'f.parentCommand': ['Parent command line', 'Dòng lệnh tiến trình cha'], 'f.guid': ['Process GUID', 'Process GUID'],
  'f.file': ['File', 'File'], 'f.hash': ['SHA-256', 'SHA-256'], 'f.target': ['Target process', 'Tiến trình bị truy cập'], 'f.access': ['Granted access', 'Quyền truy cập'],
  'f.logonType': ['Logon type', 'Kiểu đăng nhập'], 'f.registry': ['Registry key', 'Khóa registry'], 'f.ips': ['Other IPs', 'IP khác'],
  'f.rule': ['Rule', 'Rule'], 'f.ruleLevel': ['Rule level', 'Mức rule'], 'f.source': ['Source', 'Nguồn'], 'f.eventTime': ['Event time', 'Thời gian sự kiện'],
  'f.received': ['Received', 'Tiếp nhận'], 'f.attack': ['MITRE ATT&CK', 'MITRE ATT&CK'], 'f.action': ['Event', 'Sự kiện'],
  'ad.checksIntro': ['What the AI checked before deciding, and what each check found.', 'Những gì AI đã kiểm tra trước khi kết luận và kết quả của từng bước.'],
  'ad.noChecks': ['No checks recorded.', 'Chưa có bước kiểm tra nào.'],
  'ad.context': ['What the system gathered', 'Bối cảnh hệ thống đã thu thập'],
  'ad.contextIntro': ['Checks run before the AI decided. Open “Checks” for the full result of each.', 'Các bước chạy trước khi AI kết luận. Mở tab “Kiểm tra” để xem đầy đủ từng bước.'],
  'ad.noContext': ['No enrichment check ran for this alert.', 'Alert này chưa có bước làm giàu nào.'], 'ad.seeChecks': ['Details', 'Chi tiết'],
  'ad.priority': ['Why this priority', 'Vì sao mức ưu tiên này'], 'ad.priorityRule': ['Rule priority', 'Mức theo rule'], 'ad.priorityNow': ['Current priority', 'Mức hiện tại'],
  'ad.assetCrit': ['Asset criticality', 'Mức quan trọng tài sản'], 'ad.adjusted': ['Guard changed the AI verdict', 'Guard đã điều chỉnh kết luận AI'],
  'ad.aiSuggests': ['AI suggests: {v}', 'AI đề xuất: {v}'],
  'pr.blocked': ['AI: malicious, but the attempt was blocked', 'AI: độc hại nhưng hành vi đã bị chặn'],
  'pr.malicious': ['AI: malicious; executed/attempted or outcome unknown', 'AI: độc hại; đã thực thi/đã thử hoặc chưa rõ kết quả'],
  'pr.maliciousCritical': ['AI: malicious on a critical asset', 'AI: độc hại trên tài sản quan trọng'],
  'pr.lowRule': ['AI: malicious, raised from a low-severity rule', 'AI: độc hại, được nâng từ rule mức thấp'],
  'pr.inconclusive': ['AI: needs verification; one level below the rule, still queued for an analyst', 'AI: cần xác minh; thấp hơn rule một bậc, vẫn chờ analyst'],
  'pr.benign': ['AI: benign, backed by an approved change', 'AI: hợp lệ, có change đã duyệt làm căn cứ'],
  'pr.none': ['No AI assessment; rule priority kept', 'Chưa có đánh giá AI; giữ mức của rule'],
  'h.received': ['Alert received', 'Nhận cảnh báo'], 'h.case': ['Linked to case {id}', 'Gắn vào case {id}'], 'h.assessed': ['AI assessment: {v}', 'AI đánh giá: {v}'],
  'h.reassessed': ['Re-analysed: {v}', 'Phân tích lại: {v}'], 'h.reviewed': ['Analyst review: {v}', 'Analyst review: {v}'], 'h.running': ['AI analysis running', 'AI đang phân tích'],
  'rv.title': ['Record review', 'Ghi nhận review'], 'rv.verdict': ['Decision', 'Kết luận'], 'rv.note': ['Reason', 'Căn cứ'], 'rv.save': ['Save review', 'Lưu review'],
  'rv.saving': ['Saving…', 'Đang lưu…'], 'rv.cancel': ['Cancel', 'Hủy'],
  'o.attempted': ['Executed or attempted', 'Đã thực thi / đã thử'], 'o.succeeded': ['Succeeded', 'Thành công'], 'o.blocked': ['Blocked', 'Đã bị chặn'],
  'o.unknown': ['Unknown', 'Chưa xác định'], 'o.not_applicable': ['Not applicable', 'Không áp dụng'],
  'lvl.critical': ['Critical', 'Nghiêm trọng'], 'lvl.high': ['High', 'Cao'], 'lvl.medium': ['Medium', 'Trung bình'], 'lvl.low': ['Low', 'Thấp'], 'lvl.informational': ['Info', 'Thông tin'],
});

const PRIORITY_REASONS = [['attempt blocked', 'pr.blocked'], ['on a critical asset', 'pr.maliciousCritical'], ['low-severity rule', 'pr.lowRule'],
  ['malicious, attempted', 'pr.malicious'], ['inconclusive', 'pr.inconclusive'], ['benign', 'pr.benign'], ['No AI assessment', 'pr.none']];
const priorityReason = (reason, t) => { const hit = PRIORITY_REASONS.find(([needle]) => String(reason || '').includes(needle)); return hit ? t(hit[1]) : reason || ''; };

const terminal = new Set(['completed', 'needs_context', 'failed', 'cancelled']);
const validTab = value => (['overview', 'checks', 'history'].includes(value) ? value : value === 'evidence' ? 'checks' : 'overview');
const TACTICS = { 'initial-access': 'Initial Access', execution: 'Execution', persistence: 'Persistence', 'privilege-escalation': 'Privilege Escalation',
  'defense-evasion': 'Defense Evasion', 'defense-impairment': 'Defense Evasion', 'credential-access': 'Credential Access', discovery: 'Discovery',
  'lateral-movement': 'Lateral Movement', collection: 'Collection', 'command-and-control': 'Command and Control', exfiltration: 'Exfiltration',
  impact: 'Impact', reconnaissance: 'Reconnaissance' };

export function attackTags(raw) {
  const tags = raw?.sigma_rule?.tags || [];
  return (Array.isArray(tags) ? tags : [tags]).map(String).filter(tag => tag.startsWith('attack.')).map(tag => {
    const value = tag.slice(7);
    return /^t\d{4}/i.test(value) ? value.toUpperCase() : TACTICS[value] || value;
  });
}

function CopyButton({ value }) {
  const t = useT(), [done, setDone] = useState(false);
  const copy = async () => { try { await navigator.clipboard.writeText(String(value)); setDone(true); setTimeout(() => setDone(false), 1200); } catch { /* selecting the text still works */ } };
  return <button type="button" className={`ax-copy ${done ? 'is-done' : ''}`} onClick={copy} title={done ? t('common.copied') : t('common.copy')} aria-label={t('common.copy')}><Icon name="copy" size={14}/></button>;
}

function Field({ label, value, mono = false, wide = false }) {
  if (value == null || value === '' || (Array.isArray(value) && !value.length)) return null;
  const text = Array.isArray(value) ? value.join(', ') : String(value);
  return <div className={`ax-field ${wide ? 'is-wide' : ''}`}><dt>{label}</dt><dd><span className={mono ? 'ax-mono' : ''}>{text}</span><CopyButton value={text}/></dd></div>;
}

function CommandBlock({ label, value }) {
  if (!value) return null;
  return <div className="ax-field is-wide"><dt>{label}</dt><dd className="ax-command"><pre>{value}</pre><CopyButton value={value}/></dd></div>;
}

export { checkSummary };

export default function AlertOverview({ runId, identity, go, onRunChange, onRecordChange, initialTab = 'overview', onTabChange, navigation }) {
  const t = useT();
  const [record, setRecord] = useState(null), [report, setReport] = useState(null), [evidence, setEvidence] = useState([]);
  const [reviews, setReviews] = useState([]), [history, setHistory] = useState([]), [tab, setTab] = useState(() => validTab(initialTab));
  const [error, setError] = useState(''), [reload, setReload] = useState(0), [verdict, setVerdict] = useState('inconclusive'), [note, setNote] = useState('');
  const [busy, setBusy] = useState(false), [reviewOpen, setReviewOpen] = useState(false);
  const reviewForm = useRef(null);
  useEffect(() => setTab(validTab(initialTab)), [initialTab]);
  useEffect(() => {
    let live = true, timer;
    setRecord(null); setReport(null); setEvidence([]); setReviews([]); setError(''); setNote('');
    async function load() {
      try {
        const run = await api(`/api/runs/${runId}`); if (!live) return; setRecord(run);
        const [rep, ev] = await Promise.allSettled([api(`/api/runs/${runId}/report`), api(`/api/runs/${runId}/evidence`)]);
        if (!live) return;
        if (rep.status === 'fulfilled') { setReport(rep.value.json || rep.value); setReviews(rep.value.review_history || []); }
        if (ev.status === 'fulfilled') setEvidence(items(ev.value));
        if (!terminal.has(run.analysis_status)) timer = setTimeout(load, 2500);
      } catch (problem) { if (live) setError(problem.message); }
    }
    load(); return () => { live = false; clearTimeout(timer); };
  }, [runId, reload]);
  useEffect(() => {
    if (!record?.alert_id) return;
    let live = true;
    api(`/api/runs?limit=50&q=${encodeURIComponent(record.alert_id)}`).then(value => { if (live) setHistory(items(value).filter(run => run.alert_id === record.alert_id && run.scope !== 'case')); }).catch(() => {});
    return () => { live = false; };
  }, [record?.alert_id, reload]);
  useEffect(() => { if (reviewOpen) reviewForm.current?.querySelector('textarea')?.focus(); }, [reviewOpen]);
  const chooseTab = id => { setTab(id); onTabChange?.(id); };
  const saveReview = async event => {
    event.preventDefault(); setBusy(true);
    try { await post(`/api/runs/${runId}/review`, { verdict, note }); setReviewOpen(false); setReload(value => value + 1); onRecordChange?.(); }
    catch (problem) { setError(problem.message); } finally { setBusy(false); }
  };
  const control = async action => {
    setBusy(true); setError('');
    try { const value = await post(`/api/runs/${runId}/${action}`); if (action === 'reanalyze') onRunChange?.(value.run_id); else { setReload(value => value + 1); onRecordChange?.(); } }
    catch (problem) { setError(problem.message); } finally { setBusy(false); }
  };
  if (!record) return <article className="ax">{navigation}<div className="ax-panel ax-pad">{error ? <p className="c-error" role="alert">{error}</p> : <p className="ax-muted">{t('common.loading')}</p>}</div></article>;

  const normalized = record.normalized || {}, raw = normalized.raw || {}, entities = normalized.entities || {};
  const assessment = report?.assessment || record.result?.assessment;
  const active = !terminal.has(record.analysis_status);
  const level = effectivePriority({ ...record, ai_priority: record.result?.ai_priority?.priority });
  const tags = attackTags(raw);
  const checks = evidence.filter(item => item.tool !== 'source_alert');
  const aiPriority = record.result?.ai_priority || report?.ai_priority, adjustment = record.result?.verdict_adjustment || report?.verdict_adjustment;
  const sourceIp = raw.source_ip || raw.srcip || raw.logon_source_ip;
  const otherIps = (entities.ips || []).filter(ip => ip !== sourceIp && ip !== raw.destination_ip);
  const connection = [[t('f.sourceIp'), sourceIp], [t('f.sourcePort'), raw.source_port], [t('f.destIp'), raw.destination_ip],
    [t('f.destPort'), raw.destination_port], [t('f.method'), raw.http_method], [t('f.status'), raw.http_status]];
  const hasConnection = connection.some(([, value]) => value != null && value !== '') || raw.url || raw.user_agent;
  const hasProcess = raw.commandLine || raw.image || raw.target_image || raw.file_path || raw.target_filename || raw.registry_key;
  const latestReview = reviews[reviews.length - 1];
  const ordered = [...history].sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)));
  const timeline = [
    { at: record.received_at, text: t('h.received') },
    ...(record.case_id ? [{ at: record.received_at, text: t('h.case', { id: record.case_id.slice(0, 8) }), action: () => go('cases', { caseId: record.case_id }) }] : []),
    ...ordered.map((run, index) => ({ at: run.updated_at, text: ['queued', 'running'].includes(run.analysis_status) ? t('h.running')
      : t(index ? 'h.reassessed' : 'h.assessed', { v: VERDICT_LABELS[run.ai_verdict] || statusLabel(run.analysis_status) }), action: run.run_id !== runId ? () => onRunChange?.(run.run_id) : null })),
    ...reviews.map(item => ({ at: item.created_at, text: t('h.reviewed', { v: VERDICT_LABELS[item.analyst_verdict] || displayScalar(item.analyst_verdict) }), note: item.notes, who: item.analyst })),
  ].sort((a, b) => String(a.at).localeCompare(String(b.at)));
  const sourceName = String(normalized.source_system || record.source_system || '').startsWith('opensearch') ? 'OpenSearch Security Analytics' : (normalized.source_system || record.source_system);

  return <article className="ax" aria-label={normalized.title || 'Alert'}>
    {navigation}
    <header className="ax-panel ax-head">
      <div className="ax-head-row">
        <div className="ax-head-main">
          <h2>{normalized.title || 'Security alert'}</h2>
          <div className="ax-meta">
            <Severity level={level}/>
            {record.ai_verdict ? <VerdictMark verdict={record.ai_verdict}/> : <VerdictMark verdict="pending">{active ? t('ad.pending') : '—'}</VerdictMark>}
            <span>{record.review_status === 'completed' ? `${t('ad.analyst')}: ${VERDICT_LABELS[record.analyst_verdict] || ''}` : t('ad.awaiting')}</span>
            {(entities.hosts || []).length > 0 && <span>{entities.hosts.join(', ')}</span>}
            <span>{formatTime(normalized.event_time || record.received_at)}</span>
          </div>
        </div>
        <div className="ax-actions">
          {identity?.permissions?.includes('review') && !active && <button type="button" className="c-button primary" aria-expanded={reviewOpen} onClick={() => { setReviewOpen(value => !value); chooseTab('overview'); }}>{record.review_status === 'completed' ? t('ad.updateReview') : t('ad.review')}</button>}
          <button type="button" className="c-button" disabled={!record.case_id} onClick={() => go('cases', { caseId: record.case_id })}>{t('ad.openCase')}</button>
          {identity?.permissions?.includes('review') && <button type="button" className="c-button" onClick={() => go('assistant', { runId, caseId: record.case_id })}>{t('ad.ask')}</button>}
          <details className="ax-more"><summary>{t('ad.more')}</summary><div>
            <button type="button" onClick={() => go('execution', { runId })}>{t('ad.pipeline')}</button>
            <button type="button" onClick={() => navigator.clipboard?.writeText(runId)}>{t('ad.copyRun')}</button>
            {identity?.permissions?.includes('run_control') && <button type="button" disabled={busy} onClick={() => control(active ? 'cancel' : 'reanalyze')}>{active ? t('ad.cancel') : t('ad.reanalyze')}</button>}
          </div></details>
        </div>
      </div>
      <nav className="ax-tabs" role="tablist">{[['overview', t('ad.tab.overview')], ['checks', t('ad.tab.checks', { n: checks.length })], ['history', t('ad.tab.history')]].map(([id, title]) =>
        <button type="button" role="tab" key={id} aria-selected={tab === id} className={tab === id ? 'active' : ''} onClick={() => chooseTab(id)}>{title}</button>)}</nav>
    </header>
    {error && <p className="c-error" role="alert">{error}</p>}

    {tab === 'overview' && <div className="ax-grid">
      <div className="ax-col">
        {reviewOpen && <section className="ax-panel" ref={reviewForm}><div className="ax-panel-title"><h3>{t('rv.title')}</h3></div><form onSubmit={saveReview} className="ax-form ax-pad">
          {record.ai_verdict && <p className="ax-muted">{t('ad.aiSuggests', { v: VERDICT_LABELS[record.ai_verdict] || record.ai_verdict })}</p>}
          <label>{t('rv.verdict')}<select value={verdict} onChange={event => setVerdict(event.target.value)}>{['malicious', 'inconclusive', 'benign'].map(value => <option key={value} value={value}>{VERDICT_LABELS[value]}</option>)}</select></label>
          <label>{t('rv.note')}<textarea value={note} onChange={event => setNote(event.target.value)} required minLength={10} maxLength={8000} rows={3}/></label>
          <div className="ax-form-actions"><button type="submit" className="c-button primary" disabled={busy || note.trim().length < 10}>{busy ? t('rv.saving') : t('rv.save')}</button><button type="button" className="c-button" onClick={() => setReviewOpen(false)}>{t('rv.cancel')}</button></div>
        </form></section>}
        <section className="ax-panel">
          <div className="ax-panel-title"><h3>{t('ad.description')}</h3>{assessment?.attack_outcome && <span className="ax-muted">{t('ad.outcome')}: <b>{t('o.' + assessment.attack_outcome)}</b></span>}</div>
          <div className="ax-pad">
            <p className="ax-summary">{assessment?.summary || (active ? t('ad.pending') : t('ad.noResult'))}</p>
            {assessment?.recommendations?.length > 0 && <><h4>{t('ad.actions')}</h4><ol className="ax-list">{assessment.recommendations.map((text, index) => <li key={index}>{text}</li>)}</ol></>}
            {report?.missing_context?.length > 0 && <><h4>{t('ad.gaps')}</h4><ul className="ax-list ax-muted">{report.missing_context.map((item, index) => <li key={index}>{NODE_LABELS['tool_' + item.tool] || displayScalar(item.tool)}</li>)}</ul></>}
          </div>
        </section>
        <section className="ax-panel">
          <div className="ax-panel-title"><h3>{t('ad.context')}</h3><span className="ax-muted">{t('ad.contextIntro')}</span></div>
          {checks.length ? <ul className="ax-context">{checks.map(item => <li key={item.evidence_id}><strong>{toolName(item.tool, t)}</strong><span>{checkSummary(item, t)}</span>
            <button type="button" className="ax-link" onClick={() => chooseTab('checks')}>{t('ad.seeChecks')}</button></li>)}</ul> : <p className="ax-pad ax-muted">{t('ad.noContext')}</p>}
        </section>
        {hasConnection && <section className="ax-panel"><div className="ax-panel-title"><h3>{t('ad.connection')}</h3></div><dl className="ax-fields ax-pad">
          {connection.map(([label, value]) => <Field key={label} label={label} value={value} mono/>)}
          <Field label={t('f.url')} value={raw.url} mono wide/><Field label={t('f.ua')} value={raw.user_agent} wide/>
        </dl></section>}
        {hasProcess && <section className="ax-panel"><div className="ax-panel-title"><h3>{t('ad.process')}</h3></div><dl className="ax-fields ax-pad">
          <Field label={t('f.image')} value={raw.image || raw.process_name} mono/><Field label={t('f.parent')} value={raw.parentImage} mono/>
          <Field label={t('f.user')} value={raw.user || entities.users}/><Field label={t('f.guid')} value={raw.processGuid} mono/>
          <Field label={t('f.target')} value={raw.target_image} mono/><Field label={t('f.access')} value={raw.granted_access} mono/>
          <Field label={t('f.file')} value={raw.file_path || raw.target_filename} mono wide/><Field label={t('f.hash')} value={raw.file_hash_sha256} mono wide/>
          <Field label={t('f.registry')} value={raw.registry_key} mono wide/><Field label={t('f.logonType')} value={raw.logon_type}/>
          <CommandBlock label={t('f.command')} value={raw.commandLine}/>
          <CommandBlock label={t('f.parentCommand')} value={raw.parentCommandLine && raw.parentCommandLine !== raw.parentImage ? raw.parentCommandLine : null}/>
        </dl></section>}
      </div>
      <aside className="ax-col">
        <section className="ax-panel"><div className="ax-panel-title"><h3>{t('ad.detection')}</h3></div><dl className="ax-fields ax-pad is-stacked">
          <Field label={t('f.rule')} value={raw.sigma_rule?.title || normalized.title}/>
          <Field label={t('f.ruleLevel')} value={raw.severity || raw.sigma_rule?.level ? t('lvl.' + String(raw.severity || raw.sigma_rule?.level).toLowerCase()) : null}/>
          {tags.length > 0 && <div className="ax-field"><dt>{t('f.attack')}</dt><dd className="ax-tags">{tags.map(tag => <span key={tag}>{tag}</span>)}</dd></div>}
          <Field label={t('f.host')} value={entities.hosts}/><Field label={t('f.user')} value={entities.users}/>
          <Field label={t('f.ips')} value={otherIps}/><Field label={t('f.action')} value={raw.action}/>
          <Field label={t('f.source')} value={sourceName}/>
          <Field label={t('f.eventTime')} value={normalized.event_time ? formatTime(normalized.event_time) : null}/><Field label={t('f.received')} value={formatTime(record.received_at)}/>
        </dl></section>
        {(aiPriority || adjustment) && <section className="ax-panel"><div className="ax-panel-title"><h3>{t('ad.priority')}</h3></div><dl className="ax-fields ax-pad is-stacked">
          {aiPriority && <Field label={t('ad.priorityNow')} value={`${String(aiPriority.priority || '').toUpperCase()} · ${priorityReason(aiPriority.reason, t)}`}/>}
          {aiPriority && <Field label={t('ad.priorityRule')} value={String(aiPriority.source_priority || '').toUpperCase()}/>}
          {aiPriority?.asset_criticality && <Field label={t('ad.assetCrit')} value={String(aiPriority.asset_criticality).toUpperCase()}/>}
          {adjustment && <Field label={t('ad.adjusted')} value={`${VERDICT_LABELS[adjustment.from] || adjustment.from} → ${VERDICT_LABELS[adjustment.to] || adjustment.to}: ${adjustment.reason || ''}`}/>}
        </dl></section>}
        <section className="ax-panel"><div className="ax-panel-title"><h3>{t('ad.analyst')}</h3></div><div className="ax-pad">
          {record.review_status === 'completed' ? <><VerdictMark verdict={record.analyst_verdict}/>{latestReview?.notes && <p>{latestReview.notes}</p>}{latestReview && <small className="ax-muted">{latestReview.analyst} · {formatTime(latestReview.created_at)}</small>}</> : <p className="ax-muted">{t('ad.notReviewed')}</p>}
        </div></section>
      </aside>
    </div>}

    {tab === 'checks' && <section className="ax-panel"><div className="ax-panel-title"><h3>{t('ad.tab.checks', { n: checks.length })}</h3><span className="ax-muted">{t('ad.checksIntro')}</span></div>
      {checks.length ? <ul className="ax-checks">{checks.map(item => <li key={item.evidence_id}><details><summary><strong>{NODE_LABELS['tool_' + item.tool] || displayScalar(item.tool)}</strong><span>{checkSummary(item, t)}</span><time>{formatTime(item.fetched_at || item.created_at)}</time></summary><div className="ax-pad"><EnrichmentDetail item={item}/></div></details></li>)}</ul> : <p className="ax-pad ax-muted">{t('ad.noChecks')}</p>}
    </section>}

    {tab === 'history' && <section className="ax-panel"><div className="ax-panel-title"><h3>{t('ad.tab.history')}</h3></div>
      <ol className="ax-timeline">{timeline.map((entry, index) => <li key={index}><time>{formatTime(entry.at)}</time><div>{entry.action ? <button type="button" className="ax-link" onClick={entry.action}>{entry.text}</button> : <strong>{entry.text}</strong>}{entry.who && <small className="ax-muted"> · {entry.who}</small>}{entry.note && <p className="ax-muted">{entry.note}</p>}</div></li>)}</ol>
    </section>}
  </article>;
}
