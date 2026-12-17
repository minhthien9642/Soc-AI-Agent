import { useEffect, useRef, useState } from 'react';
import { api } from './api.js';
import Icon from './Icon.jsx';
import { addMessages, getLang, useT } from './i18n.js';
import './assistant2.css';

addMessages({
  'as.title': ['Assistant', 'Trợ lý'], 'as.askTitle': ['Ask AI', 'Hỏi AI'], 'as.new': ['New chat', 'Cuộc trò chuyện mới'], 'as.close': ['Close', 'Đóng'],
  'as.scope': ['Scope', 'Phạm vi'], 'as.clearScope': ['Remove scope', 'Bỏ phạm vi'], 'as.you': ['You', 'Bạn'],
  'as.intro': ['Ask about stored alerts and cases, or about SOC practice. Answers about your data cite the records they use.', 'Hỏi về cảnh báo, case đã lưu hoặc kiến thức SOC. Câu trả lời về dữ liệu luôn dẫn bản ghi được dùng.'],
  'as.placeholder': ['Ask about an alert, host, IP or case…', 'Hỏi về cảnh báo, host, IP hoặc case…'], 'as.send': ['Send', 'Gửi'], 'as.thinking': ['Looking it up…', 'Đang tra cứu…'],
  'as.sources': ['Sources ({n})', 'Nguồn ({n})'], 'as.openAlert': ['Open alert', 'Mở cảnh báo'], 'as.openCase': ['Open case', 'Mở case'],
  'as.denied': ['Your account needs the analyst review permission to use the assistant.', 'Tài khoản cần quyền analyst review để dùng trợ lý.'],
  'as.error': ['The assistant could not answer: {e}', 'Trợ lý chưa trả lời được: {e}'],
  'as.note.partial': ['Based on part of the stored data. Check the sources before acting.', 'Dựa trên một phần dữ liệu đã lưu. Kiểm tra nguồn trước khi xử lý.'],
  'as.note.none': ['No matching records were found.', 'Không tìm thấy bản ghi phù hợp.'],
  'as.note.model': ['The local model did not answer; the matching records are listed instead.', 'Model chưa trả lời được; danh sách bản ghi khớp được hiển thị thay thế.'],
  'as.note.readonly': ['The assistant only reads data. Use the case page to take action.', 'Trợ lý chỉ đọc dữ liệu. Thao tác xử lý thực hiện ở trang case.'],
  'as.q1': ['What needs my attention today?', 'Hôm nay có gì cần tôi xử lý?'], 'as.q2': ['Which hosts had malicious alerts, and why?', 'Host nào có cảnh báo độc hại, vì sao?'],
  'as.q3': ['List the cases from the last 2 days', 'Liệt kê các case trong 2 ngày qua'], 'as.q4': ['What should a Tier-1 analyst check before closing a false positive?', 'Tier-1 cần kiểm tra gì trước khi đóng một false positive?'],
  'as.s1': ['Summarise this scope with sources', 'Tóm tắt phạm vi này và dẫn nguồn'], 'as.s2': ['What evidence is still missing?', 'Còn thiếu bằng chứng gì?'],
  'k.alert': ['Alert', 'Cảnh báo'], 'k.case': ['Case', 'Case'], 'k.evidence': ['Check result', 'Kết quả kiểm tra'], 'k.review': ['Analyst review', 'Analyst review'],
  'k.note': ['Analyst note', 'Ghi chú analyst'], 'k.report': ['AI report', 'Báo cáo AI'], 'k.query': ['Database query', 'Truy vấn dữ liệu'], 'k.trace': ['Processing record', 'Bản ghi xử lý'], 'k.other': ['Record', 'Bản ghi'],
});
const KIND = { source_alert: 'k.alert', alert: 'k.alert', alert_record: 'k.alert', case_state: 'k.case', evidence: 'k.evidence', analyst_review: 'k.review', analyst_note: 'k.note',
  ai_report: 'k.report', store_query: 'k.query', store_aggregate: 'k.query', tool_execution_trace: 'k.trace' };

function noteFor(result, t) {
  const warnings = result.warnings || [];
  if (warnings.includes('read_only_action_denied')) return t('as.note.readonly');
  if (warnings.includes('no_sources')) return t('as.note.none');
  if (result.answer_origin === 'application_evidence_digest' || ['unavailable', 'busy', 'deadline_exceeded', 'truncated', 'http_error'].some(code => warnings.includes(code))) return t('as.note.model');
  if (result.mode === 'history' && result.answer_origin !== 'application_query' && result.answer_origin !== 'application_aggregate' && result.citations?.length) return t('as.note.partial');
  return '';
}

// "[S3]" markers become small numbered chips that point at the numbered source list.
function AnswerText({ text, order, onPick }) {
  const parts = String(text || '').split(/(\[S\d+\])/g);
  return <div className="as2-text">{parts.map((part, index) => {
    const match = part.match(/^\[(S\d+)\]$/);
    if (!match) return <span key={index}>{part.split(/(\*\*[^*]+\*\*)/g).map((piece, j) => /^\*\*[^*]+\*\*$/.test(piece) ? <strong key={j}>{piece.slice(2, -2)}</strong> : piece)}</span>;
    const n = order.indexOf(match[1]) + 1;
    return n ? <button type="button" key={index} className="as2-cite" onClick={() => onPick(match[1])}>{n}</button> : null;
  })}</div>;
}

function Answer({ message, go, t }) {
  const result = message.result || {}, citations = result.citations || [];
  const order = citations.map(source => source.id);
  const [open, setOpen] = useState(false), [focus, setFocus] = useState(null);
  const note = noteFor(result, t);
  const pick = id => { setOpen(true); setFocus(id); };
  return <div className="as2-answer">
    <AnswerText text={message.content} order={order} onPick={pick}/>
    {note && <p className="as2-note">{note}</p>}
    {citations.length > 0 && <div className="as2-sources">
      <button type="button" className="as2-sources-toggle" aria-expanded={open} onClick={() => setOpen(value => !value)}>{t('as.sources', { n: citations.length })}<Icon name="arrow" size={13} style={{ transform: open ? 'rotate(90deg)' : 'none' }}/></button>
      {open && <ol className="as2-source-list">{citations.map((source, index) => <li key={source.id + index} className={focus === source.id ? 'is-focus' : ''}>
        <span className="as2-num">{index + 1}</span>
        <div><strong>{source.title || t('k.other')}</strong><small>{t(KIND[source.kind] || 'k.other')}{source.excerpt ? ' · ' + String(source.excerpt).replace(/\s+/g, ' ').slice(0, 160) : ''}</small></div>
        <span className="as2-links">{source.run_id && source.run_scope !== 'case' && <button type="button" onClick={() => go('alerts', { runId: source.run_id, period: 'all', view: 'all' })}>{t('as.openAlert')}</button>}{source.case_id && <button type="button" onClick={() => go('cases', { caseId: source.case_id })}>{t('as.openCase')}</button>}</span>
      </li>)}</ol>}
    </div>}
  </div>;
}

export default function AnalystAssistant({ identity, go, active = true, initialContext = {}, embedded = false, onClose }) {
  const t = useT();
  const [messages, setMessages] = useState([]), [draft, setDraft] = useState(''), [busy, setBusy] = useState(false), [error, setError] = useState('');
  const [scope, setScope] = useState({}), [scopeName, setScopeName] = useState('');
  const bottom = useRef(null), request = useRef(null);
  const canAsk = identity?.permissions?.includes('review');
  useEffect(() => {
    const next = { case_id: initialContext.caseId || undefined, run_id: initialContext.runId || undefined, host: initialContext.host || undefined };
    if (next.case_id || next.run_id || next.host) { setScope(next); setMessages([]); setScopeName(initialContext.title || ''); }
  }, [initialContext.caseId, initialContext.runId, initialContext.host]);
  useEffect(() => {
    if (!scope.run_id && !scope.case_id) return;
    let live = true;
    api(scope.run_id ? `/api/runs/${scope.run_id}` : `/api/cases/${scope.case_id}`).then(value => { if (live) setScopeName(value.normalized?.title || value.title || ''); }).catch(() => {});
    return () => { live = false; };
  }, [scope.run_id, scope.case_id]);
  useEffect(() => { if (active) bottom.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' }); }, [messages.length, busy, active]);
  useEffect(() => { if (!active) request.current?.abort(); }, [active]);
  const ask = async text => {
    const message = String(text || '').trim();
    if (!message || busy) return;
    setDraft(''); setError(''); setBusy(true);
    const history = messages.slice(-8).map(item => ({ role: item.role, content: item.content.slice(0, 3000),
      source_refs: (item.result?.citations || []).slice(0, 8).filter(source => /^S[1-9][0-9]*$/.test(source.id)).map(source => Object.fromEntries(['id', 'kind', 'case_id', 'run_id', 'evidence_id', 'snapshot_id'].filter(key => source[key] != null).map(key => [key, source[key]]))),
      ...(item.result?.answer_origin && /^[a-z_]{1,48}$/.test(item.result.answer_origin) ? { answer_origin: item.result.answer_origin } : {}) }));
    setMessages(value => [...value, { role: 'user', content: message }]);
    const controller = new AbortController(); request.current = controller;
    const filters = Object.fromEntries(Object.entries(scope).filter(([, value]) => value));
    try {
      const result = await api('/api/assistant/chat', { method: 'POST', body: JSON.stringify({ message, history, mode: 'auto', response_language: getLang(), filters }), signal: controller.signal });
      setMessages(value => [...value, { role: 'assistant', content: result.answer || '', result }]);
    } catch (problem) { if (problem.name !== 'AbortError') setError(t('as.error', { e: problem.message })); }
    finally { setBusy(false); }
  };
  const reset = () => { request.current?.abort(); setMessages([]); setError(''); };
  if (!canAsk) return <section className="as2 as2-denied"><p>{t('as.denied')}</p>{onClose && <button className="c-button" onClick={onClose}>{t('as.close')}</button>}</section>;
  const scoped = Object.values(scope).some(Boolean);
  const prompts = scoped ? [t('as.s1'), t('as.s2')] : [t('as.q1'), t('as.q2'), t('as.q3'), t('as.q4')];
  return <section className={`as2 ${embedded ? 'is-embedded' : ''}`}>
    <header className="as2-head">
      <h2>{embedded ? t('as.askTitle') : t('as.title')}</h2>
      {scoped && <span className="as2-scope" title={Object.values(scope).filter(Boolean).join(' · ')}>{t('as.scope')}: {scopeName || scope.host || String(scope.case_id || scope.run_id).slice(0, 8)}<button type="button" aria-label={t('as.clearScope')} onClick={() => { setScope({}); setScopeName(''); }}><Icon name="close" size={12}/></button></span>}
      <div className="as2-head-actions">{messages.length > 0 && <button type="button" className="c-button" onClick={reset}>{t('as.new')}</button>}{onClose && <button type="button" className="c-button" onClick={onClose}>{t('as.close')}</button>}</div>
    </header>
    <div className="as2-thread">
      {!messages.length && <div className="as2-empty"><p>{t('as.intro')}</p><div className="as2-prompts">{prompts.map(prompt => <button type="button" key={prompt} onClick={() => ask(prompt)}>{prompt}</button>)}</div></div>}
      {messages.map((message, index) => message.role === 'user'
        ? <div className="as2-user" key={index}><p>{message.content}</p></div>
        : <Answer key={index} message={message} go={go} t={t}/>)}
      {busy && <div className="as2-answer as2-busy"><span className="as2-dots"><i/><i/><i/></span>{t('as.thinking')}</div>}
      {error && <p className="c-error" role="alert">{error}</p>}
      <div ref={bottom}/>
    </div>
    <form className="as2-input" onSubmit={event => { event.preventDefault(); ask(draft); }}>
      <textarea rows={2} value={draft} placeholder={t('as.placeholder')} onChange={event => setDraft(event.target.value)} onKeyDown={event => { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); ask(draft); } }}/>
      <button type="submit" className="c-button primary" disabled={busy || !draft.trim()}>{t('as.send')}</button>
    </form>
  </section>;
}
