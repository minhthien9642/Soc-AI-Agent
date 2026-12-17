import { L, B } from './i18n.js';
import { Severity } from './Marks.jsx';
import { useEffect, useRef, useState } from 'react';
import { api, items } from './api.js';
import { PRIORITY_LABELS, statusLabel } from './graph.js';
import CaseDetail from './CaseWorkspace.jsx';
import Icon from './Icon.jsx';
import Pagination from './Pagination.jsx';
import Sla from './Sla.jsx';
import IdTag from './IdTag.jsx';

const STATES = { new: L('Mới'), triaging: L('Đang phân loại'), investigating: L('Đang điều tra'), awaiting_context: L('Chờ bổ sung'), contained: L('Đã cô lập'), resolved: L('Đã xử lý'), closed: L('Đã đóng') };
const VIEWS = [['open',L('Đang mở')], ['overdue',L('Quá hạn')], ['unassigned',L('Chưa phân công')], ['mine',L('Của tôi')], ['all',L('Toàn bộ')]];
const when = value => value ? new Date(value).toLocaleString('vi-VN') : L('Chưa có');

export default function CaseList({ identity, go, initialCaseId, initialFilters = {}, onSelectionChange }) {
  const actorId = identity.subject || identity.user_id;
  const [owners, setOwners] = useState({ 'bootstrap-admin': 'Administrator' });
  useEffect(() => {
    let live = true;
    api('/api/users').then(value => { if (live) setOwners(Object.fromEntries([['bootstrap-admin', 'Administrator'], ...items(value).map(user => [user.user_id, user.display_name])])); }).catch(() => {});
    return () => { live = false; };
  }, [actorId]);
  const [q, setQ] = useState(initialFilters.q || '');
  const [search, setSearch] = useState(q);
  const [status, setStatus] = useState(initialFilters.status || '');
  const [priority, setPriority] = useState(initialFilters.priority || '');
  const [view, setView] = useState(initialFilters.view || 'open');
  const [offset, setOffset] = useState(Number(initialFilters.offset) || 0);
  const [selected, setSelected] = useState(initialCaseId || null);
  const [data, setData] = useState(null), [error, setError] = useState(''), [loading, setLoading] = useState(true), [version, setVersion] = useState(0);
  const [updated, setUpdated] = useState(null);
  const listScroll = useRef(0), firstRender = useRef(true), sync = useRef(onSelectionChange);
  sync.current = onSelectionChange;
  useEffect(() => setSelected(initialCaseId || null), [initialCaseId]);
  useEffect(() => {
    setQ(initialFilters.q || ''); setStatus(initialFilters.status || ''); setPriority(initialFilters.priority || '');
    setView(initialFilters.view || 'open'); setOffset(Number(initialFilters.offset) || 0);
  }, [initialFilters.q, initialFilters.status, initialFilters.priority, initialFilters.view, initialFilters.offset]);
  useEffect(() => { const timer = setTimeout(() => setSearch(q), 250); return () => clearTimeout(timer); }, [q]);
  useEffect(() => {
    sync.current?.({ caseId: selected || '', q, status, priority, view, offset, tab: initialFilters.tab || '' });
  }, [selected, q, status, priority, view, offset]);
  useEffect(() => {
    if (firstRender.current) { firstRender.current = false; return; }
    window.scrollTo({ top: selected ? 0 : listScroll.current, behavior: 'auto' });
  }, [selected]);
  useEffect(() => {
    if (selected) return;
    let live = true;
    const read = async () => {
      const params = new URLSearchParams({ limit: '25', offset: String(offset), q: search, status, priority, view: view === 'mine' ? 'open' : view });
      if (view === 'mine' && actorId) params.set('owner', actorId);
      try { const result = await api(`/api/cases?${params}`); if (live) { setData(result); setError(''); setUpdated(new Date()); } }
      catch (problem) { if (live) setError(problem.message); }
      finally { if (live) setLoading(false); }
    };
    setLoading(true); read(); const timer = setInterval(read, 15000);
    return () => { live = false; clearInterval(timer); };
  }, [selected, offset, search, status, priority, view, version, actorId]);
  const changeView = value => { setView(value); setStatus(''); setPriority(''); setOffset(0); };
  const open = id => { listScroll.current = window.scrollY; setSelected(id); };
  const rows = items(data), total = data?.total;
  if (selected) return <>
    <CaseDetail key={selected} id={selected} identity={identity} go={go} initialTab={initialFilters.tab} initialReportId={initialFilters.reportId} onTabChange={tab => sync.current?.({ caseId: selected, q, status, priority, view, offset, tab })} onClose={() => setSelected(null)}/>
  </>;
  return <section className="c-card soc-case-list">
    <header><div><h2>Case <span className="soc-inline-count">{total == null ? '—' : total.toLocaleString('vi-VN')}</span></h2></div><div className="soc-list-freshness"><button className="c-button" disabled={loading} onClick={() => setVersion(v => v + 1)}>{L("Làm mới")}</button></div></header>
    <div className="soc-saved-views" aria-label={L("Chế độ xem case")}>{VIEWS.filter(([id]) => id !== 'mine' || actorId).map(([id, title]) => <button key={id} className={view === id ? 'active' : ''} aria-pressed={view === id} onClick={() => changeView(id)}>{title}</button>)}</div>
    <div className="soc-case-filters"><label className="soc-search"><Icon name="search"/><input aria-label={L("Tìm case")} placeholder={L("Tìm tên hoặc mã case…")} value={q} maxLength={200} onChange={event => { setQ(event.target.value); setOffset(0); }}/></label><select aria-label={L("Trạng thái case")} value={status} onChange={event => { setStatus(event.target.value); setOffset(0); }}><option value="">{L("Mọi trạng thái")}</option>{Object.entries(STATES).map(([id, title]) => <option key={id} value={id}>{title}</option>)}</select><select aria-label={L("Ưu tiên case")} value={priority} onChange={event => { setPriority(event.target.value); setOffset(0); }}><option value="">{L("Mọi ưu tiên")}</option>{Object.entries(PRIORITY_LABELS).map(([id, title]) => <option key={id} value={id}>{title}</option>)}</select></div>
    {error && <div className="c-error" role="alert">{error}<button className="c-button" onClick={() => setVersion(v => v + 1)}>{L("Thử lại")}</button></div>}
    <div className="c-table-wrap"><table className="soc-cases-table"><thead><tr><th>Case</th><th>{L("Ưu tiên")}</th><th>{L("Trạng thái")}</th><th>Alert / review</th><th>{L("Phụ trách")}</th><th>{L("Thời hạn")}</th><th><span className="soc-sr-only">{L("Mở case")}</span></th></tr></thead><tbody>{rows.map(record => <tr key={record.case_id}>
      <td><button className="soc-case-open" onClick={() => open(record.case_id)}><strong>{record.title}</strong><small><IdTag label={L("Mã case")} id={record.case_id}/></small></button></td><td><Severity level={record.priority}/></td><td><span className={`c-pill c-${record.status}`}>{STATES[record.status] || statusLabel(record.status)}</span></td><td><strong>{record.alert_count} alert</strong><small>{record.pending_reviews ? B(`${record.pending_reviews} chờ review`, `${record.pending_reviews} awaiting review`) : L('Không có review chờ')}</small></td><td title={record.owner || ''}>{record.owner ? owners[record.owner] || record.owner_name || L('Đã phân công') : <span className="soc-muted">{L("Chưa phân công")}</span>}</td><td><Sla due={record.sla_due_at} breached={record.sla_breached}/></td><td><button className="soc-icon-button" aria-label={B(`Mở case ${record.title}`, `Open case ${record.title}`)} onClick={() => open(record.case_id)}><Icon name="arrow"/></button></td>
    </tr>)}</tbody></table>{!rows.length && <div className="soc-empty-state"><Icon name="cases" size={28}/><strong>{loading ? L('Đang tải case…') : L('Không có case trong phạm vi này')}</strong>{!loading && <button className="c-button" onClick={() => { changeView('all'); setQ(''); }}>{L("Xem toàn bộ case")}</button>}</div>}</div>
    <Pagination offset={offset} limit={25} total={total} unit="case" disabled={loading} onChange={setOffset}/>
  </section>;
}
