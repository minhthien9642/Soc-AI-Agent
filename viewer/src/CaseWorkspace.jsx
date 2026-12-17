import { L, B } from './i18n.js';
import { Severity } from './Marks.jsx';
import { useEffect, useMemo, useRef, useState } from 'react';
import { api, items, post } from './api.js';
import CaseOverview from './CaseOverview.jsx';
import CaseInvestigation from './CaseInvestigation.jsx';
import CaseEvidenceGraph from './CaseEvidenceGraph.jsx';
import CaseReports from './CaseReports.jsx';
import AnalystFields from './AnalystFields.jsx';
import { displayScalar, observedFacts } from './analystPresentation.js';
import { PRIORITY_LABELS, VERDICT_LABELS, statusLabel } from './graph.js';
import './case-workspace.css';
import Pagination from './Pagination.jsx';
import { slaRelative, slaShort } from './Sla.jsx';
import IdTag from './IdTag.jsx';

const STATES = {new:L('Mới'),triaging:L('Đang phân loại'),investigating:L('Đang điều tra'),awaiting_context:L('Chờ bổ sung'),contained:L('Đã cô lập'),resolved:L('Đã xử lý'),closed:L('Đã đóng')};
const TRANSITIONS = {new:['triaging','investigating','awaiting_context'],triaging:['investigating','awaiting_context','resolved'],investigating:['awaiting_context','contained','resolved'],awaiting_context:['triaging','investigating','resolved'],contained:['investigating','resolved'],resolved:['investigating','closed'],closed:['investigating']};
const TAG_PRESETS = ['Phishing','Malware','Brute force','Credential access','Lateral movement','Privilege escalation','Exfiltration','C2','False positive',L('Cần theo dõi')];
const TABS = [['overview',L('Dòng thời gian')],['graph',L('Liên kết')],['alerts','Alert'],['investigation',L('Điều tra AI')],['reports',L('Báo cáo')],['activity',L('Hoạt động')]];
const validTab = value => value === 'manage' ? 'activity' : TABS.some(([key]) => key === value) ? value : 'overview';
const when = value => value && Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString('vi-VN',{timeZoneName:'short'}) : L('Chưa có thời gian');
const stamp = member => member.normalized?.event_time || null;
const Icon = ({name,...props}) => <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>{name==='back'?<path d="m14 6-6 6 6 6"/>:name==='copy'?<><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V4H4v12h4"/></>:name==='spark'?<><path d="m12 3 2.5 6.5L21 12l-6.5 2.5L12 21l-2.5-6.5L3 12l6.5-2.5Z"/><path d="M20 3v4m-2-2h4"/></>:<><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>}</svg>;

export default function CaseWorkspace({id,identity,go,onClose,initialTab='overview',initialReportId,onTabChange}) {
  const [record,setRecord] = useState(null),[error,setError] = useState(''),[notice,setNotice] = useState('');
  const [version,setVersion] = useState(0),[tab,setTab] = useState(()=>validTab(initialTab)),[memberOffset,setMemberOffset] = useState(0);
  const [users,setUsers] = useState([]),[form,setForm] = useState({}),[comment,setComment] = useState(''),[busy,setBusy] = useState(false);
  const [expanded,setExpanded] = useState(null),[timelineOrder,setTimelineOrder] = useState('asc'),[updated,setUpdated] = useState(null);
  const [sourceDetails,setSourceDetails] = useState({});
  const tabsRef = useRef(null),canWrite = identity?.permissions?.includes('case_write');
  const reload = () => setVersion(value=>value+1);
  useEffect(()=>{setRecord(null);setForm({});setTab(validTab(initialTab));setMemberOffset(0);setExpanded(null);setSourceDetails({});setNotice('');setError('');},[id]);
  useEffect(()=>setTab(validTab(initialTab)),[initialTab]);
  useEffect(()=>{
    let live=true;
    const read=async()=>{try{const value=await api(`/api/cases/${encodeURIComponent(id)}?member_limit=25&member_offset=${memberOffset}`);if(live){setRecord(value);setError('');setUpdated(new Date());}}catch(problem){if(live)setError(problem.message);}};
    read();const timer=setInterval(read,10000);return()=>{live=false;clearInterval(timer);};
  },[id,version,memberOffset]);
  useEffect(()=>{let live=true;api('/api/users').then(value=>{if(live)setUsers(items(value));}).catch(()=>{});return()=>{live=false;};},[]);
  useEffect(()=>{
    if(!expanded||sourceDetails[expanded]?.loaded)return;
    let live=true;
    const read=async()=>{
      try{
        const matches=await api(`/api/alerts?limit=1&case_id=${encodeURIComponent(id)}&q=${encodeURIComponent(expanded)}`),run=items(matches)[0];
        if(!run?.run_id){if(live)setSourceDetails(previous=>({...previous,[expanded]:{loaded:true,error:L('Chưa tìm thấy phiên nguồn của alert.')}}));return;}
        const source=await api(`/api/runs/${encodeURIComponent(run.run_id)}`);
        if(live)setSourceDetails(previous=>({...previous,[expanded]:{loaded:true,normalized:source.normalized,runId:run.run_id}}));
      }catch(problem){if(live)setSourceDetails(previous=>({...previous,[expanded]:{loaded:true,error:problem.message}}));}
    };
    read();return()=>{live=false;};
  },[expanded,id]);
  const chooseTab = key => {setTab(key);onTabChange?.(key);};
  const navigateTabs = event => {
    if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
    const index=TABS.findIndex(([key])=>key===tab),next=event.key==='Home'?0:event.key==='End'?TABS.length-1:(index+(event.key==='ArrowRight'?1:-1)+TABS.length)%TABS.length;
    event.preventDefault();chooseTab(TABS[next][0]);tabsRef.current?.querySelectorAll('[role="tab"]')[next]?.focus();
  };
  const save = async event => {
    event.preventDefault();if(!canWrite)return;setBusy(true);setNotice('');
    try{await post(`/api/cases/${encodeURIComponent(id)}`,{...form,...(typeof form.tags==='string'?{tags:form.tags.split(',').map(value=>value.trim()).filter(Boolean)}:{})});setForm({});setNotice(L('Đã lưu thay đổi case.'));reload();}
    catch(problem){setError(problem.message);}finally{setBusy(false);}
  };
  const addComment = async event => {
    event.preventDefault();setBusy(true);try{await post(`/api/cases/${encodeURIComponent(id)}/comments`,{text:comment.trim()});setComment('');setNotice(L('Đã lưu ghi chú.'));reload();}catch(problem){setError(problem.message);}finally{setBusy(false);}
  };
  const openAlert = async member => {
    try{const value=await api(`/api/alerts?limit=1&case_id=${encodeURIComponent(id)}&q=${encodeURIComponent(member.alert_id)}`);const run=items(value)[0];go('alerts',{caseId:id,runId:run?.run_id,q:run?'':member.alert_id,period:'all'});}catch(problem){setError(problem.message);}
  };
  const copyId = async()=>{try{await navigator.clipboard.writeText(id);setNotice(L('Đã sao chép mã case.'));}catch{setError(L('Không thể sao chép. Có thể chọn mã case trong tiêu đề.'));}};
  const timeline = useMemo(()=>[...(record?.members||[])].sort((a,b)=>{
    const av=Date.parse(stamp(a)),bv=Date.parse(stamp(b));
    if(!Number.isFinite(av))return Number.isFinite(bv)?1:0;if(!Number.isFinite(bv))return -1;
    return timelineOrder==='asc'?av-bv:bv-av;
  }),[record?.members,timelineOrder]);
  if(!record)return <section className="c-card c-case-workspace case-workspace-v2"><header><h2>{L("Chi tiết case")}</h2><button className="c-button" onClick={onClose}>{L("Về danh sách")}</button></header><p className={error?'c-error':'c-description'} role={error?'alert':'status'}>{error||L('Đang tải case…')}</p></section>;
  const members=record.members||[],pagination=record.member_pagination||{total:members.length,offset:0,limit:25,has_more:false};
  const pipeline=record.pipeline||{},ownerName=users.find(user=>user.user_id===record.owner)?.display_name || (record.owner==='bootstrap-admin'?'Administrator':record.owner)||L('Chưa phân công');
  const ownerOptions=users.filter(user=>user.active&&user.role!=='viewer'),hasOwner=ownerOptions.some(user=>user.user_id===record.owner)||record.owner==='bootstrap-admin';
  const tags=Array.isArray(record.tags)?record.tags:[],dirty=Object.keys(form).length>0;
  const setField=(key,value)=>setForm(previous=>({...previous,[key]:value}));
  const tagList=(form.tags??tags.join(', ')).split(',').map(value=>value.trim()).filter(Boolean);
  const hasTag=tag=>tagList.some(value=>value.toLowerCase()===tag.toLowerCase());
  const toggleTag=tag=>setField('tags',(hasTag(tag)?tagList.filter(value=>value.toLowerCase()!==tag.toLowerCase()):[...tagList,tag]).join(', '));
  const allowedStates=new Set([record.status,...(TRANSITIONS[record.status]||[])]);
  const pager = <Pagination className="case-member-pager" offset={memberOffset} limit={25} total={pagination.total ?? 0} unit="alert" onChange={value=>{setMemberOffset(value);setExpanded(null);}}/>;
  return <section className="c-card c-case-workspace case-workspace-v2" aria-label={L("Không gian điều tra case")}>
    <header className="case-workspace-heading">
      <div className="case-workspace-title"><button type="button" className="case-back" onClick={onClose}><Icon name="back"/> {L("Danh sách case")}</button><div className="case-title-meta"><IdTag label={L("Mã case")} id={id} copy/>{tags.map(tag=><span className="case-tag" key={tag}>{tag}</span>)}</div><h2>{record.title}</h2><div className="case-workspace-subtitle"><Severity level={record.priority}/><span className={`c-pill c-${record.status}`}>{STATES[record.status]||record.status}</span><span>{pagination.total.toLocaleString('vi-VN')} alert</span>{record.sla_due_at&&<span className={record.sla_breached?'case-sla-overdue':''} title={B(`Hạn review: ${when(record.sla_due_at)}`, `Review due: ${when(record.sla_due_at)}`)}><Icon name="clock"/>{B('Hạn review', 'Review due')} {slaShort(record.sla_due_at)}{(r=>r&&<b className={r.late?'sla-late':'sla-left'}>{r.text}</b>)(slaRelative(record.sla_due_at,record.sla_breached))}</span>}</div></div>
      <div className="case-heading-actions">{identity?.permissions?.includes('review')&&<button type="button" className="c-button" onClick={()=>go('assistant',{caseId:id})}>{L("Hỏi AI")}</button>}<button type="button" className="c-button primary" onClick={()=>chooseTab('investigation')}>{L("Điều tra case")}</button></div>
    </header>
    <form className="case-assignment-bar" onSubmit={save}>
      <label>{L("Phụ trách")}<select aria-label={L("Người phụ trách case")} value={'owner' in form?form.owner||'':record.owner||''} disabled={!canWrite||busy} onChange={event=>setField('owner',event.target.value||null)}><option value="">{L("Chưa phân công")}</option><option value="bootstrap-admin">Administrator</option>{record.owner&&!hasOwner&&<option value={record.owner}>{ownerName}</option>}{ownerOptions.map(user=><option key={user.user_id} value={user.user_id}>{user.display_name}</option>)}</select></label>
      <label>{L("Trạng thái")}<select aria-label={L("Trạng thái case")} value={form.status??record.status} onChange={event=>setField('status',event.target.value)} disabled={!canWrite||busy}>{Object.entries(STATES).filter(([key])=>allowedStates.has(key)).map(([key,title])=><option key={key} value={key}>{title}</option>)}</select></label>
      <label>{L("Ưu tiên")}<select aria-label={L("Ưu tiên case")} value={form.priority??record.priority} onChange={event=>setField('priority',event.target.value)} disabled={!canWrite||busy}>{Object.entries(PRIORITY_LABELS).map(([key,title])=><option key={key} value={key}>{title}</option>)}</select></label>
      {canWrite&&<div className="case-assignment-save"><button type="submit" className={`c-button ${dirty?'primary':''}`} disabled={busy||!dirty}>{busy?L('Đang lưu…'):L('Lưu thay đổi')}</button>{dirty&&<button type="button" className="c-button" onClick={()=>setForm({})} disabled={busy}>{L("Hủy")}</button>}</div>}
    </form>
    {error&&<p role="alert" className="c-error">{error}<button type="button" className="c-button" onClick={reload}>{L("Thử lại")}</button></p>}
    {notice&&<p role="status" className="case-save-notice">{notice}</p>}
    <div className="c-detail-tabs c-case-tabs" ref={tabsRef} role="tablist" aria-label={L("Chi tiết case")} onKeyDown={navigateTabs}>{TABS.map(([key,title])=><button key={key} id={`case-tab-${key}`} role="tab" aria-controls={`case-panel-${key}`} aria-selected={tab===key} tabIndex={tab===key?0:-1} onClick={()=>chooseTab(key)} className={tab===key?'active':''}>{title}{key==='alerts'&&<span className="case-tab-count">{pagination.total}</span>}</button>)}</div>
    <div className="c-case-tab-content" role="tabpanel" id={`case-panel-${tab}`} aria-labelledby={`case-tab-${tab}`} tabIndex={0}>
      {tab==='overview'&&<div className="case-evidence-workspace"><section className="case-timeline"><div className="case-section-heading"><div><h3>{L("Sự kiện nguồn")}</h3></div><select aria-label={L("Thứ tự dòng thời gian")} value={timelineOrder} onChange={event=>setTimelineOrder(event.target.value)}><option value="asc">{L("Cũ trước")}</option><option value="desc">{L("Mới trước")}</option></select></div>{timeline.length?<ol className="case-event-list">{timeline.map(member=>{
        const normalized=member.normalized||{},entities=normalized.entities||{},isExpanded=expanded===member.alert_id,source=sourceDetails[member.alert_id],facts=observedFacts(source?.normalized||normalized);
        return <li key={member.alert_id} className={`case-event ${isExpanded?'is-expanded':''}`}><div className="case-event-time"><time>{stamp(member)?when(stamp(member)):L('Chưa có thời gian sự kiện')}</time>{!stamp(member)&&<small>{B('Tiếp nhận:', 'Received:')} {when(member.attached_at)}</small>}</div><div className="case-event-body"><button type="button" className="case-event-select" aria-expanded={isExpanded} aria-controls={`case-event-${member.alert_id}`} onClick={()=>setExpanded(isExpanded?null:member.alert_id)}><span className="case-event-source">{member.source_system||L('Nguồn chưa rõ')}</span><strong>{normalized.title||'Security alert'}</strong><span className="case-event-identities">{entities.hosts?.join(', ')||L('Host chưa xác định')}{entities.users?.length?` · ${entities.users.join(', ')}`:''}</span><span className="case-event-toggle">{isExpanded?L('Thu gọn'):L('Chi tiết')}</span></button>{isExpanded&&<div className="case-event-detail" id={`case-event-${member.alert_id}`}><AnalystFields compact value={{source_system:member.source_system,event_time:normalized.event_time,entities,...(normalized.rule?{rule:normalized.rule}:{}),...(normalized.description?{description:normalized.description}:{})}}/>{!source?.loaded&&<p className="c-description" role="status">{L("Đang đọc trường nguồn…")}</p>}{source?.error&&<p className="c-description">{source.error}</p>}{facts.length>0&&<dl className="case-event-command-fields">{facts.map(fact=><div key={fact.path||fact.label}><dt>{fact.label}</dt><dd>{displayScalar(fact.value)}</dd></div>)}</dl>}<button type="button" className="c-button" onClick={()=>source?.runId?go('alerts',{caseId:id,runId:source.runId,period:'all'}):openAlert(member)}>{L("Mở alert & bằng chứng")}</button></div>}</div></li>;
      })}</ol>:<div className="case-inline-empty"><h3>{L("Chưa có sự kiện nguồn")}</h3><p>{L("Alert gắn vào case sẽ xuất hiện tại đây.")}</p></div>}{pager}</section><aside className="case-assessment-panel" aria-label={L("Nhận định AI của case")}><CaseOverview caseData={record} go={go}/></aside></div>}
      {tab==='graph'&&<CaseEvidenceGraph caseId={id} onOpenAlert={value=>go('alerts',{...value,caseId:id,period:'all'})}/>}
      {tab==='alerts'&&<><div className="case-section-heading"><div><h3>{B('Alert trong case', 'Alerts in this case')}</h3><p>{pagination.total} {B('bản ghi nguồn', 'source records')}</p></div><button className="c-button" onClick={()=>go('alerts',{caseId:id,period:'all'})}>{L("Mở hàng đợi alert")}</button></div><div className="c-table-wrap"><table className="case-members-table"><thead><tr><th>{L("Sự kiện")}</th><th>Host / user</th><th>{L("Nguồn")}</th><th>{L("Thời gian sự kiện")}</th></tr></thead><tbody>{members.map(member=><tr key={member.alert_id}><td><button type="button" className="c-alert-row-link" onClick={()=>openAlert(member)}><strong>{member.normalized?.title||'Security alert'}</strong><small><IdTag label={L("Mã cảnh báo")} id={member.alert_id}/></small></button></td><td><strong>{member.normalized?.entities?.hosts?.join(', ')||'—'}</strong><small>{member.normalized?.entities?.users?.join(', ')||'—'}</small></td><td>{member.source_system}</td><td>{when(stamp(member))}</td></tr>)}</tbody></table>{!members.length&&<p className="c-empty">{L("Chưa có alert trong case.")}</p>}</div>{pager}</>}
      {tab==='investigation'&&<CaseInvestigation caseData={record} identity={identity} onUpdated={reload} go={go}/>}
      {tab==='reports'&&<CaseReports embedded identity={identity} go={go} initialContext={{caseId:id,reportId:initialReportId}}/>}
      {tab==='activity'&&<div className="case-activity-workspace"><section className="case-notes"><div className="case-section-heading"><div><h3>{L("Ghi chú điều tra")}</h3></div></div>{(record.comments||[]).map(note=><article className="c-note" key={note.comment_id}><header><strong>{note.display_name||note.actor||'Analyst'}</strong><time>{when(note.created_at)}</time></header><p>{note.body}</p></article>)}{!record.comments?.length&&<p className="c-empty">{L("Chưa có ghi chú.")}</p>}{canWrite&&<form className="case-note-form" onSubmit={addComment}><label htmlFor="case-investigation-note">{L("Thêm ghi chú")}<textarea id="case-investigation-note" value={comment} onChange={event=>setComment(event.target.value)} maxLength={8000} required rows={3} placeholder={L("Bằng chứng, nhận định và việc cần bàn giao…")}/></label><button className="c-button primary" disabled={busy||!comment.trim()}>{L("Lưu ghi chú")}</button></form>}</section><aside className="case-run-history"><h3>{L("Lịch sử phân tích")}</h3>{(record.runs||[]).map(run=><button className="c-run-link" key={run.run_id} onClick={()=>go(run.scope==='case'?'execution':'alerts',{runId:run.run_id,caseId:id})}><span>{run.scope==='case'?L('Điều tra case'):'Triage alert'} · {run.run_id.slice(0,8)}</span><span className={`c-pill c-${run.analysis_status}`}>{statusLabel(run.analysis_status)}</span><span>{VERDICT_LABELS[run.ai_verdict]||L('Chưa có nhận định')}</span><small>{when(run.created_at)}</small></button>)}{!record.runs?.length&&<p className="c-empty">{L("Chưa có phiên phân tích.")}</p>}</aside></div>}
    </div>
    <details className="case-resolution" open={initialTab==='manage'||['resolved','closed'].includes(form.status)}><summary>{B('Thuộc tính & kết luận case', 'Case properties & conclusion')}{record.disposition&&<span>{VERDICT_LABELS[record.disposition]||record.disposition}</span>}</summary><form onSubmit={save} className="c-form"><div className="c-form-row"><label>{L("Kết luận analyst")}<select value={form.disposition??record.disposition??''} onChange={event=>setField('disposition',event.target.value)} disabled={!canWrite}><option value="" disabled>{L("Chưa kết luận")}</option>{Object.entries(VERDICT_LABELS).map(([key,title])=><option key={key} value={key}>{title}</option>)}</select></label><div className="case-tag-field"><label>{L("Nhãn")}<input value={form.tags??tags.join(', ')} onChange={event=>setField('tags',event.target.value)} disabled={!canWrite} placeholder={L("Nhãn khác…")} maxLength={1000}/></label><div className="case-tag-presets" role="group" aria-label={L("Nhãn thường dùng")}>{TAG_PRESETS.map(tag=><button type="button" key={tag} className={hasTag(tag)?'active':''} aria-pressed={hasTag(tag)} disabled={!canWrite} onClick={()=>toggleTag(tag)}>{tag}</button>)}</div></div></div><label>{L("Căn cứ xử lý / đóng case")}<textarea value={form.resolution_note??record.resolution_note??''} onChange={event=>setField('resolution_note',event.target.value)} maxLength={8000} rows={3} disabled={!canWrite}/></label>{canWrite&&<button className="c-button primary" disabled={busy||!dirty}>{L("Lưu thay đổi")}</button>}</form></details>
  </section>;
}
