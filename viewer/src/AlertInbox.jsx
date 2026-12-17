import { useEffect, useRef, useState } from 'react';
import { api, items } from './api.js';
import AlertOverview from './AlertOverview.jsx';
import { displayScalar } from './analystPresentation.js';
import { PRIORITY_LABELS, VERDICT_LABELS, statusLabel } from './graph.js';
import { useWorkspacePreference } from './WorkspaceLayout.jsx';
import './alert-inbox.css';
import Pagination from './Pagination.jsx';
import { addMessages, formatNumber, formatTime, t, useT } from './i18n.js';

addMessages({
  'aq.title': ['Alert queue', 'Hàng đợi cảnh báo'],
  'aq.p1': ['1 hour', '1 giờ'],
  'aq.p24': ['24 hours', '24 giờ'],
  'aq.p168': ['7 days', '7 ngày'],
  'aq.pall': ['All history', 'Toàn bộ lịch sử'],
  'aq.all': ['All', 'Tất cả'],
  'aq.urgent': ['Urgent', 'Khẩn cấp'],
  'aq.verify': ['To verify', 'Cần xác minh'],
  'aq.benign': ['Benign', 'Hợp lệ'],
  'aq.review': ['Awaiting review', 'Chờ review'],
  'aq.failed': ['AI errors', 'AI lỗi'],
  'aq.noSource': ['Not in source', 'Chưa có trong nguồn'],
  'aq.running': ['AI analysing', 'AI đang phân tích'],
  'aq.waiting': ['Waiting for AI', 'Chờ AI'],
  'aq.aiError': ['AI error', 'AI lỗi'],
  'aq.byRep': ['Follows representative alert', 'Theo cảnh báo đại diện'],
  'aq.none': ['None', 'Chưa có'],
  'aq.sub': ['{n} alerts · {s}', '{n} cảnh báo · {s}'],
  'aq.sPrio': ['highest severity first', 'mức độ cao trước'],
  'aq.sOld': ['oldest first', 'cũ nhất trước'],
  'aq.sNew': ['newest first', 'mới nhất trước'],
  'aq.follow': ['Follow new', 'Theo dõi mới'],
  'aq.followOn': ['Checks for changes every 10 s; load them when you choose', 'Kiểm tra thay đổi mỗi 10 giây; nạp khi bạn chọn'],
  'aq.followOff': ['Change checks paused', 'Đã dừng kiểm tra thay đổi'],
  'aq.refresh': ['Refresh queue', 'Làm mới hàng đợi'],
  'aq.views': ['Work queues', 'Hàng đợi làm việc'],
  'aq.search': ['Search alerts', 'Tìm cảnh báo'],
  'aq.searchPh': ['Search alerts, host, user, IP…', 'Tìm cảnh báo, host, user, IP…'],
  'aq.period': ['Received within', 'Khoảng thời gian tiếp nhận'],
  'aq.sort': ['Sort', 'Sắp xếp'],
  'aq.oPrio': ['Highest severity first', 'Mức độ cao trước'],
  'aq.oNew': ['Newest', 'Mới nhất'],
  'aq.oOld': ['Oldest', 'Cũ nhất'],
  'aq.filters': ['Filters', 'Bộ lọc'],
  'aq.columns': ['Columns and density', 'Cột và mật độ'],
  'aq.density': ['Row density', 'Mật độ hàng'],
  'aq.compact': ['Compact', 'Gọn'],
  'aq.comfortable': ['Comfortable', 'Thoáng'],
  'aq.extra': ['Extra columns', 'Cột bổ sung'],
  'aq.owner': ['Case owner', 'Phụ trách case'],
  'aq.occ': ['Occurrences', 'Số lần xuất hiện'],
  'aq.processing': ['Processing', 'Xử lý'],
  'aq.anyStatus': ['Any status', 'Mọi trạng thái'],
  'aq.severity': ['Severity', 'Mức độ'],
  'aq.anySeverity': ['Any severity', 'Mọi mức độ'],
  'aq.reviewLabel': ['Review', 'Review'],
  'aq.anyReview': ['Any review', 'Mọi review'],
  'aq.readyReview': ['Awaiting review · AI done', 'Chờ review · AI đã xong'],
  'aq.notReviewed': ['Not reviewed', 'Chưa review'],
  'aq.reviewed': ['Reviewed', 'Đã review'],
  'aq.clear': ['Clear', 'Bỏ lọc'],
  'aq.newAlerts': ['+{n} new alerts', '+{n} cảnh báo mới'],
  'aq.updated': ['Queue has updates', 'Hàng đợi có cập nhật'],
  'aq.load': ['Load changes', 'Nạp thay đổi'],
  'aq.retry': ['Retry', 'Thử lại'],
  'aq.hSeverity': ['Severity', 'Mức độ'],
  'aq.hSeverityTip': ['Severity after AI analysis. Critical: review within 15 min · High: 1 h · Medium: 4 h · Low: 24 h', 'Mức độ sau phân tích AI. Khẩn cấp: review trong 15 phút · Cao: 1 giờ · Trung bình: 4 giờ · Thấp: 24 giờ'],
  'aq.hAssessment': ['Assessment', 'Phân loại'],
  'aq.hAlert': ['Alert and description', 'Cảnh báo và mô tả'],
  'aq.hHost': ['Host · user', 'Host · user'],
  'aq.hAnalyst': ['Analyst', 'Analyst'],
  'aq.hOwner': ['Owner', 'Phụ trách'],
  'aq.hRepeat': ['Repeats', 'Lặp'],
  'aq.hAge': ['Received', 'Nhận'],
  'aq.error': ['Error: {e}', 'Lỗi: {e}'],
  'aq.unassigned': ['Unassigned', 'Chưa phân công'],
  'aq.loading': ['Loading queue', 'Đang tải hàng đợi'],
  'aq.noUrgent': ['No urgent alert waiting', 'Không còn cảnh báo khẩn cấp chờ xử lý'],
  'aq.noVerify': ['Nothing left to verify', 'Không còn cảnh báo cần xác minh'],
  'aq.noMatch': ['No alerts match the filters', 'Không có cảnh báo khớp bộ lọc'],
  'aq.changeFilters': ['Change the time range or filters to see other data.', 'Đổi khoảng thời gian hoặc bộ lọc để xem dữ liệu khác.'],
  'aq.nav': ['Alert navigation', 'Điều hướng cảnh báo'],
  'aq.linked': ['Linked alert', 'Cảnh báo được liên kết'],
  'aq.prev': ['Previous alert (K)', 'Cảnh báo trước (K)'],
  'aq.next': ['Next alert (J)', 'Cảnh báo tiếp theo (J)'],
  'aq.prevShort': ['Previous alert', 'Cảnh báo trước'],
  'aq.nextShort': ['Next alert', 'Cảnh báo tiếp theo'],
  'aq.unit': ['alerts', 'cảnh báo'],
});

import IdTag from './IdTag.jsx';
import { effectivePriority, priorityExplanation, firstSentence, age as ageText } from './triage.js';
import { Severity, VerdictMark } from './Marks.jsx';

const PERIOD_IDS = ['1','24','168','all'];
const PERIODS = () => PERIOD_IDS.map(id => [id, t('aq.p' + id)]);
const VIEW_IDS = ['all','urgent','verify','benign','review','failed'];
const VIEWS = () => VIEW_IDS.map(id => [id, t('aq.' + id)]);
// What each saved view asks the API for. "Khẩn cấp" and "Cần xác minh" are the analyst's two work queues.
const VIEW_PARAMS = {urgent:{effective_priority:'urgent',review:'pending'},verify:{verdict:'inconclusive',review:'pending'},benign:{verdict:'benign'},review:{ready_review:'true'},failed:{status:'failed'}};
const when = value => value ? formatTime(value, {timeZoneName:'short'}) : t('aq.noSource');
const age = ageText;
const signature = value => JSON.stringify([value?.total,items(value).map(row=>[row.run_id,row.updated_at,row.analysis_status,row.review_status,row.ai_verdict,row.case_owner,row.occurrence_count])]);
const validPeriod = value => PERIOD_IDS.includes(String(value)) ? String(value) : 'all';
const validOffset = value => Math.max(0, Number.parseInt(value,10)||0);
const validTab = value => ['overview','evidence','history'].includes(value) ? value : 'overview';
const initialView = filters => filters.readyReview==='true'||filters.readyReview===true?'review':filters.status==='failed'?'failed':filters.priority==='p1'?'urgent':'all';
const knownView = value => value==='custom'||VIEW_IDS.includes(value) ? value : value==='critical' ? 'urgent' : 'all';

function Mark({name,...props}) {
  const paths={search:<><circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 4 4"/></>,refresh:<><path d="M20 7v5h-5M4 17v-5h5"/><path d="M6.1 7a7 7 0 0 1 11.6-1L20 9M4 15l2.3 3A7 7 0 0 0 18 17"/></>,chevron:<path d="m9 5 7 7-7 7"/>,filter:<><path d="M4 7h16M7 12h10M10 17h4"/><circle cx="8" cy="7" r="2"/><circle cx="15" cy="12" r="2"/></>,columns:<><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16m6-16v16"/></>};
  return <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>{paths[name]}</svg>;
}

function Verdict({row}) {
  useT();
  const coalesced=row.triage_disposition==='coalesced_repeat';
  if(row.ai_verdict)return <VerdictMark verdict={row.ai_verdict}/>;
  if(['queued','running'].includes(row.analysis_status))return <VerdictMark verdict="pending">{row.analysis_status==='running'?t('aq.running'):t('aq.waiting')}</VerdictMark>;
  if(row.analysis_status==='failed'||row.error_code)return <VerdictMark verdict="failed">{t('aq.aiError')}</VerdictMark>;
  return <VerdictMark verdict="none">{coalesced?t('aq.byRep'):t('aq.none')}</VerdictMark>;
}
function PriorityBadge({row}) {
  return <Severity level={effectivePriority(row)} row={row}/>;
}

export default function AlertInbox({identity,go,initialRunId,initialFilters={},onSelectionChange}) {
  useT();
  const [query,setQuery]=useState(initialFilters.q||''),[search,setSearch]=useState(initialFilters.q||'');
  const [status,setStatus]=useState(initialFilters.status||''),[priority,setPriority]=useState(initialFilters.priority||''),[review,setReview]=useState(initialFilters.review||'');
  const [readyReview,setReadyReview]=useState(initialFilters.readyReview==='true'||initialFilters.readyReview===true);
  const [caseId,setCaseId]=useState(initialFilters.caseId||''),[period,setPeriod]=useState(validPeriod(initialFilters.period||'all')),[sort,setSort]=useState(initialFilters.sort||'ai_priority');
  const [offset,setOffset]=useState(validOffset(initialFilters.offset)),[selected,setSelected]=useState(initialRunId||null);
  const [tab,setTab]=useState(validTab(initialFilters.tab));
  const [view,setView]=useState(knownView(initialFilters.view||initialView(initialFilters))),[advanced,setAdvanced]=useState(false),[viewCounts,setViewCounts]=useState({});
  const [auto,setAuto]=useState(true),[version,setVersion]=useState(0),[data,setData]=useState(null),[pending,setPending]=useState(null);
  const [error,setError]=useState(''),[loading,setLoading]=useState(true),[updated,setUpdated]=useState(null),[checked,setChecked]=useState(null);
  const [columns,setColumns]=useWorkspacePreference('soc-alert-columns-v2',{owner:false,occurrences:false});
  const [density,setDensity]=useWorkspacePreference('soc-alert-density-v1','compact');
  const dataRef=useRef(null),onChangeRef=useRef(onSelectionChange),queueRef=useRef(null),requestRef=useRef(0),autoRef=useRef(auto),queueScroll=useRef(0);
  onChangeRef.current=onSelectionChange;
  autoRef.current=auto;
  const lastRoute=useRef('');
  const externalRoute=JSON.stringify({runId:initialRunId||null,q:initialFilters.q||'',status:initialFilters.status||'',priority:initialFilters.priority||'',review:initialFilters.review||'',readyReview:initialFilters.readyReview==='true'||initialFilters.readyReview===true,caseId:initialFilters.caseId||'',period:validPeriod(initialFilters.period||'all'),sort:initialFilters.sort||'ai_priority',offset:validOffset(initialFilters.offset),view:knownView(initialFilters.view||initialView(initialFilters)),tab:validTab(initialFilters.tab)});
  useEffect(()=>{
    if(externalRoute===lastRoute.current)return;
    lastRoute.current=externalRoute;
    const value=JSON.parse(externalRoute);
    setSelected(value.runId);setQuery(value.q);setSearch(value.q);setStatus(value.status);setPriority(value.priority);setReview(value.review);setReadyReview(value.readyReview);setCaseId(value.caseId);setPeriod(value.period);setSort(value.sort);setOffset(value.offset);setView(value.view);setTab(value.tab);
  },[externalRoute]);
  useEffect(()=>{
    const timer=setTimeout(()=>{if(search!==query){setSearch(query);setOffset(0);}},300);
    return()=>clearTimeout(timer);
  },[query,search]);
  useEffect(()=>{
    const payload={runId:selected,q:search,status,priority,review,readyReview:readyReview?'true':'',caseId,period,sort,offset,view,tab};
    const serialized=JSON.stringify({...payload,readyReview});
    if(serialized!==lastRoute.current){lastRoute.current=serialized;onChangeRef.current?.(payload);}
  },[selected,search,status,priority,review,readyReview,caseId,period,sort,offset,view,tab]);
  useEffect(()=>{
    let live=true,inFlight=false;
    const requestId=++requestRef.current;
    const params=new URLSearchParams({limit:'25',offset:String(offset),q:search,status,review,sort});
    if(priority)params.set('effective_priority',priority);
    for(const [key,value] of Object.entries(VIEW_PARAMS[view]||{}))params.set(key,value);
    if(caseId)params.set('case_id',caseId);
    if(readyReview)params.set('ready_review','true');
    // Freeze the time boundary for this view so polling does not move rows.
    if(period!=='all')params.set('since',new Date(Date.now()-Number(period)*3600000).toISOString());
    const load=async(first=false)=>{
      if(inFlight)return;inFlight=true;
      try {
        const value=await api(`/api/alerts?${params}`);
        if(!live||requestId!==requestRef.current)return;
        setChecked(new Date());setError('');
        if(first){dataRef.current=value;setData(value);setPending(null);setUpdated(new Date());}
        else if(signature(value)!==signature(dataRef.current))setPending(value);
        else setPending(null);
      }catch(problem){if(live)setError(problem.message);}
      finally{inFlight=false;if(live)setLoading(false);}
    };
    setLoading(true);setPending(null);load(true);
    const timer=setInterval(()=>{if(autoRef.current)load(false);},10000);
    return()=>{live=false;clearInterval(timer);};
  },[search,status,priority,review,readyReview,caseId,offset,period,sort,version,view]);
  useEffect(()=>{
    // Tab counts: one small request per work queue, refreshed with the list.
    let live=true;
    Promise.all(VIEW_IDS.map(id=>api(`/api/alerts?${new URLSearchParams({limit:'1',...(VIEW_PARAMS[id]||{})})}`).then(value=>[id,value?.total??0]).catch(()=>[id,null]))).then(rows=>{if(live)setViewCounts(Object.fromEntries(rows));});
    return()=>{live=false;};
  },[version,data?.total]);
  const rows=items(data),total=data?.total||0,index=rows.findIndex(row=>row.run_id===selected);
  const selectRun=runId=>{if(!selected)queueScroll.current=window.scrollY;setSelected(runId);};
  const closeDetail=()=>{setSelected(null);requestAnimationFrame(()=>{const target=queueRef.current?.querySelector(`[data-run-id="${selected}"]`)||queueRef.current?.closest('.aq-inbox')?.querySelector('input');target?.focus({preventScroll:true});window.scrollTo({top:queueScroll.current,behavior:'instant'});});};
  const step=direction=>{const next=rows[index+direction];if(next)selectRun(next.run_id);};
  useEffect(()=>{if(!selected)return;const target=queueRef.current?.querySelector(`[data-run-id="${selected}"]`),list=target?.parentElement;if(!target||!list)return;const itemBounds=target.getBoundingClientRect(),listBounds=list.getBoundingClientRect();if(itemBounds.bottom>listBounds.bottom)list.scrollTop+=itemBounds.bottom-listBounds.bottom;else if(itemBounds.top<listBounds.top)list.scrollTop-=listBounds.top-itemBounds.top;},[selected,data]);
  useEffect(()=>{
    const keydown=event=>{
      if(!selected||event.defaultPrevented||event.altKey||event.ctrlKey||event.metaKey)return;
      const target=event.target;
      if(target?.isContentEditable||target?.closest('input,textarea,select,[role="dialog"],details[open]'))return;
      if(event.key==='Escape'){event.preventDefault();closeDetail();}
      else if(event.key==='j'&&index>=0&&index<rows.length-1){event.preventDefault();step(1);}
      else if(event.key==='k'&&index>0){event.preventDefault();step(-1);}
    };
    window.addEventListener('keydown',keydown);return()=>window.removeEventListener('keydown',keydown);
  });
  const filter=(setter,value)=>{setter(value);setOffset(0);setView('custom');};
  const chooseView=id=>{
    setView(id);setQuery('');setSearch('');setStatus('');setPriority('');setReview('');setReadyReview(false);setCaseId('');setPeriod('all');setOffset(0);
    setSort('ai_priority');
  };
  const applyPending=()=>{if(pending){dataRef.current=pending;setData(pending);setPending(null);setUpdated(checked||new Date());}};
  const controlsChanged=!!(status||priority||review||readyReview||caseId);
  const newCount=Math.max(0,(pending?.total||0)-total);
  const selectKeyboard=(event,row)=>{if(event.key==='ArrowDown'||event.key==='ArrowUp'){event.preventDefault();const buttons=[...queueRef.current.querySelectorAll('[data-run-id]')],current=buttons.indexOf(event.currentTarget);buttons[current+(event.key==='ArrowDown'?1:-1)]?.focus();}else if(event.key==='Enter'){event.preventDefault();selectRun(row.run_id);}};
  const rowTitle=row=>row.normalized?.title||'Security alert';
  return <div className={`c-alert-workspace c-queue-workspace aq-density-${density==='comfortable'?'comfortable':'compact'} ${selected?'has-selection':''}`}>
    <section className="aq-inbox" aria-label={t("aq.title")} hidden={!!selected}>
      <header className="aq-inbox-heading"><div><h2>{t('aq.title')}</h2><p className="aq-inbox-sub">{loading?t('common.loading'):t('aq.sub',{n:formatNumber(total),s:sort==='ai_priority'?t('aq.sPrio'):sort==='received_asc'?t('aq.sOld'):t('aq.sNew')})}</p></div><div className="aq-heading-actions"><label className="aq-follow" title={auto?t('aq.followOn'):t('aq.followOff')}><input type="checkbox" checked={auto} onChange={event=>setAuto(event.target.checked)}/>{t('aq.follow')}</label><button type="button" className="c-button aq-icon-button" title={t('aq.refresh')} aria-label={t('aq.refresh')} disabled={loading} onClick={()=>setVersion(value=>value+1)}><Mark name="refresh"/></button></div></header>
      <div className="aq-saved-views" role="tablist" aria-label={t('aq.views')}>{VIEWS().map(([id,title])=><button type="button" role="tab" key={id} className={`${view===id?'active':''} view-${id}`} aria-selected={view===id} onClick={()=>chooseView(id)}>{title}{viewCounts[id]!=null&&<span className="aq-view-count">{viewCounts[id].toLocaleString('vi-VN')}</span>}</button>)}</div>
      <div className="aq-filters"><label className="aq-search"><Mark name="search"/><input aria-label={t('aq.search')} placeholder={t('aq.searchPh')} maxLength={200} value={query} onChange={event=>setQuery(event.target.value)}/></label><div className="aq-filter-actions"><select aria-label={t('aq.period')} value={period} onChange={event=>filter(setPeriod,event.target.value)}>{PERIODS().map(([value,text])=><option key={value} value={value}>{text}</option>)}</select><select aria-label={t('aq.sort')} value={sort} onChange={event=>{setSort(event.target.value);setOffset(0);}}><option value="ai_priority">{t('aq.oPrio')}</option><option value="received_desc">{t('aq.oNew')}</option><option value="received_asc">{t('aq.oOld')}</option></select><button type="button" className={`c-button ${advanced||controlsChanged?'aq-filter-active':''}`} aria-expanded={advanced} aria-controls="alert-advanced-filters" onClick={()=>setAdvanced(value=>!value)}><Mark name="filter"/> {t('aq.filters')}{controlsChanged&&<span className="aq-filter-dot"/>}</button><details className="aq-column-menu"><summary title={t('aq.columns')} aria-label={t('aq.columns')}><Mark name="columns"/></summary><div><fieldset className="aq-density-options"><legend>{t('aq.density')}</legend>{[['compact',t('aq.compact')],['comfortable',t('aq.comfortable')]].map(([id,label])=><label key={id}><input type="radio" name="alert-row-density" value={id} checked={(density==='comfortable'?'comfortable':'compact')===id} onChange={()=>setDensity(id)}/>{label}</label>)}</fieldset><strong>{t('aq.extra')}</strong>{[['owner',t('aq.owner')],['occurrences',t('aq.occ')]].map(([id,label])=><label key={id}><input type="checkbox" checked={!!columns?.[id]} onChange={event=>setColumns(value=>({...value,[id]:event.target.checked}))}/>{label}</label>)}</div></details></div></div>
      {advanced&&<div className="aq-advanced-filters" id="alert-advanced-filters"><label>{t('aq.processing')}<select aria-label={t('aq.processing')} value={status} onChange={event=>filter(setStatus,event.target.value)}><option value="">{t('aq.anyStatus')}</option>{['queued','running','completed','needs_context','failed','cancelled'].map(value=><option key={value} value={value}>{statusLabel(value)}</option>)}</select></label><label>{t('aq.severity')}<select aria-label={t('aq.severity')} value={priority} onChange={event=>filter(setPriority,event.target.value)}><option value="">{t('aq.anySeverity')}</option>{Object.entries(PRIORITY_LABELS).map(([value,text])=><option key={value} value={value}>{text}</option>)}</select></label><label>{t('aq.reviewLabel')}<select aria-label={t('aq.reviewLabel')} value={readyReview?'ready':review} onChange={event=>{setReadyReview(event.target.value==='ready');filter(setReview,event.target.value==='ready'?'':event.target.value);}}><option value="">{t('aq.anyReview')}</option><option value="ready">{t('aq.readyReview')}</option><option value="pending">{t('aq.notReviewed')}</option><option value="completed">{t('aq.reviewed')}</option></select></label></div>}
      {caseId&&<div className="aq-scope-strip"><span>Case <code title={caseId}>{caseId.slice(0,8)}</code></span><button type="button" onClick={()=>filter(setCaseId,'')}>{t('aq.clear')}</button></div>}
      {pending&&<button type="button" className="aq-new-alerts" onClick={applyPending}><Mark name="refresh"/>{newCount?t('aq.newAlerts',{n:formatNumber(newCount)}):t('aq.updated')}<span>{t('aq.load')}</span></button>}
      {error&&<div className="aq-inline-error" role="alert"><span>{error}</span><button type="button" onClick={()=>setVersion(value=>value+1)}>{t('aq.retry')}</button></div>}
      <div className={`aq-results ${loading?'is-loading':''}`} ref={queueRef} aria-busy={loading}>
        {rows.length>0&&<table className="aq-table"><thead><tr><th className="aq-col-priority" title={t('aq.hSeverityTip')}>{t('aq.hSeverity')}</th><th className="aq-col-verdict">{t('aq.hAssessment')}</th><th>{t('aq.hAlert')}</th><th className="aq-col-host">{t('aq.hHost')}</th><th className="aq-col-review">{t('aq.hAnalyst')}</th>{columns?.owner&&<th className="aq-col-extra">{t('aq.hOwner')}</th>}{columns?.occurrences&&<th className="aq-col-num">{t('aq.hRepeat')}</th>}<th className="aq-col-age">{t('aq.hAge')}</th></tr></thead>
          <tbody>{rows.map(row=><tr key={row.alert_id||row.run_id} className={`aq-row is-${row.ai_verdict||'none'} prio-${effectivePriority(row)||'none'}`} onClick={()=>selectRun(row.run_id)}>
            <td className="aq-col-priority"><PriorityBadge row={row}/></td>
            <td className="aq-col-verdict"><Verdict row={row}/></td>
            <td className="aq-col-main"><button type="button" data-run-id={row.run_id} className="aq-row-link" onClick={event=>{event.stopPropagation();selectRun(row.run_id);}} onKeyDown={event=>selectKeyboard(event,row)}><strong title={rowTitle(row)}>{rowTitle(row)}</strong><span className="aq-row-summary">{row.ai_summary?firstSentence(row.ai_summary):row.error_code?t('aq.error',{e:displayScalar(row.error_code)}):statusLabel(row.analysis_status)}</span></button></td>
            <td className="aq-col-host"><span title={row.normalized?.entities?.hosts?.join(', ')}>{row.normalized?.entities?.hosts?.join(', ')||'—'}</span><small title={row.normalized?.entities?.users?.join(', ')}>{row.normalized?.entities?.users?.join(', ')||'—'}</small></td>
            <td className="aq-col-review">{row.review_status==='completed'?<VerdictMark verdict={row.analyst_verdict}>{VERDICT_LABELS[row.analyst_verdict]||t('aq.reviewed')}</VerdictMark>:<span className="aq-analyst is-pending">{t('aq.notReviewed')}</span>}</td>
            {columns?.owner&&<td className="aq-col-extra">{row.case_owner_name||row.case_owner||t('aq.unassigned')}</td>}
            {columns?.occurrences&&<td className="aq-col-num">{row.occurrence_count??1}</td>}
            <td className="aq-col-age" title={when(row.received_at||row.created_at)}><time dateTime={row.received_at||row.created_at}>{age(row.received_at||row.created_at)}</time></td>
          </tr>)}</tbody></table>}
        {!rows.length&&<div className="aq-empty"><Mark name="search" width="24" height="24"/><strong>{loading?t('aq.loading'):view==='urgent'?t('aq.noUrgent'):view==='verify'?t('aq.noVerify'):t('aq.noMatch')}</strong>{!loading&&<span>{t('aq.changeFilters')}</span>}</div>}
      </div>
      <Pagination className="aq-pager" offset={offset} limit={25} total={total} unit={t('aq.unit')} disabled={loading} onChange={setOffset}/>
    </section>
    {selected&&<div className="aq-detail-page"><nav className="aq-detail-navigation" aria-label={t('aq.nav')}><button type="button" className="aq-back" onClick={closeDetail}><Mark name="chevron" style={{transform:'rotate(180deg)'}}/>{t('aq.title')}</button><span>{index>=0?`${offset+index+1} / ${formatNumber(total)}`:t('aq.linked')}</span><div><button type="button" className="c-button aq-icon-button" aria-label={t('aq.prevShort')} title={t('aq.prev')} disabled={index<=0} onClick={()=>step(-1)}><Mark name="chevron" style={{transform:'rotate(180deg)'}}/></button><button type="button" className="c-button aq-icon-button" aria-label={t('aq.nextShort')} title={t('aq.next')} disabled={index<0||index>=rows.length-1} onClick={()=>step(1)}><Mark name="chevron"/></button></div></nav><AlertOverview key={selected} runId={selected} initialTab={tab} onTabChange={setTab} identity={identity} go={go} onClose={closeDetail} onRunChange={runId=>{setSelected(runId);setVersion(value=>value+1);}} onRecordChange={()=>setVersion(value=>value+1)}/></div>}
  </div>;
}
