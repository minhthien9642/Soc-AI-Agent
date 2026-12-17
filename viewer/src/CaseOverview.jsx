import { L, B } from './i18n.js';
import { useEffect, useState } from 'react';
import { api } from './api.js';
import { displayScalar } from './analystPresentation.js';
import { VERDICT_LABELS } from './graph.js';
import { caseReportSelection, caseRunBuckets } from './caseSummary.js';
import { effectivePriority, firstSentence } from './triage.js';
import { Severity, VerdictMark } from './Marks.jsx';

const when=value=>value?new Date(value).toLocaleString('vi-VN'):L('Không có');
const RELATIONS={shared_entity:L('Chung thực thể'),related_process_chain:L('Cùng chuỗi tiến trình'),merged_from:L('Đã gộp vào case này'),merged_into:L('Case này đã gộp vào'),related_closed_case:L('Case cũ cùng rule'),related_closed_process:L('Case cũ cùng tiến trình')};
const ENTITY={host:L('Thiết bị'),user:L('Tài khoản'),ip:'IP'};
// Until a case investigation exists, summarise what triage already said about each member alert. No model call.
function TriageDigest({caseId,go}) {
  const [rows,setRows]=useState(null);
  useEffect(()=>{let live=true;api(`/api/alerts?case_id=${encodeURIComponent(caseId)}&limit=50&sort=ai_priority`).then(value=>{if(live)setRows(value.items||[]);}).catch(()=>{if(live)setRows([]);});return()=>{live=false;};},[caseId]);
  if(!rows)return <p>{L("Đang tải…")}</p>;
  if(!rows.length)return <p>{L("Chưa có kết quả phân loại.")}</p>;
  const counts=rows.reduce((acc,row)=>{const key=row.ai_verdict||'none';acc[key]=(acc[key]||0)+1;return acc;},{});
  const top=rows[0];
  return <div className="c-case-digest">
    <p className="c-case-digest-note">{B(`Chưa có điều tra case. Tóm tắt từ kết quả phân loại ${rows.length} alert:`, `No case investigation yet. Summary of ${rows.length} triaged alerts:`)}</p>
    <div className="c-case-digest-counts">{['malicious','inconclusive','benign','none'].filter(key=>counts[key]).map(key=><VerdictMark key={key} verdict={key}>{`${counts[key]} ${({malicious:L('độc hại'),inconclusive:L('cần xác minh'),benign:L('hợp lệ'),none:L('chưa có kết luận')})[key]}`}</VerdictMark>)}</div>
    {top&&<button type="button" className="c-case-digest-top" onClick={()=>go('alerts',{runId:top.run_id,period:'all',view:'all'})}><Severity level={effectivePriority(top)} row={top}/><strong>{top.normalized?.title||'Alert'}</strong><span>{firstSentence(top.ai_summary,220)||L('Chưa có nhận định AI.')}</span></button>}
  </div>;
}
function RelatedCases({items,go}) {
  if(!items?.length)return null;
  return <div className="c-case-related"><strong>{L("Case liên quan")}</strong><ul>{items.map(item=><li key={item.related_case_id+item.relation}><button type="button" onClick={()=>go('cases',{caseId:item.related_case_id})}>
    <span>{item.title||`Case ${item.related_case_id.slice(0,8)}`}</span>
    <small>{RELATIONS[item.relation]||item.relation}{item.shared?.length?': '+item.shared.map(entity=>`${ENTITY[entity.type]||entity.type} ${entity.value}`).join(' · '):''}</small>
  </button></li>)}</ul><p>{L("Liên kết để analyst xem cùng nhau; các case không tự gộp khi chỉ chung thực thể.")}</p></div>;
}
export default function CaseOverview({caseData,go}) {
  const state=caseData.pipeline||{},buckets=caseRunBuckets(caseData.investigations||[]);
  const [selection,setSelection]=useState(null),[error,setError]=useState(''),[loading,setLoading]=useState(true);
  const candidateKey=buckets.candidates.map(run=>[run.run_id,run.analysis_status,run.ai_verdict,run.review_status].join(':')).join('|');
  useEffect(()=>{
    let live=true;setError('');setLoading(true);
    async function read(){
      for(const run of buckets.candidates){
        try{
          const payload=await api(`/api/runs/${run.run_id}/report`);
          if(!live)return;
          let candidate=caseReportSelection(run,payload);
          if(!candidate)continue;
          if(candidate.version===null){
            try{const snapshot=await api(`/api/runs/${run.run_id}/snapshot`);if(!live)return;candidate=caseReportSelection(run,payload,snapshot);}
            catch{/* Report remains useful when its snapshot version cannot be read. */}
          }
          if(live){setSelection({...candidate,caseId:caseData.case_id});setLoading(false);}return;
        }catch(problem){
          if(!live)return;
          if(problem.status&&problem.status<500)continue;
          setError(problem.message);setLoading(false);return;
        }
      }
      if(live){setSelection(null);setLoading(false);}
    }
    read();return()=>{live=false;};
  },[caseData.case_id,candidateKey]);
  const selected=selection?.caseId===caseData.case_id?selection:null;
  const assessment=selected?.assessment,total=caseData.member_pagination?.total??state.distinct_alert_count??caseData.members?.length??0;
  const latestAttempt=buckets.latest,hasSeparateAttempt=latestAttempt&&latestAttempt.run_id!==selected?.run.run_id&&!['queued','running'].includes(latestAttempt.analysis_status);
  return <section className="c-case-overview"><div className="c-case-facts"><div><span>Alert</span><strong>{total}</strong></div><div><span>{L("Nhóm hành vi")}</span><strong>{state.behavior_groups??'—'}</strong></div><div><span>{L("Sự kiện đầu")}</span><strong>{when(state.first_event_at)}</strong></div><div><span>{L("Sự kiện cuối")}</span><strong>{when(state.last_event_at)}</strong></div></div>
    {buckets.active.map(run=><div className="c-case-active-job" key={run.run_id}><span className={`c-pill c-${run.analysis_status}`}>{displayScalar(run.analysis_status)}</span><span>{B('Điều tra case', 'Case investigation')} · {run.run_id.slice(0,8)}</span><button className="c-button" onClick={()=>go('execution',{runId:run.run_id})}>{L("Tiến trình")}</button></div>)}
    <div className="c-case-ai-summary"><strong>{L("Nhận định AI")}</strong>{selected?<><span className={`c-pill c-${selected.run.ai_verdict}`}>{VERDICT_LABELS[selected.run.ai_verdict]}</span><p>{assessment.summary}</p>{assessment.recommendations?.length>0&&<ul>{assessment.recommendations.map((item,index)=><li key={index}>{item}</li>)}</ul>}<div className="c-case-summary"><span className="c-provenance-badge">{selected.version===null?L('Snapshot · chưa rõ phiên bản'):`Snapshot v${selected.version}`}</span>{selected.version!==null&&state.content_version>selected.version&&<span className="c-pill c-needs_context">{L("Có bằng chứng mới")}</span>}<span className="c-provenance-badge">{selected.run.review_status==='completed'?L('Đã review'):L('Chưa review')}</span><span>{when(selected.report.generated_at||selected.run.updated_at||selected.run.created_at)}</span></div><button className="c-button" onClick={()=>go('execution',{runId:selected.run.run_id})}>{L("Xem phiên")}</button></>:(loading?<p>{L("Đang tải…")}</p>:<TriageDigest caseId={caseData.case_id} go={go}/>)}</div>
    {hasSeparateAttempt&&<div className="c-case-active-job"><span className={`c-pill c-${latestAttempt.analysis_status}`}>{displayScalar(latestAttempt.analysis_status)}</span><span>{B('Phiên gần nhất', 'Latest run')} · {latestAttempt.run_id.slice(0,8)}</span><button className="c-button" onClick={()=>go('execution',{runId:latestAttempt.run_id})}>{L("Chi tiết")}</button></div>}
    <RelatedCases items={state.related_cases} go={go}/>
    {error&&<p className="c-error" role="alert">{error}</p>}
  </section>;
}
