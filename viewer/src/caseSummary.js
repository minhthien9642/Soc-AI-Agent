const VERDICTS=new Set(['benign','malicious','inconclusive']);

export function caseRunBuckets(runs=[]) {
  const ordered=[...runs].sort((a,b)=>Date.parse(b.created_at||0)-Date.parse(a.created_at||0));
  return {
    latest:ordered[0]||null,
    active:ordered.filter(run=>['queued','running'].includes(run.analysis_status)),
    candidates:ordered.filter(run=>['completed','needs_context'].includes(run.analysis_status)&&VERDICTS.has(run.ai_verdict)),
  };
}

export function caseReportSelection(run,payload,snapshotPayload=null) {
  const report=payload?.json||payload;
  if(!run||!['completed','needs_context'].includes(run.analysis_status)||!VERDICTS.has(run.ai_verdict))return null;
  if(!report||report.run_id!==run.run_id||!report.assessment||report.assessment.verdict!==run.ai_verdict||typeof report.assessment.summary!=='string'||!report.assessment.summary.trim())return null;
  let version=Number.isInteger(report.case_version)&&report.case_version>0?report.case_version:null;
  const snapshot=snapshotPayload?.snapshot;
  if(version===null&&snapshotPayload?.run_id===run.run_id&&Number.isInteger(snapshot?.version)&&snapshot.version>0&&(!report.snapshot_id||snapshot.snapshot_id===report.snapshot_id))version=snapshot.version;
  return {run,report,assessment:report.assessment,version};
}
