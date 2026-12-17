import test from 'node:test';
import assert from 'node:assert/strict';
import {caseReportSelection,caseRunBuckets} from './caseSummary.js';

const completed={run_id:'prior',analysis_status:'completed',ai_verdict:'inconclusive',created_at:'2026-10-25T10:00:00Z'};
const report={run_id:'prior',case_version:3,assessment:{verdict:'inconclusive',summary:'Evidence remains incomplete.'}};

test('new active and failed attempts do not replace an older valid case assessment',()=>{
  const active={run_id:'active',analysis_status:'queued',created_at:'2026-10-26T12:00:00Z'};
  const failed={run_id:'failed',analysis_status:'failed',created_at:'2026-10-26T11:00:00Z'};
  const result=caseRunBuckets([failed,completed,active]);
  assert.equal(result.latest.run_id,'active');
  assert.deepEqual(result.active.map(run=>run.run_id),['active']);
  assert.deepEqual(result.candidates.map(run=>run.run_id),['prior']);
  assert.equal(caseReportSelection(result.candidates[0],{json:report}).assessment.summary,report.assessment.summary);
  assert.equal(caseReportSelection(active,{json:report}),null);
});

test('case summary version belongs to its report and never to newer case coverage',()=>{
  assert.equal(caseReportSelection(completed,{...report,covered_version:19}).version,3);
  const withoutVersion={...report,case_version:undefined,covered_version:19};
  assert.equal(caseReportSelection(completed,withoutVersion).version,null);
  assert.equal(caseReportSelection(completed,withoutVersion,{run_id:'prior',snapshot:{version:4}}).version,4);
  assert.equal(caseReportSelection(completed,withoutVersion,{run_id:'newer',snapshot:{version:19}}).version,null);
  assert.equal(caseReportSelection(completed,{...withoutVersion,snapshot_id:'s1'},{run_id:'prior',snapshot:{snapshot_id:'s2',version:9}}).version,null);
});

test('invalid or mismatched case reports are rejected before selection',()=>{
  assert.equal(caseReportSelection(completed,{...report,run_id:'wrong'}),null);
  assert.equal(caseReportSelection(completed,{...report,assessment:null}),null);
  assert.equal(caseReportSelection(completed,{...report,assessment:{...report.assessment,verdict:'benign'}}),null);
  assert.equal(caseReportSelection(completed,{...report,assessment:{...report.assessment,summary:'  '}}),null);
});
