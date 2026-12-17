import test from 'node:test';
import assert from 'node:assert/strict';
import { readWorkspaceRoute, workspaceHash } from './workspaceRoute.js';

test('a shared investigation link retains object, scope, tab and queue filters', () => {
  const selection = { caseId: 'case-123', runId: 'run-234', tab: 'graph', q: 'host & user/abc', period: 'all', readyReview: 'true', offset: '25', ai: '1', aiCaseId: 'case-123' };
  assert.deepEqual(readWorkspaceRoute(workspaceHash('alerts', selection)), { page: 'alerts', selection });
});

test('case views and settings links survive reload', () => {
  assert.deepEqual(readWorkspaceRoute('#cases?view=overdue&priority=p1'), { page: 'cases', selection: { view: 'overdue', priority: 'p1' } });
  assert.equal(readWorkspaceRoute('#audit').page, 'audit');
  assert.equal(readWorkspaceRoute('#invalid').page, 'overview');
});

test('URL state omits unsupported and credential fields', () => {
  const hash = workspaceHash('assistant', { runId: 'r', api_key: 'must-never-appear', password: 'hidden', unexpected: 'value' });
  assert.equal(hash, '#assistant?runId=r');
  assert.deepEqual(readWorkspaceRoute('#alerts?api_key=secret&runId=r').selection, { runId: 'r' });
});

test('malformed paging is bounded and false selections do not become query filters', () => {
  assert.equal(readWorkspaceRoute('#alerts?offset=-100').selection.offset, '0');
  assert.equal(readWorkspaceRoute('#alerts?offset=999999999999').selection.offset, '1000000');
  assert.equal(workspaceHash('alerts', { runId: null, q: '', ai: false }), '#alerts');
});
