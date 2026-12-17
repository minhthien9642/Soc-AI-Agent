import test from 'node:test';
import assert from 'node:assert/strict';
import { alertPhase, decodeDisplayValue, displayScalar, humanLabel, moveWidget, shiftWidget } from './analystPresentation.js';

test('reported negative and unknown outcomes remain distinct and readable', () => {
  assert.equal(displayScalar(false), 'No');
  assert.equal(displayScalar(null), 'No information yet');
  assert.notEqual(displayScalar('blocked'), displayScalar('benign'));
  assert.match(humanLabel('commandLine'), /recorded in log/);
});

test('stored JSON strings become fields, while command literals stay literal', () => {
  assert.deepEqual(decodeDisplayValue('{"success":false}'), { success: false });
  assert.equal(decodeDisplayValue('powershell -Command { Get-Service }'), 'powershell -Command { Get-Service }');
});

test('dashboard reorder preserves membership and rejects stale drag targets', () => {
  const order = ['traffic', 'priority', 'cases'];
  assert.deepEqual(moveWidget(order, 'cases', 'traffic'), ['cases', 'traffic', 'priority']);
  assert.deepEqual(order, ['traffic', 'priority', 'cases']);
  assert.equal(moveWidget(order, 'deleted', 'cases'), order);
});

test('keyboard dashboard moves down and back up, with stable boundary behavior', () => {
  const order=['capacity','cases','history'];
  const down=shiftWidget(order,'capacity',1);
  assert.deepEqual(down,['cases','capacity','history']);
  assert.deepEqual(shiftWidget(down,'capacity',-1),order);
  assert.equal(shiftWidget(order,'capacity',-1),order);
  assert.equal(shiftWidget(order,'history',1),order);
  assert.equal(shiftWidget(order,'stale',1),order);
});

test('queued work and completed missing context do not look continuously running', () => {
  assert.match(alertPhase({ analysis_status: 'queued' }), /awaiting worker/);
  assert.match(alertPhase({ analysis_status: 'needs_context', ai_verdict: 'inconclusive' }), /Assessed/);
  assert.doesNotMatch(alertPhase({ analysis_status: 'needs_context', ai_verdict: 'inconclusive' }), /^(In progress|Running|Analysing)/);
});
