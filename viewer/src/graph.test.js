import test from 'node:test';
import assert from 'node:assert/strict';
import { getSmoothStepPath, Position } from '@xyflow/system';
import { createGraph, createSystemMap, durationLabel, groupSteps } from './graph.js';

const event = (event_id, step_id, node, status, parent_step_id, extra = {}) => ({
  event_id, step_id, node, status, parent_step_id, kind: `${node}.${status}`,
  created_at: `2026-10-19T10:00:0${event_id}Z`, data: {}, ...extra,
});

test('a repeated model/tool loop keeps actual invocation identities and causal parents', () => {
  const trace = [
    event(1, 'decision-1', 'decide', 'completed', null),
    event(2, 'policy-1', 'policy', 'completed', 'decision-1'),
    event(3, 'lookup-1', 'tool_lookup_indicator', 'running', 'policy-1', { data: { tool: 'lookup_indicator' } }),
    event(4, 'lookup-1', 'tool_lookup_indicator', 'failed', 'policy-1', { data: { tool: 'lookup_indicator', duration_ms: 212 } }),
    event(5, 'decision-2', 'decide', 'completed', 'lookup-1'),
    event(6, 'report-1', 'report', 'completed', 'decision-2'),
  ];
  const graph = createGraph(null, trace, 'expanded', 'lookup-1');
  assert.equal(graph.nodes.length, 5);
  assert.equal(graph.steps.find(step => step.id === 'lookup-1').duration_ms, 212);
  assert.equal(graph.nodes.find(node => node.id === 'lookup-1').selected, true);
  assert.deepEqual(graph.edges.map(edge => [edge.source, edge.target]), [
    ['decision-1', 'policy-1'], ['policy-1', 'lookup-1'], ['lookup-1', 'decision-2'], ['decision-2', 'report-1'],
  ]);
});

test('tool authorization, dispatch and execution remain distinct steps in the trace', () => {
  const trace = [
    event(1, 'policy-1', 'policy', 'completed', null, { data: { tool_name: 'get_event_timeline' } }),
    event(2, 'dispatch-1', 'tool', 'completed', 'policy-1', { data: { tool_name: 'get_event_timeline' } }),
    event(3, 'call-1', 'tool_get_event_timeline', 'completed', 'dispatch-1', { data: { tool_name: 'get_event_timeline' } }),
  ];
  assert.deepEqual(groupSteps(trace).map(step => step.label), [
    'Tool policy · get_event_timeline', 'Run check · get_event_timeline', 'get_event_timeline',
  ]);
});

test('filtered trace never invents causal edges across hidden or missing parents', () => {
  const trace = [event(1, 'first', 'policy', 'denied', 'missing'),
    event(2, 'second', 'decide', 'completed', 'first'),
    event(3, 'third', 'tool', 'failed', 'second')];
  const graph = createGraph(null, trace, 'expanded', null, 'issues');
  assert.deepEqual(graph.nodes.map(node => node.id), ['first', 'third']);
  assert.equal(graph.edges.length, 0);
});

test('backend-provided tool nodes and conditional loops render without a hardcoded catalog', () => {
  const definition = {
    nodes: [{ id: 'context' }, { id: 'decide' }, { id: 'tool_future_connector', label: 'Future connector' }, { id: 'report' }],
    edges: [{ source: 'context', target: 'decide' }, { source: 'decide', target: 'tool_future_connector', conditional: true },
      { source: 'tool_future_connector', target: 'decide' }, { source: 'decide', target: 'report' }],
  };
  const graph = createGraph(definition, [], 'overview');
  assert.equal(graph.nodes.find(node => node.id === 'tool_future_connector').data.label, 'Future connector');
  assert.equal(graph.edges.length, 4);
  assert.ok(graph.nodes.every(node => Number.isFinite(node.position.x) && Number.isFinite(node.position.y)));
  assert.equal(new Set(graph.nodes.map(node => `${node.position.x},${node.position.y}`)).size, 4);
  assert.ok(graph.edges.some(edge => edge.style.strokeDasharray === '5 5'));
});

test('invocation layout places observed sibling tools in one rank without inventing fan-in edges',()=>{
  const trace=[event(1,'router','decide','completed',null),event(2,'guard','policy','completed','router'),
    event(3,'chain','tool_get_process_chain','completed','guard'),event(4,'decode','tool_inspect_encoded_command','completed','guard'),
    event(5,'synthesis','decide','completed','decode'),event(6,'report','report','completed','synthesis')];
  const graph=createGraph(null,trace,'expanded');
  const chain=graph.nodes.find(node=>node.id==='chain'),decode=graph.nodes.find(node=>node.id==='decode');
  assert.equal(chain.position.x,decode.position.x);
  assert.notEqual(chain.position.y,decode.position.y);
  assert.ok(graph.nodes.find(node=>node.id==='guard').position.x<chain.position.x);
  assert.ok(graph.nodes.find(node=>node.id==='synthesis').position.x>decode.position.x);
  assert.ok(!graph.edges.some(edge=>edge.source==='chain'&&edge.target==='synthesis'));
  assert.deepEqual(graph.edges.map(edge=>[edge.source,edge.target]),trace.filter(item=>item.parent_step_id).map(item=>[item.parent_step_id,item.step_id]));
});

test('a failed analysis does not change successful report persistence into a failed graph node', () => {
  const trace = [event(1, 'report-1', 'report', 'completed', null),
    event(2, 'report-1', 'report', 'failed', null, { kind: 'run.done', data: { analysis_status: 'failed' } })];
  assert.equal(groupSteps(trace)[0].status, 'completed');
  assert.equal(createGraph({ nodes: [{ id: 'report' }], edges: [] }, trace, 'overview').nodes[0].data.status, 'completed');
});

test('planning stays on the main agent path instead of widening the canvas with an orphan row', () => {
  const names = ['__start__', 'context', 'plan', 'decide', 'policy', 'tool', 'validate', 'report', '__end__',
    'tool_get_related_events', 'tool_get_process_chain', 'tool_get_asset_authorization', 'tool_retrieve_playbook',
    'tool_lookup_indicator', 'tool_get_event_timeline', 'tool_inspect_encoded_command', 'tool_lookup_security_reference',
    'tool_query_siem_logs', 'tool_get_finding_documents', 'tool_inspect_web_request'];
  const graph = createGraph({ nodes: names.map(id => ({ id })), edges: [] }, [], 'overview');
  const byId = new Map(graph.nodes.map(node => [node.id, node]));
  assert.equal(byId.get('plan').position.y, byId.get('context').position.y);
  assert.ok(byId.get('plan').position.x > byId.get('context').position.x);
  assert.ok(byId.get('plan').position.x < byId.get('decide').position.x);
  assert.equal(byId.get('plan').data.label, 'Plan checks');
  assert.ok(Math.max(...graph.nodes.map(node => node.position.y)) <= 450);
  assert.equal(new Set(graph.nodes.map(node => `${node.position.x},${node.position.y}`)).size, names.length);
});

test('history replay uses only the supplied event prefix and keeps missing timings unknown', () => {
  const trace = [event(1, 'tool-1', 'tool', 'running', null),
    event(2, 'tool-1', 'tool', 'completed', null)];
  assert.equal(groupSteps(trace.slice(0, 1))[0].status, 'running');
  assert.equal(groupSteps(trace.slice(0, 1))[0].duration_ms, null);
  assert.equal(groupSteps(trace)[0].duration_ms, 1000);
  assert.equal(durationLabel(null), '—');
  assert.equal(durationLabel(1250), '1.3 s');
});

test('interrupted provider calls remain visible as uncertain outcomes in the issues filter', () => {
  const trace = [event(1, 'call-1', 'decide', 'running', null, { kind: 'llm.started' }),
    event(2, 'call-1', 'decide', 'interrupted', null, { kind: 'llm.interrupted', data: { outcome: 'unknown', replayed: false } })];
  const graph = createGraph(null, trace, 'expanded', null, 'issues');
  assert.equal(graph.nodes.length, 1);
  assert.equal(graph.nodes[0].data.status, 'interrupted');
  assert.equal(graph.steps[0].latest.data.outcome, 'unknown');
});

test('terminal history never paints old start markers as active work', () => {
  const trace = [event(1, 'intake-history', 'intake', 'queued', null),
    event(2, 'worker-history', 'worker', 'running', 'intake-history', {kind:'run.started'}),
    event(3, 'model-unfinished', 'decide', 'running', 'worker-history', {kind:'llm.started'}),
    event(4, 'review-history', 'review', 'pending', 'model-unfinished'),
    event(5, 'delivery-history', 'outbox', 'queued', 'review-history')];
  const steps = groupSteps(trace, 'failed');
  assert.equal(steps.find(step => step.id === 'model-unfinished').status, 'interrupted');
  assert.equal(steps.find(step => step.id === 'worker-history').status, 'recorded');
  assert.equal(steps.find(step => step.id === 'intake-history').status, 'recorded');
  assert.equal(steps.find(step => step.id === 'review-history').status, 'awaiting_review');
  assert.equal(steps.find(step => step.id === 'delivery-history').status, 'pending_delivery');
  const graph = createGraph(null, trace, 'expanded', null, 'all', 'failed');
  assert.ok(graph.nodes.every(node => node.data.status !== 'running'));
  assert.ok(graph.edges.every(edge => !edge.animated));
  // A historical replay prefix remains explicitly active at its recorded moment.
  assert.equal(groupSteps(trace.slice(0, 3)).at(-1).status, 'running');
});

test('overall component map does not depend on a case or manufacture execution statuses', () => {
  const graph = createSystemMap('controller');
  assert.equal(graph.nodes.length, 10);
  assert.equal(graph.steps.length, 0);
  assert.ok(graph.nodes.every(node => node.data.status === 'design' && node.data.architecture));
  assert.equal(graph.nodes.find(node => node.id === 'controller').selected, true);
  assert.ok(graph.nodes.some(node => node.id === 'analyst_rag' && node.data.subtitle.includes('FTS5')));
  assert.ok(graph.nodes.some(node => node.id === 'analyst_case' && node.data.description.includes('review riêng')));
  assert.ok(!graph.nodes.some(node => /response_plan|approval|response_verify/.test(node.id)));
});

test('overall layout remains compact and every displayed connection has a real endpoint', () => {
  const graph = createSystemMap();
  const ids = new Set(graph.nodes.map(node => node.id));
  assert.equal(new Set(graph.nodes.map(node => `${node.position.x},${node.position.y}`)).size, 10);
  assert.ok(Math.max(...graph.nodes.map(node => node.position.x)) <= 800);
  assert.ok(Math.max(...graph.nodes.map(node => node.position.y)) <= 350);
  assert.ok(graph.edges.every(edge => ids.has(edge.source) && ids.has(edge.target)));
  assert.ok(graph.edges.every(edge => edge.sourceHandle?.startsWith('source-') && edge.targetHandle?.startsWith('target-')));
  assert.equal(graph.edges.find(edge => edge.source === 'storage').targetHandle, 'target-top');
  assert.equal(graph.edges.find(edge => edge.source === 'source').label, undefined);
  assert.equal(graph.edges.find(edge => edge.source === 'ai_report').label, undefined);
  assert.equal(graph.edges.find(edge => edge.source === 'storage').label, 'Worker nhận run');
});

test('LangGraph boundaries remain structural and are not reported as unexecuted steps', () => {
  const definition = { nodes: [{ id: '__start__' }, { id: 'context' }, { id: '__end__' }],
    edges: [{ source: '__start__', target: 'context' }, { source: 'context', target: '__end__' }] };
  const graph = createGraph(definition, [event(1, 'context-1', 'context', 'completed', null)], 'overview');
  assert.equal(graph.nodes.find(node => node.id === '__start__').data.status, 'boundary');
  assert.equal(graph.nodes.find(node => node.id === '__end__').data.status, 'boundary');
  assert.equal(graph.nodes.find(node => node.id === 'context').data.status, 'completed');
  assert.ok(graph.nodes.find(node => node.id === '__start__').data.subtitle.includes('không có event riêng'));
});

test('RAG read-only dependencies route outside component cards instead of crossing the analyst or tools', () => {
  const graph = createSystemMap();
  const byId = new Map(graph.nodes.map(node => [node.id, node]));
  const rag = byId.get('analyst_rag');
  const storage = byId.get('storage');
  const model = byId.get('local_model');
  const dimensions = { width: 226, height: 108 };
  const read = graph.edges.find(edge => edge.id === 'system-rag-storage');
  const qa = graph.edges.find(edge => edge.id === 'system-rag-local_model');
  assert.equal(read.label, 'Đọc SQLite');
  assert.equal(qa.label, 'Gọi model');
  assert.ok(read.data.readonly && qa.data.readonly);
  assert.ok(read.style.strokeDasharray && qa.style.strokeDasharray);
  const [, readX] = getSmoothStepPath({ sourceX: rag.position.x + dimensions.width,
    sourceY: rag.position.y + dimensions.height / 2, sourcePosition: Position.Right,
    targetX: storage.position.x + dimensions.width, targetY: storage.position.y + dimensions.height / 2,
    targetPosition: Position.Right, ...read.pathOptions });
  const [, , qaY] = getSmoothStepPath({ sourceX: rag.position.x + dimensions.width / 2,
    sourceY: rag.position.y + dimensions.height, sourcePosition: Position.Bottom,
    targetX: model.position.x + dimensions.width / 2, targetY: model.position.y + dimensions.height,
    targetPosition: Position.Bottom, ...qa.pathOptions });
  assert.ok(readX > Math.max(...graph.nodes.map(node => node.position.x + dimensions.width)));
  assert.ok(qaY > Math.max(...graph.nodes.map(node => node.position.y + dimensions.height)));
});
