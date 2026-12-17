import test from 'node:test';
import assert from 'node:assert/strict';
import {buildCaseGraph} from './caseGraph.js';
const packet={nodes:[
  {id:'case-1',type:'case',label:'Incident',source_alert_ids:[]},
  {id:'alert-1',type:'alert',label:'Process created',source_alert_ids:['a1']},
  {id:'alert-2',type:'alert',label:'Network event',source_alert_ids:['a2']},
  {id:'host-1',type:'host',label:'ws01',source_alert_ids:['a1','a2']},
  {id:'ip-1',type:'ip',label:'10.0.0.2',source_alert_ids:['a2']},
  {id:'proc-1',type:'process',label:'C:\\Windows\\powershell.exe',source_alert_ids:['a1']}
],edges:[
  {id:'e1',source:'case-1',target:'alert-1',provenance:'case_membership'},
  {id:'e2',source:'case-1',target:'alert-2',provenance:'case_membership'},
  {id:'e3',source:'alert-1',target:'host-1',provenance:'reported_telemetry'},
  {id:'e4',source:'alert-2',target:'host-1',provenance:'reported_telemetry'},
  {id:'e5',source:'alert-2',target:'ip-1',provenance:'reported_telemetry'},
  {id:'e6',source:'alert-1',target:'proc-1',provenance:'reported_telemetry'}
]};
test('entity view retains source evidence counts without inventing host-to-IP network edges',()=>{
  const graph=buildCaseGraph(packet);
  assert.equal(graph.nodes.length,4);
  const host=graph.nodes.find(node=>node.id==='host-1');
  assert.equal(host.data.sourceCount,2);
  assert.equal(graph.nodes.find(node=>node.id==='proc-1').data.title,'powershell.exe');
  assert.ok(graph.edges.every(edge=>edge.source==='case-1'));
  assert.deepEqual(graph.edges.find(edge=>edge.target==='host-1').source_alert_ids,['a1','a2']);
  assert.ok(graph.edges.every(edge=>!edge.animated&&!edge.markerEnd));
});
test('source view preserves actual endpoints, provenance and only available source records',()=>{
  const graph=buildCaseGraph(packet,{mode:'alerts',sourceLimit:1});
  assert.deepEqual(new Set(graph.nodes.map(node=>node.id)),new Set(['case-1','alert-1','host-1','proc-1']));
  assert.equal(graph.selectedAlerts,1);
  assert.equal(graph.edges.length,3);
  assert.ok(graph.edges.every(edge=>graph.nodes.some(node=>node.id===edge.source)&&graph.nodes.some(node=>node.id===edge.target)));
});
test('type filters, search, focus and user positions keep layout bounded to visible evidence',()=>{
  const graph=buildCaseGraph(packet,{types:['host','ip'],query:'ws01',positions:{'host-1':{x:555,y:123}}});
  assert.deepEqual(graph.nodes.map(node=>node.id),['case-1','host-1']);
  assert.deepEqual(graph.nodes.find(node=>node.id==='host-1').position,{x:555,y:123});
  assert.equal(buildCaseGraph(packet,{focusId:'ip-1'}).nodes.length,2);
  assert.ok(buildCaseGraph(packet).nodes.every(node=>Number.isFinite(node.position.x)&&Number.isFinite(node.position.y)));
  const sourceSearch=buildCaseGraph(packet,{mode:'alerts',query:'10.0.0.2'});
  assert.ok(sourceSearch.nodes.some(node=>node.id==='alert-2'));
  assert.ok(sourceSearch.edges.some(edge=>edge.source==='alert-2'&&edge.target==='ip-1'));
});

test('repeated image observations without GUID group visually while known process instances remain distinct',()=>{
  const repeated=structuredClone(packet);
  repeated.nodes.find(node=>node.id==='proc-1').details={image:'C:\\Windows\\powershell.exe',process_guid:null};
  repeated.nodes.push({id:'proc-2',type:'process',label:'C:\\Windows\\powershell.exe',source_alert_ids:['a2'],details:{image:'C:\\Windows\\powershell.exe'}});
  repeated.nodes.push({id:'proc-known-1',type:'process',label:'C:\\Windows\\powershell.exe',source_alert_ids:['a1'],details:{image:'C:\\Windows\\powershell.exe',process_guid:'guid-1'}});
  repeated.nodes.push({id:'proc-known-2',type:'process',label:'C:\\Windows\\powershell.exe',source_alert_ids:['a2'],details:{image:'C:\\Windows\\powershell.exe',process_guid:'guid-2'}});
  repeated.edges.push({id:'parent-guid',source:'proc-known-1',target:'proc-known-2',provenance:'observed_process_guid'});
  const graph=buildCaseGraph(repeated);
  const processes=graph.nodes.filter(node=>node.data.type==='process');
  assert.equal(processes.length,3);
  const group=processes.find(node=>node.data.details?.observation_group);
  assert.equal(group.data.details.observation_count,2);
  assert.deepEqual(group.data.source_alert_ids,['a1','a2']);
  assert.ok(group.data.label.includes('2 observations'));
  assert.equal(graph.edges.find(edge=>edge.id==='parent-guid').target,'proc-known-2');
  assert.equal(graph.edges.find(edge=>edge.id==='parent-guid').sourceHandle,'right');
  assert.equal(graph.edges.find(edge=>edge.id==='parent-guid').targetHandle,'right');
  assert.equal(graph.edges.find(edge=>edge.id==='parent-guid').pathOptions.offset,45);
  const sourceMode=buildCaseGraph(repeated,{mode:'alerts'});
  assert.equal(sourceMode.nodes.filter(node=>node.data.type==='process').length,4);
});

test('type lanes wrap dense evidence and route observations around unrelated cards',()=>{
  for(const mode of ['entities','alerts']) {
    const graph=buildCaseGraph(packet,{mode});
    const entities=graph.nodes.filter(node=>!['case','alert'].includes(node.data.type));
    assert.equal(new Set(entities.map(node=>node.position.x)).size,3);
    const byID=new Map(graph.nodes.map(node=>[node.id,node]));
    const top=Math.min(...graph.nodes.map(node=>node.position.y));
    for(const edge of graph.edges) {
      assert.equal(edge.type,'provenance');
      assert.ok(edge.data.routeY<top-30);
      const from=byID.get(edge.source),to=byID.get(edge.target);
      // Both vertical bus tracks occupy empty gutters, not an intermediate lane.
      const gutters=[from.position.x+232+26,to.position.x-26];
      for(const x of gutters)assert.ok(!graph.nodes.some(node=>x>node.position.x&&x<node.position.x+232));
    }
  }
  const dense=structuredClone(packet);
  for(let i=0;i<28;i++)dense.nodes.push({id:`extra-${i}`,type:i<14?'ip':'process',label:`evidence-${i}`,source_alert_ids:['a1']});
  const graph=buildCaseGraph(dense);
  assert.ok(Math.max(...graph.nodes.map(node=>node.position.y))<=426);
  const occupied=new Set();
  for(const node of graph.nodes){const key=`${node.position.x}:${node.position.y}`;assert.ok(!occupied.has(key));occupied.add(key);}
  assert.ok(graph.edges.every(edge=>edge.source==='case-1'));
});
