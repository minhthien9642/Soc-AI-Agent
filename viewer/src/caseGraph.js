import { L, B } from './i18n.js';
export const CASE_ENTITY_TYPES = {case:'Case',alert:L('Alert nguồn'),host:L('Thiết bị'),user:L('Tài khoản'),ip:L('Địa chỉ IP'),process:L('Tiến trình'),file:'File'};
const LANE_LABELS = {...CASE_ENTITY_TYPES,ip_source:L('IP nguồn'),ip:L('IP đích / IP')};
export const CASE_GRAPH_PROVENANCE = {
  case_membership:L('Alert thuộc case'),reported_telemetry:L('Trường được log ghi nhận'),
  observed_process_guid:L('Quan hệ tiến trình qua GUID cùng thiết bị'),case_observation:L('Thực thể được các alert trong case ghi nhận'),
  reported_parent_fields:L('Tiến trình cha ghi trong event của tiến trình con'),observed_network:L('Kết nối mạng ghi trong event'),
  observed_file:L('File được tiến trình tạo / ghi'),observed_source:L('Địa chỉ nguồn của phiên truy cập vào thiết bị'),
};
// Relations stated by telemetry between two entities (not alert membership).
const ENTITY_RELATION = new Set(['parent_process_guid','parent_process','connected_to','wrote_file','source_of','ran_process']);
const isEntity = node => node && !['case','alert'].includes(node.type);

const nodeTitle = node => node.type === 'process' ? (node.label || '').split(/[\\/]/).at(-1) || node.label : node.label;
const groupID = value => {let hash=2166136261;for(const character of value){hash^=character.charCodeAt(0);hash=Math.imul(hash,16777619);}return `process-observations:${(hash>>>0).toString(16)}`;};

function groupUnidentifiedProcessObservations(records) {
  const groups=new Map();
  for(const node of records) {
    if(node.type!=='process'||node.details?.process_guid)continue;
    const image=node.details?.image;
    if(typeof image!=='string'||!image.trim())continue;
    const key=image.trim().toLowerCase();
    groups.set(key,[...(groups.get(key)||[]),node]);
  }
  const merged=new Map();
  for(const [image,observations] of groups) {
    if(observations.length<2)continue;
    const sourceAlertIDs=[...new Set(observations.flatMap(node=>node.source_alert_ids || []))];
    const group={id:groupID(image),type:'process',label:`${observations.length} ${B('quan sát', 'observations')} · ${nodeTitle(observations[0])}`,
      source_alert_ids:sourceAlertIDs,details:{image:observations[0].details.image,
        observation_group:true,observation_count:observations.length,
        identity_note:L('Nhóm theo đường dẫn image. Thiếu Process GUID; chưa xác định cùng một phiên tiến trình.'),
        command_fields:observations.flatMap(node=>node.details?.command_fields||[]).slice(0,12)}};
    observations.forEach(node=>merged.set(node.id,group));
  }
  const seen=new Set();
  const grouped=records.flatMap(node=>{const replacement=merged.get(node.id)||node;if(seen.has(replacement.id))return [];seen.add(replacement.id);return [replacement];});
  grouped.alias=new Map([...merged].map(([id,group])=>[id,group.id]));
  return grouped;
}

// Grouping changes presentation only. Every aggregated edge retains the exact
// source alert IDs; no entity-to-entity relationship is inferred by co-occurrence.
export function buildCaseGraph(packet, {mode='entities',types=['host','user','ip','process'],query='',sourceLimit=12,focusId=null,positions={}}={}) {
  const available = packet?.nodes || [];
  const caseNode = available.find(node => node.type === 'case');
  if (!caseNode) return {nodes:[],edges:[],sourceAlerts:[],selectedAlerts:0,omittedEntities:0};
  const sourceAlerts = available.filter(node => node.type === 'alert').slice(0,sourceLimit);
  const alertIDs = new Set(sourceAlerts.flatMap(node => node.source_alert_ids || []));
  const alertNodes = new Set(sourceAlerts.map(node => node.id));
  const requestedTypes = new Set(types);
  const scopedRecords = available.filter(node => node.id === caseNode.id || (node.type === 'alert' ? mode === 'alerts' && alertNodes.has(node.id)
    : requestedTypes.has(node.type) && (node.source_alert_ids || []).some(id => alertIDs.has(id))));
  const scoped=mode==='entities'?groupUnidentifiedProcessObservations(scopedRecords):scopedRecords;
  const matching = query.trim().toLowerCase();
  const searchIDs = new Set(scoped.filter(node => `${node.label} ${node.details?.image||''} ${(node.source_alert_ids || []).join(' ')}`.toLowerCase().includes(matching)).map(node=>node.id));
  if (matching && mode==='alerts') {
    // Keep the alert that supplies a matching entity, so its relationship and
    // provenance do not disappear from a search result.
    const matchingAlertIDs = new Set(scoped.filter(node=>searchIDs.has(node.id)).flatMap(node=>node.source_alert_ids || []));
    sourceAlerts.filter(node=>(node.source_alert_ids || []).some(id=>matchingAlertIDs.has(id))).forEach(node=>searchIDs.add(node.id));
  }
  let records = scoped.filter(node => node.type === 'case' || !matching || searchIDs.has(node.id));
  let ids = new Set(records.map(node => node.id));
  let relations;
  if (mode === 'alerts') relations = (packet.edges || []).filter(edge => ids.has(edge.source) && ids.has(edge.target));
  else {
    // Entity view: draw what telemetry states between entities; a "belongs to case" spoke only for an entity with no such relation.
    const alias=scoped.alias||new Map(), byId=new Map(available.map(node=>[node.id,node])), seenEdge=new Set();
    const entityEdges=(packet.edges||[]).filter(edge=>(ENTITY_RELATION.has(edge.relation)||edge.provenance==='observed_process_guid')&&isEntity(byId.get(edge.source))&&isEntity(byId.get(edge.target)))
      .map(edge=>({...edge,source:alias.get(edge.source)||edge.source,target:alias.get(edge.target)||edge.target}))
      .filter(edge=>edge.source!==edge.target&&ids.has(edge.source)&&ids.has(edge.target)&&(!edge.source_alert_ids||edge.source_alert_ids.some(id=>alertIDs.has(id))))
      .filter(edge=>{const key=`${edge.source}|${edge.target}|${edge.relation}`;if(seenEdge.has(key))return false;seenEdge.add(key);return true;});
    // A user "ran" the root of a process chain; repeating the spoke to every descendant only adds noise.
    const hasParent=new Set(entityEdges.filter(edge=>edge.relation?.startsWith('parent_process')||edge.provenance==='observed_process_guid').map(edge=>edge.target));
    const parentOf=new Map(entityEdges.filter(edge=>hasParent.has(edge.target)&&(edge.relation?.startsWith('parent_process')||edge.provenance==='observed_process_guid')).map(edge=>[edge.target,edge.source]));
    const root=id=>{let cur=id;const seen=new Set();while(parentOf.has(cur)&&!seen.has(cur)){seen.add(cur);cur=parentOf.get(cur);}return cur;};
    for(let i=entityEdges.length-1;i>=0;i--){
      const edge=entityEdges[i];
      if(edge.relation!=='ran_process'||!hasParent.has(edge.target))continue;
      entityEdges.splice(i,1);
      const top=root(edge.target),key=`${edge.source}|${top}|ran_process`;
      if(!seenEdge.has(key)){seenEdge.add(key);entityEdges.push({...edge,id:`${edge.id}:root`,target:top,label:L('Chạy chuỗi tiến trình')});}
    }
    const linked=new Set(entityEdges.flatMap(edge=>[edge.source,edge.target]));
    relations=[...records.filter(node=>node.type!=='case'&&!linked.has(node.id)).map(node=>{
      const sources=(node.source_alert_ids||[]).filter(id=>alertIDs.has(id));
      return {id:`case-observation:${node.id}`,source:caseNode.id,target:node.id,relation:'case_observation',
        label:`${sources.length} alert`,provenance:'case_observation',source_alert_ids:sources};
    }),...entityEdges];
  }
  if (focusId && ids.has(focusId)) {
    const neighbors = new Set([focusId,...relations.filter(edge => edge.source === focusId || edge.target === focusId).flatMap(edge => [edge.source,edge.target])]);
    records = records.filter(node => neighbors.has(node.id)); ids = new Set(records.map(node => node.id));
    relations = relations.filter(edge => ids.has(edge.source) && ids.has(edge.target));
  }
  // Lanes group evidence types, not attack stages. Wrapping after four cards
  // bounds vertical growth; relations still come exclusively from source data.
  const nodes=[];
  let column=0;
  const lane=node=>node.type==='ip'&&node.details?.role==='source'?'ip_source':node.type;
  // Process chains read top-down: a root process first, each child below its parent.
  const parentOf=new Map(relations.filter(edge=>edge.relation?.startsWith('parent_process')||edge.provenance==='observed_process_guid').map(edge=>[edge.target,edge.source]));
  const depth=id=>{let d=0,cur=id;const seen=new Set();while(parentOf.has(cur)&&!seen.has(cur)){seen.add(cur);cur=parentOf.get(cur);d++;}return d;};
  for(const type of ['case','alert','ip_source','host','user','process','file','ip']) {
    const group=records.filter(node=>lane(node)===type);
    if(type==='process'&&mode==='entities')group.sort((a,b)=>depth(a.id)-depth(b.id));
    if(!group.length)continue;
    group.forEach((node,index)=>nodes.push({id:node.id,type:'caseEvidence',position:positions[node.id]||{x:(column+Math.floor(index/4))*320,y:(index%4)*142},
      data:{...node,title:nodeTitle(node),laneHeader:index%4===0?`${LANE_LABELS[type]} · ${group.length>4?`${index+1}–${Math.min(index+4,group.length)} / ${group.length}`:group.length}`:null,sourceCount:(node.source_alert_ids||[]).filter(id=>alertIDs.has(id)).length}}));
    column+=Math.ceil(group.length/4);
  }
  const height=Math.max(...nodes.map(node=>node.position.y+104),104);
  const center=nodes.find(node=>node.data.type==='case');
  if(center&&!positions[center.id])center.position.y=Math.max(0,(height-104)/2);
  const byID = new Map(nodes.map(node=>[node.id,node]));
  const routeTop=Math.min(...nodes.map(node=>node.position.y),0)-76;
  const edges = relations.map((edge,index) => {
    const sourceX=byID.get(edge.source).position.x,targetX=byID.get(edge.target).position.x;
    const forward = targetX >= sourceX;
    const explicitParent = edge.provenance==='observed_process_guid';
    const outsideParent=explicitParent&&sourceX===targetX;
    if(mode==='entities'&&explicitParent){
      return {...edge,type:'smoothstep',sourceHandle:'right',targetHandle:'right',pathOptions:{offset:45,borderRadius:8},data:{...edge},animated:false,
        label:'Cha → con · GUID',style:{stroke:'var(--accent)',strokeWidth:2,opacity:0.9},labelStyle:{fill:'var(--text)',fontSize:11.5},
        labelBgStyle:{fill:'var(--surface)',fillOpacity:0.96},labelBgPadding:[4,2],markerEnd:{type:'arrowclosed',color:'var(--accent)'}};
    }
    if(mode==='entities'&&ENTITY_RELATION.has(edge.relation)&&!explicitParent){
      return {...edge,type:'smoothstep',sourceHandle:forward?'right':'left',targetHandle:forward?'left':'right',
        ...(sourceX===targetX?{sourceHandle:'right',targetHandle:'right',pathOptions:{offset:40,borderRadius:8}}:{}),
        data:{...edge},animated:false,label:edge.label,
        style:{stroke:'var(--edge)',strokeWidth:1.6,opacity:0.9},labelStyle:{fill:'var(--text)',fontSize:11.5},
        labelBgStyle:{fill:'var(--surface)',fillOpacity:0.96},labelBgPadding:[4,2],markerEnd:{type:'arrowclosed',color:'var(--edge)'}};
    }
    return {...edge,sourceHandle:outsideParent?'right':forward?'right':'left',targetHandle:outsideParent?'right':forward?'left':'right',type:'provenance',
      ...(outsideParent?{pathOptions:{offset:45,borderRadius:8}}:{}),
      data:{...edge,routeY:routeTop-(index%8)*12},animated:false,label:explicitParent?'Cha → con · GUID':edge.label,
      style:{stroke:explicitParent?'var(--accent)':'var(--edge)',strokeWidth:explicitParent?2.5:1.35,opacity:0.8},
      labelStyle:{fill:'var(--c-muted,#8ca0b9)',fontSize:12},labelBgStyle:{fill:'var(--c-panel,#fff)',fillOpacity:0.96},
      ...(explicitParent?{markerEnd:{type:'arrowclosed',color:'var(--c-accent,#36a6a9)'}}:{})};
  });
  const stamps=sourceAlerts.map(node=>node.event_time).filter(stamp=>stamp&&Number.isFinite(Date.parse(stamp))).sort((a,b)=>Date.parse(a)-Date.parse(b));
  return {nodes,edges,sourceAlerts,selectedAlerts:sourceAlerts.length,omittedEntities:scoped.length-records.length,
    timeRange:{first:stamps[0]||null,last:stamps.at(-1)||null}};
}
