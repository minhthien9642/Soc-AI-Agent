import { L, B } from './i18n.js';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Background, BaseEdge, Controls, Handle, Position, ReactFlow, useEdgesState, useNodesInitialized, useNodesState, useReactFlow } from '@xyflow/react';
import { api } from './api.js';
import AnalystFields from './AnalystFields.jsx';
import { buildCaseGraph, CASE_ENTITY_TYPES, CASE_GRAPH_PROVENANCE } from './caseGraph.js';
import { displayScalar } from './analystPresentation.js';
import { PRIORITY_LABELS } from './graph.js';
import './case-graph.css';
import './case-workspace.css';

const TYPE_NAMES=['host','user','ip','process','file'];
const time=value=>value&&Number.isFinite(Date.parse(value))?new Date(value).toLocaleString('vi-VN'):L('Chưa có thời gian sự kiện');
const loadPositions=caseId=>{try{return JSON.parse(localStorage.getItem(`soc-case-graph:${caseId}`)||'{}');}catch{return {};}};
const savePositions=(caseId,value)=>{try{localStorage.setItem(`soc-case-graph:${caseId}`,JSON.stringify(value));}catch{/* The graph stays usable when browser storage is disabled. */}};
function TypeIcon({type}) {
  return <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{type==='host'?<><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8m-4-4v4"/></>:type==='user'?<><circle cx="12" cy="8" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/></>:type==='ip'?<><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a18 18 0 0 1 0 18 18 18 0 0 1 0-18Z"/></>:type==='process'?<><rect x="5" y="5" width="14" height="14" rx="2"/><path d="m9 9 3 3-3 3m5 0h2M9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3"/></>:type==='alert'?<><path d="m12 3 10 18H2Z"/><path d="M12 9v5m0 3h.01"/></>:type==='file'?<><path d="M6 3h8l4 4v14H6Z"/><path d="M14 3v4h4"/></>:<><path d="M3 7h7l2-3h9v16H3Z"/><path d="M7 12h10m-10 4h6"/></>}</svg>;
}
function CaseNode({data,selected}) {
  return <div className={`case-evidence-node type-${data.type} ${selected?'is-selected':''}`}>
    {data.laneHeader&&<span className="case-lane-label">{data.laneHeader}</span>}
    <Handle type="target" id="left" position={Position.Left}/><Handle type="source" id="left" position={Position.Left}/>
    <div className="case-node-type"><TypeIcon type={data.type}/>{CASE_ENTITY_TYPES[data.type]}{data.priority&&<b>{PRIORITY_LABELS[data.priority]||data.priority}</b>}</div>
    <strong title={data.label}>{data.title}</strong><small>{data.type==='case'?L('Phạm vi case'):`${data.details?.process_guid?`GUID …${String(data.details.process_guid).slice(-8)} · `:''}${data.sourceCount} ${B('alert nguồn', 'source alerts')}`}</small>
    <Handle type="target" id="right" position={Position.Right}/><Handle type="source" id="right" position={Position.Right}/>
  </div>;
}
const NODE_TYPES={caseEvidence:CaseNode};
function ProvenanceEdge({id,sourceX,sourceY,targetX,targetY,sourcePosition,targetPosition,data,style,markerEnd,label,selected}) {
  // Observation lines travel above the lanes and down their empty gutters.
  // They never pass through an unrelated card, which would suggest a chain.
  const sx=sourceX+(sourcePosition==='left'?-26:26),tx=targetX+(targetPosition==='right'?26:-26);
  const top=Math.min(data.routeY,sourceY-52,targetY-52);
  const path=`M ${sourceX} ${sourceY} L ${sx} ${sourceY} L ${sx} ${top} L ${tx} ${top} L ${tx} ${targetY} L ${targetX} ${targetY}`;
  return <BaseEdge id={id} path={path} style={{...style,opacity:selected?1:style.opacity,strokeWidth:selected?2.5:style.strokeWidth}} markerEnd={markerEnd} label={selected?label:undefined} labelX={(sx+tx)/2} labelY={top} labelStyle={{fill:'var(--text)',fontSize:12}} labelBgStyle={{fill:'var(--surface)'}}/>;
}
const EDGE_TYPES={provenance:ProvenanceEdge};
function FitGraph({viewKey,fitRef}) {
  const initialized=useNodesInitialized(),{fitView}=useReactFlow();
  const fit=useCallback(()=>fitView({padding:.16,minZoom:.8,maxZoom:1,duration:180}),[fitView]);
  useEffect(()=>{fitRef.current=fit;return()=>{fitRef.current=null;};},[fit,fitRef]);
  useEffect(()=>{if(!initialized)return;const frame=requestAnimationFrame(fit);return()=>cancelAnimationFrame(frame);},[initialized,viewKey,fit]);
  return null;
}

export default function CaseEvidenceGraph({caseId,onOpenAlert}) {
  const [packet,setPacket]=useState(null),[error,setError]=useState(''),[loading,setLoading]=useState(false);
  const [mode,setMode]=useState('entities'),[types,setTypes]=useState(TYPE_NAMES),[layout,setLayout]=useState(()=>window.matchMedia('(max-width:760px)').matches?'list':'canvas');
  const [query,setQuery]=useState(''),[sourceLimit,setSourceLimit]=useState(12),[selectedId,setSelectedId]=useState(null),[selectedEdge,setSelectedEdge]=useState(null),[focus,setFocus]=useState(null);
  const [positions,setPositions]=useState(()=>loadPositions(caseId)),[maximized,setMaximized]=useState(false),[showTimeline,setShowTimeline]=useState(false);
  const [theme,setTheme]=useState(()=>document.documentElement.dataset.theme||'light');
  const [nodes,setNodes,onNodesChange]=useNodesState([]),[edges,setEdges,onEdgesChange]=useEdgesState([]);
  const fitRef=useRef(null),request=useRef(0),panelRef=useRef(null),maximizeRef=useRef(null);
  const refresh=useCallback(async()=>{if(!caseId)return;const version=++request.current;setLoading(true);try{const result=await api(`/api/cases/${encodeURIComponent(caseId)}/graph`);if(version===request.current){setPacket(result);setError('');}}catch(problem){if(version===request.current)setError(problem.message);}finally{if(version===request.current)setLoading(false);}},[caseId]);
  useEffect(()=>{setPacket(null);setSelectedId(null);setSelectedEdge(null);setFocus(null);setPositions(loadPositions(caseId));refresh();return()=>{request.current++;};},[caseId,refresh]);
  useEffect(()=>{const observer=new MutationObserver(()=>setTheme(document.documentElement.dataset.theme||'light'));observer.observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});return()=>observer.disconnect();},[]);
  useEffect(()=>{
    if(!maximized)return;
    const previous=document.activeElement,previousOverflow=document.body.style.overflow;document.body.style.overflow='hidden';
    const focusFrame=requestAnimationFrame(()=>maximizeRef.current?.focus());
    const keydown=event=>{
      if(event.key==='Escape'){event.preventDefault();event.stopPropagation();setMaximized(false);return;}
      if(event.key!=='Tab')return;
      const panel=panelRef.current;if(!panel)return;
      const focusable=[...panel.querySelectorAll('button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),a[href],summary,[tabindex]:not([tabindex="-1"])')].filter(element=>element.getClientRects().length>0),first=focusable[0],last=focusable.at(-1);
      if(!panel.contains(document.activeElement)){event.preventDefault();event.stopPropagation();(event.shiftKey?last:first)?.focus();}
      else if(event.shiftKey&&document.activeElement===first){event.preventDefault();last?.focus();}
      else if(!event.shiftKey&&document.activeElement===last){event.preventDefault();first?.focus();}
    };
    window.addEventListener('keydown',keydown,true);return()=>{window.removeEventListener('keydown',keydown,true);cancelAnimationFrame(focusFrame);document.body.style.overflow=previousOverflow;if(previous?.isConnected)previous.focus();};
  },[maximized]);
  const graph=useMemo(()=>buildCaseGraph(packet,{mode,types,query,sourceLimit,focusId:focus,positions}),[packet,mode,types,query,sourceLimit,focus,positions]);
  useEffect(()=>{setNodes(graph.nodes.map(node=>({...node,selected:node.id===selectedId})));setEdges(graph.edges.map(edge=>({...edge,selected:edge.id===selectedEdge?.id})));},[graph,selectedId,selectedEdge?.id,setNodes,setEdges]);
  const selected=graph.nodes.find(node=>node.id===selectedId)?.data || packet?.nodes.find(node=>node.id===selectedId);
  const related=graph.sourceAlerts.filter(node=>selectedEdge?(selectedEdge.source_alert_ids||[]).some(id=>(node.source_alert_ids||[]).includes(id)):selected?.type==='case'||(selected?.source_alert_ids||[]).some(id=>(node.source_alert_ids||[]).includes(id)));
  const entities=graph.nodes.filter(node=>!['case','alert'].includes(node.data.type)),viewKey=`${caseId}:${mode}:${types.join(',')}:${query}:${sourceLimit}:${focus}:${maximized}:${layout}`;
  const selectNode=id=>{setSelectedId(id);setSelectedEdge(null);};
  const closeInspector=()=>{setSelectedId(null);setSelectedEdge(null);};
  const savePosition=(_,node)=>setPositions(previous=>{const next={...previous,[node.id]:node.position};savePositions(caseId,next);return next;});
  const toggleType=type=>{setTypes(previous=>previous.includes(type)?previous.filter(value=>value!==type):[...previous,type]);setFocus(null);closeInspector();};
  const reset=()=>{setPositions({});savePositions(caseId,{});requestAnimationFrame(()=>fitRef.current?.());};
  const total=packet?.coverage?.total_alerts??graph.selectedAlerts,inspecting=!!selected||!!selectedEdge;
  const openSource=alert=>onOpenAlert?.({runId:alert.details?.run_id,alertId:alert.details?.alert_id,caseId});
  return <section ref={panelRef} className={`case-graph-panel c-card case-graph-v2 ${maximized?'case-graph-maximized':''}`} role={maximized?'dialog':undefined} aria-modal={maximized?true:undefined} aria-label={L("Bản đồ bằng chứng của case")}>
    <header><div><h2>{L("Liên kết bằng chứng")}</h2><p>{packet?B(`${graph.selectedAlerts} / ${total} alert nguồn · ${entities.length} thực thể hiển thị`, `${graph.selectedAlerts} / ${total} source alerts · ${entities.length} entities shown`):L('Đang đọc case')}<span className="case-graph-scope-label">{L("Quan hệ quan sát")}</span></p></div><div className="case-graph-actions"><button type="button" className="c-button" onClick={refresh} disabled={loading}>{loading?L('Đang tải…'):L('Làm mới')}</button><button type="button" ref={maximizeRef} className="c-button" onClick={()=>setMaximized(value=>!value)}>{maximized?L('Thu gọn'):L('Toàn màn hình')}</button></div></header>
    <div className="case-graph-toolbar"><div className="case-graph-modes" role="group" aria-label={L("Kiểu bản đồ")}><button type="button" className={`c-button ${mode==='entities'?'primary':''}`} aria-pressed={mode==='entities'} onClick={()=>{setMode('entities');setFocus(null);closeInspector();}}>{L("Thực thể")}</button><button type="button" className={`c-button ${mode==='alerts'?'primary':''}`} aria-pressed={mode==='alerts'} onClick={()=>{setMode('alerts');setFocus(null);closeInspector();}}>{L("Alert nguồn")}</button></div><label className="case-graph-search"><input aria-label={L("Tìm thực thể trên bản đồ")} placeholder={L("Tìm host, tài khoản, IP, tiến trình…")} value={query} onChange={event=>{setQuery(event.target.value);setFocus(null);closeInspector();}}/></label><select aria-label={L("Số alert trên bản đồ")} value={sourceLimit} onChange={event=>{setSourceLimit(Number(event.target.value));setFocus(null);closeInspector();}}><option value={12}>{L("12 alert gần nhất")}</option><option value={40}>{L("40 alert gần nhất")}</option><option value={80}>{L("80 alert gần nhất")}</option></select><div className="case-graph-layout-switch" role="group" aria-label={L("Cách xem bằng chứng")}><button type="button" className={layout==='canvas'?'selected':''} aria-pressed={layout==='canvas'} onClick={()=>setLayout('canvas')}>{L("Bản đồ")}</button><button type="button" className={layout==='list'?'selected':''} aria-pressed={layout==='list'} onClick={()=>setLayout('list')}>{L("Danh sách")}</button></div></div>
    <div className="case-graph-filters">{TYPE_NAMES.map(type=><button type="button" key={type} className={`c-button ${types.includes(type)?'selected':''}`} aria-pressed={types.includes(type)} onClick={()=>toggleType(type)}><TypeIcon type={type}/>{CASE_ENTITY_TYPES[type]}</button>)}{focus&&<button type="button" className="c-button" onClick={()=>setFocus(null)}>{L("Bỏ tập trung")}</button>}<div className="case-graph-secondary-actions"><button type="button" className="c-button" onClick={()=>setShowTimeline(value=>!value)} aria-expanded={showTimeline}>{L("Dòng thời gian")}</button>{layout==='canvas'&&<button type="button" className="c-button" onClick={()=>fitRef.current?.()}>{L("Vừa khung")}</button>}</div></div>
    {error&&<p className="c-error" role="alert">{error}</p>}
    {packet&&(packet.coverage?.truncated||graph.selectedAlerts<total)&&<p className="case-graph-coverage">{B(`Đang đọc ${graph.selectedAlerts} / ${total} alert gần nhất. Các liên kết chỉ thể hiện nguồn trong phạm vi này.`, `Showing the ${graph.selectedAlerts} most recent of ${total} alerts. Links only reflect sources in this range.`)}</p>}
    <div className={`case-evidence-stage ${inspecting?'has-selection':''}`}><div className={layout==='canvas'?'case-evidence-canvas':'case-entity-list'}>{loading&&!packet?<p className="case-graph-empty">{L("Đang đọc bằng chứng…")}</p>:graph.nodes.length?(layout==='canvas'?<ReactFlow nodes={nodes} edges={edges} onNodesChange={onNodesChange} onEdgesChange={onEdgesChange} nodeTypes={NODE_TYPES} edgeTypes={EDGE_TYPES} onNodeClick={(_,node)=>selectNode(node.id)} onEdgeClick={(_,edge)=>{setSelectedEdge(edge.data);setSelectedId(null);}} onPaneClick={closeInspector} onNodeDragStop={savePosition} nodesConnectable={false} deleteKeyCode={null} minZoom={.45} maxZoom={1.8} colorMode={theme} fitView><FitGraph viewKey={viewKey} fitRef={fitRef}/><Background gap={24} size={1} color="var(--graph-dot)"/><Controls showInteractive={false}/></ReactFlow>:<div className="case-entity-list-rows">{graph.nodes.map(({id,data})=><button type="button" className={`case-entity-list-row ${selectedId===id?'is-selected':''}`} key={id} onClick={()=>selectNode(id)}><TypeIcon type={data.type}/><span><small>{CASE_ENTITY_TYPES[data.type]}</small><strong>{data.label}</strong></span><span>{data.type==='case'?L('Phạm vi case'):`${data.sourceCount} alert`}</span></button>)}</div>):<div className="case-graph-empty"><strong>{L("Không có thực thể phù hợp")}</strong><p>{L("Thay đổi tìm kiếm hoặc loại thực thể.")}</p></div>}</div>
      {inspecting&&<aside className="case-entity-inspector" aria-label={L("Chi tiết bằng chứng")}><div className="case-entity-heading"><div><span>{selectedEdge?L('Quan hệ có nguồn'):CASE_ENTITY_TYPES[selected.type]}</span><h3>{selectedEdge?CASE_GRAPH_PROVENANCE[selectedEdge.provenance]||selectedEdge.label:selected.label}</h3></div><button type="button" className="c-button" aria-label={L("Đóng thông tin thực thể")} onClick={closeInspector}>{L("×")}</button></div>{selected&&<><button type="button" className="c-button" onClick={()=>setFocus(selected.id)}>{L("Tập trung thực thể")}</button><AnalystFields compact value={selected.details}/></>}{selectedEdge&&<div className="case-relation-description"><p>{selectedEdge.provenance==='observed_process_guid'?L('Quan hệ cha/con được đối chiếu bằng Process GUID trong cùng thiết bị.'):CASE_GRAPH_PROVENANCE[selectedEdge.provenance]&&selectedEdge.provenance!=='case_observation'?`${CASE_GRAPH_PROVENANCE[selectedEdge.provenance]}. ${B('Quan hệ lấy từ trường của event, không tự suy luận.', 'Taken from event fields, not inferred.')}`:L('Liên kết thể hiện thành viên case hoặc trường được nguồn ghi nhận; không khẳng định quan hệ nhân quả.')}</p><span>{selectedEdge.source_alert_ids?.length||0} {B('alert hỗ trợ quan hệ', 'alerts support this link')}</span></div>}<h4>{related.length} {B('alert trong phạm vi', 'alerts in scope')}</h4><div className="case-related-alerts">{related.map(alert=><button type="button" key={alert.id} className="case-related-alert" onClick={()=>openSource(alert)}><strong>{alert.label}</strong><span>{time(alert.event_time)}</span><small>{displayScalar(alert.details?.ai_verdict||alert.status)}</small><span className="case-related-open">{L("Mở alert")}</span></button>)}</div>{!related.length&&<p className="c-description">{L("Nguồn liên quan nằm ngoài phạm vi đang xem.")}</p>}</aside>}
    </div>
    {showTimeline&&<section className="case-graph-source-timeline" aria-label={L("Dòng thời gian nguồn trên bản đồ")}><div><h3>{L("Sự kiện trong phạm vi")}</h3><span>{graph.sourceAlerts.filter(alert=>!alert.event_time).length} {B('alert thiếu thời gian sự kiện', 'alerts without event time')}</span></div><ol>{[...graph.sourceAlerts].sort((a,b)=>(Date.parse(a.event_time)||Infinity)-(Date.parse(b.event_time)||Infinity)).map(alert=><li key={alert.id}><button type="button" className={(selected?.source_alert_ids||selectedEdge?.source_alert_ids||[]).some(id=>(alert.source_alert_ids||[]).includes(id))?'is-selected':''} onClick={()=>{setMode('alerts');setFocus(null);selectNode(alert.id);}}><time>{time(alert.event_time)}</time><strong>{alert.label}</strong><span>{L("Xem liên kết")}</span></button></li>)}</ol></section>}
    <footer className="case-graph-legend"><span><i/>{mode==='entities'?L('Quan hệ từ telemetry (khởi chạy, kết nối, ghi file, truy cập)'):CASE_GRAPH_PROVENANCE.reported_telemetry}</span><span><i className="guid"/>Cha/con qua GUID</span><button type="button" className="c-button" onClick={reset}>{L("Đặt lại vị trí")}</button><span className="case-graph-time-range">{graph.timeRange?.first?`${time(graph.timeRange.first)} – ${time(graph.timeRange.last)}`:L('Chưa đủ thời gian sự kiện')}</span></footer>
  </section>;
}
