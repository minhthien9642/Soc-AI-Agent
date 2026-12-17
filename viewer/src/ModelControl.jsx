import { L, B } from './i18n.js';
import { useEffect, useRef, useState } from 'react';
import { api, post } from './api.js';
import Icon from './Icon.jsx';
import './model-control.css';

const phaseLabel = { ready:L('Sẵn sàng'), starting:L('Đang nạp model'), switching:L('Đang đổi model'), failed:L('Lỗi nạp model'), error:L('Lỗi nạp model'), disabled:L('Điều khiển từ phiên ngoài'), idle:L('Chưa khởi động'), closed:L('Đã dừng'), stopped:L('Đã dừng') };
const friendlyError = error => error?.includes('active') ? L('Đang có phân tích hoặc câu hỏi sử dụng model. Chờ hoàn tất rồi thử lại.') : error?.includes('outside') || error?.includes('borrowed') ? L('Model thuộc phiên khởi động khác. Dừng model tại phiên đó trước khi đổi tại đây.') : error;
const label = value => value === 'soc-gemma' ? 'Gemma 4' : value === 'soc-qwen' ? 'Qwen3' : value === 'soc-tini' ? 'Tini Cybersec' : value || 'Model';

export default function ModelControl({ identity, compact=false, onModelChange }) {
  const [status,setStatus] = useState(null), [error,setError] = useState(''), [candidate,setCandidate] = useState(''), [context,setContext] = useState(16384), [submitting,setSubmitting] = useState(false), [open,setOpen] = useState(false);
  const container=useRef(null), trigger=useRef(null), activeProfile=useRef(''), callback=useRef(onModelChange);
  callback.current=onModelChange;
  const canChange=identity?.permissions?.includes('admin');
  useEffect(()=>{
    let live=true,timer;
    const read=async()=>{
      try {
        const value=await api('/api/model/runtime'); if(!live)return;
        setStatus(value);setError('');
        setCandidate(previous=>previous||value.active_candidate||value.models?.find(model=>model.installed)?.id||'');
        const key=`${value.active_model}:${value.context_tokens}:${value.phase}`;
        if(value.phase==='ready'&&activeProfile.current!==key){
          const changed=!!activeProfile.current;activeProfile.current=key;setContext(value.context_tokens);
          if(changed){const config=await api('/api/config');if(live){callback.current?.(config);window.dispatchEvent(new Event('soc-model-changed'));}}
        }
        timer=setTimeout(read,value.switching?700:10000);
      } catch(problem){if(live){setError(problem.message);timer=setTimeout(read,5000);}}
    };
    read();return()=>{live=false;clearTimeout(timer);};
  },[]);
  useEffect(()=>{
    if(!open)return;
    const outside=event=>{if(!container.current?.contains(event.target))setOpen(false);};
    const keyboard=event=>{if(event.key==='Escape'){event.preventDefault();event.stopPropagation();setOpen(false);trigger.current?.focus();}};
    document.addEventListener('pointerdown',outside);container.current?.addEventListener('keydown',keyboard);
    return()=>{document.removeEventListener('pointerdown',outside);container.current?.removeEventListener('keydown',keyboard);};
  },[open]);
  const selected=status?.models?.find(model=>model.id===candidate);
  const changing=submitting||status?.switching;
  const submit=async event=>{
    event.preventDefault();setSubmitting(true);setError('');
    try {const value=await post('/api/model/runtime',{candidate,context_tokens:Number(context)});setStatus(value);}
    catch(problem){setError(friendlyError(problem.message));}
    finally{setSubmitting(false);}
  };
  const form=<div className="soc-model-content">
    <div className="soc-model-heading"><div><strong>{L("Model suy luận")}</strong><small>{status?phaseLabel[status.phase]||status.phase:L('Đang đọc cấu hình')}</small></div>{compact&&<button type="button" className="soc-icon-button" aria-label={L("Đóng bộ chọn model")} onClick={()=>{setOpen(false);trigger.current?.focus();}}><Icon name="close" size={16}/></button>}</div>
    <div className="soc-model-current"><span>{status?.enabled?L('Đang dùng'):L('Cấu hình')}</span><strong>{label(status?.active_model||status?.configured_model)}</strong><span>{status?.context_tokens?`${(status.context_tokens/1024).toLocaleString('vi-VN')}K context`:''}</span></div>
    {status?.error&&<p className="soc-model-error" role="alert">{friendlyError(status.error.message||status.error.detail||status.error.code||String(status.error))}</p>}
    {error&&<p className="soc-model-error" role="alert">{friendlyError(error)}</p>}
    {status?.enabled?<form onSubmit={submit}>
      <label>Model<select aria-label={L("Model suy luận")} value={candidate} disabled={!canChange||changing} onChange={event=>{setCandidate(event.target.value);const model=status.models.find(item=>item.id===event.target.value);setContext(model?.default_context_tokens||16384);}}>{status.models.map(model=><option key={model.id} value={model.id} disabled={!model.installed}>{model.label}{model.installed?'':L(' · Chưa cài')}</option>)}</select></label>
      <label>{L("Context chạy")}<select aria-label="Context model" value={context} disabled={!canChange||changing} onChange={event=>setContext(Number(event.target.value))}>{[...new Set([...(selected?.context_choices||[4096,8192,16384,32768]),Number(context)])].sort((a,b)=>a-b).map(value=><option key={value} value={value}>{value%1024?`${value.toLocaleString('vi-VN')} token`:`${value/1024}K token`}{value===16384?L(' · mặc định'):''}</option>)}</select></label>
      {status.borrowed&&<p>{L("Model thuộc phiên khởi động ngoài; cần dừng phiên đó trước khi đổi.")}</p>}
      {!!status.admission?.active_workloads&&<p>{status.admission.active_workloads} {B('tác vụ đang sử dụng model.', 'tasks are using the model.')}</p>}
      {canChange?<button className="c-button primary" disabled={changing||!selected?.installed||!!status.admission?.active_workloads||(candidate===status.active_candidate&&Number(context)===status.context_tokens)}>{changing?L('Đang áp dụng…'):L('Áp dụng model')}</button>:<p>{L("Quản trị viên có thể thay đổi model.")}</p>}
    </form>:null}
  </div>;
  if(!compact){
    const active=status?.models?.find(model=>model.model_name===(status?.active_model||status?.configured_model));
    const tone=!status?'pending':status.phase==='ready'?'ready':['failed','error'].includes(status.phase)?'failed':status.switching||status.phase==='starting'?'pending':'configured';
    const problem=status?.error?friendlyError(status.error.message||status.error.detail||status.error.code||String(status.error)):error?friendlyError(error):'';
    return <section ref={container} className="c-card soc-model-card">
      <header><div><h2>{L("Model suy luận")}</h2></div><span className={`c-pill c-${tone}`}>{status?(status.enabled?phaseLabel[status.phase]||status.phase:L('Khởi chạy ngoài dashboard')):L('Đang đọc')}</span></header>
      {problem&&<p className="soc-model-error" role="alert">{problem}</p>}
      <dl className="sys-kv">
        <div><dt>Model</dt><dd>{active?.label||label(status?.active_model||status?.configured_model)}</dd></div>
        <div><dt>{L("Tệp trọng số")}</dt><dd><code>{active?.artifact||'—'}</code></dd></div>
        <div><dt>{L("Dung lượng")}</dt><dd>{active?.size_bytes?`${(active.size_bytes/1073741824).toFixed(2)} GiB`:'—'}</dd></div>
        <div><dt>Context</dt><dd>{status?.context_tokens?`${status.context_tokens/1024}K token`:'—'}</dd></div>
        <div><dt>{L("Chế độ suy luận")}</dt><dd>{status?.thinking==='off'?L('Tắt thinking'):status?.thinking||'—'}</dd></div>
        <div><dt>{L("Tác vụ đang dùng")}</dt><dd>{status?.admission?.active_workloads??0}</dd></div>
      </dl>
      {status?.enabled&&<form className="inv-form soc-model-form" onSubmit={submit}>
        <div className="c-form-row">
          <label>Model<select aria-label={L("Model suy luận")} value={candidate} disabled={!canChange||changing} onChange={event=>{setCandidate(event.target.value);const model=status.models.find(item=>item.id===event.target.value);setContext(model?.default_context_tokens||16384);}}>{status.models.map(model=><option key={model.id} value={model.id} disabled={!model.installed}>{model.label}{model.installed?'':L(' · Chưa cài')}</option>)}</select></label>
          <label>Context<select aria-label="Context model" value={context} disabled={!canChange||changing} onChange={event=>setContext(Number(event.target.value))}>{[...new Set([...(selected?.context_choices||[4096,8192,16384,32768]),Number(context)])].sort((a,b)=>a-b).map(value=><option key={value} value={value}>{value%1024?`${value} token`:`${value/1024}K token`}</option>)}</select></label>
        </div>
        {canChange&&<div className="c-inline-form"><button className="c-button primary" disabled={changing||!selected?.installed||!!status.admission?.active_workloads||(candidate===status.active_candidate&&Number(context)===status.context_tokens)}>{changing?L('Đang áp dụng…'):L('Áp dụng')}</button></div>}
      </form>}
    </section>;
  }
  return <div ref={container} className={`soc-model-control ${compact?'is-compact':'c-card'}`}>
    {compact?<><button ref={trigger} type="button" className="soc-model-trigger" aria-label={L("Chọn model suy luận")} aria-expanded={open} onClick={()=>setOpen(value=>!value)}><span className={`soc-model-dot ${changing?'is-loading':''}`}/><span>{changing?L('Đang đổi model'):label(status?.active_model||status?.configured_model)}</span><Icon name="arrow" size={12}/></button>{open&&<section className="soc-model-popover" aria-label={L("Cấu hình model")}>{form}</section>}</>:form}
  </div>;
}
