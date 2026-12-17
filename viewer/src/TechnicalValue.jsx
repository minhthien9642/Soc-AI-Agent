import { L, B } from './i18n.js';
import { useState } from 'react';
import { commandTokens } from './technicalFields.js';

const LABELS={host:L('Thiết bị'),user:L('Tài khoản'),ip:'IP',domain:L('Đích mạng'),file:L('Tệp'),hash:'Hash'};

function CopyButton({value}) {
  const [state,setState]=useState('');
  const copy=async()=>{try{await navigator.clipboard.writeText(value);setState(L('Đã chép'));}catch{setState(L('Không chép được'));}};
  return <button type="button" className="technical-copy" onClick={copy} title={L("Sao chép nguyên văn")} aria-label={B(`Sao chép ${value.length>48?value.slice(0,48)+'…':value}`, `Copy ${value.length>48?value.slice(0,48)+'…':value}`)}><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" aria-hidden="true"><rect x="8" y="8" width="12" height="13" rx="2"/><path d="M16 8V3H3v13h5"/></svg><span role="status">{state||L('Chép')}</span></button>;
}

export function TerminalBlock({value}) {
  const [wrap,setWrap]=useState(true);
  const lines=String(value).split('\n');
  return <div className={`technical-terminal ${wrap?'is-wrapped':'is-unwrapped'}`}><header><span><b aria-hidden="true">›_</b> {L("Lệnh ghi nhận")}</span><div><button type="button" aria-pressed={wrap} onClick={()=>setWrap(!wrap)}>{wrap?L('Tắt xuống dòng'):L('Xuống dòng')}</button><CopyButton value={String(value)}/></div></header><pre tabIndex={0} aria-label={L("Nội dung lệnh, chỉ đọc")}><code>{lines.map((line,index)=><span className="terminal-line" key={index}><span className="terminal-number" aria-hidden="true">{index+1}</span><span>{commandTokens(line).map((token,i)=><span className={`syntax-${token.kind}`} key={i}>{token.text}</span>)}</span></span>)}</code></pre></div>;
}

export function EntityChip({kind,value}) {
  return <span className={`technical-entity entity-${kind}`}><span className="technical-kind">{LABELS[kind]}</span><code title={value}>{value}</code><CopyButton value={value}/></span>;
}

export function ProcessPair({parent,image}) {
  return <div className="technical-lineage" aria-label={L("Tiến trình cha và tiến trình được log ghi nhận")}><div><small>{L("Tiến trình cha · trường log")}</small><EntityChip kind="file" value={parent}/></div><span aria-hidden="true">→</span><div><small>{L("Tiến trình · trường log")}</small><EntityChip kind="file" value={image}/></div></div>;
}
