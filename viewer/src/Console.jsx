import { useCallback, useEffect, useRef, useState } from 'react';
import Pipeline from './Pipeline.jsx';
import Integrations from './Integrations.jsx';
import AnalystAssistant from './AnalystAssistant.jsx';
import CaseList from './CaseList.jsx';
import Icon from './Icon.jsx';
import ModelControl from './ModelControl.jsx';
import { readWorkspaceRoute, workspaceHash } from './workspaceRoute.js';
import AlertInbox from './AlertInbox.jsx';
import OperationsOverview from './OperationsOverview.jsx';
import CaseReports from './CaseReports.jsx';
import AnalystFields from './AnalystFields.jsx';
import { useWorkspacePreference } from './WorkspaceLayout.jsx';
import { api, items, post } from './api.js';
import { PRIORITY_LABELS, VERDICT_LABELS, statusLabel } from './graph.js';
import './console.css';
import './workspace.css';
import './soc-design.css';
import Pagination from './Pagination.jsx';
import { setLang, t as translate, useLang, useT } from './i18n.js';
import { L, B } from './i18n.js';

const PAGE_IDS = ['overview','alerts','cases','execution','assistant','settings'];
const pages = () => PAGE_IDS.map(id => [id, translate('nav.' + id), id]);
const SETTINGS = [['integrations',L('Nguồn & tích hợp')],['system',L('Vận hành')],['audit',L('Nhật ký kiểm toán')],['accounts',L('Tài khoản')]];
const SETTINGS_IDS = SETTINGS.map(([id])=>id);
const initialRoute = () => readWorkspaceRoute(location.hash).page;

const CASE_LABELS = {new:L('Mới'),triaging:L('Đang phân loại'),investigating:L('Đang điều tra'),awaiting_context:L('Chờ bổ sung'),contained:L('Đã cô lập'),resolved:L('Đã xử lý'),closed:L('Đã đóng')};
const RESPONSE_LABELS = {proposed:L('Chờ phê duyệt'),approved:L('Đã duyệt · chờ thực hiện ngoài'),rejected:L('Từ chối'),verified:L('Đã ghi nhận kết quả ngoài'),expired:L('Hết hạn')};
const ACTION_LABELS = {collect_evidence:L('Thu thập bằng chứng'),block_ip:L('Chặn IP'),isolate_host:L('Cô lập host')};
const when = value => value ? new Date(value).toLocaleString('vi-VN') : '—';
const label = value => CASE_LABELS[value] || RESPONSE_LABELS[value] || statusLabel(value);
const pretty = value => JSON.stringify(value,null,2);
const short = value => value ? String(value).slice(0,8) : '—';
const allowed = (identity, permission) => identity?.permissions?.includes(permission);

function useResource(url, interval=0) {
  const [data,setData]=useState(null),[error,setError]=useState(''),[loading,setLoading]=useState(true),[version,setVersion]=useState(0);
  const previousUrl = useRef(url);
  useEffect(()=>{let live=true;if(previousUrl.current!==url){setData(null);previousUrl.current=url;}const read=()=>api(url).then(value=>{if(live){setData(value);setError('');setLoading(false);}}).catch(problem=>{if(live){setError(problem.message);setLoading(false);if(problem.status===401)window.dispatchEvent(new Event('soc-session-expired'));}});setLoading(true);read();const timer=interval?setInterval(read,interval):null;return()=>{live=false;clearInterval(timer);};},[url,interval,version]);
  return {data,error,loading,reload:()=>setVersion(v=>v+1)};
}

function RuntimeConnection({onConfig}) {
  const [status,setStatus]=useState('checking'),[checked,setChecked]=useState(null);
  useEffect(()=>{let live=true;const check=async()=>{try{await api('/api/health');if(live){setStatus('online');setChecked(new Date());}const config=await api('/api/config');if(live)onConfig(config);}catch(problem){if(live){setStatus('offline');if(problem.status===401)window.dispatchEvent(new Event('soc-session-expired'));}}};check();const timer=setInterval(check,15000);return()=>{live=false;clearInterval(timer);};},[onConfig]);
  const t=useT();
  return <span className={`runtime-connection ${status}`} title={checked?checked.toLocaleString():''}><i/>{status==='online'?t('top.online'):status==='offline'?t('top.offline'):t('top.connecting')}</span>;
}
function Pill({value,children}){return <span className={`c-pill c-${value||'none'}`}>{children||label(value)}</span>;}
function Message({error}){return error?<div className="c-error" role="alert">{error}</div>:null;}
function Empty({children=L("Chưa có dữ liệu trong cơ sở dữ liệu này.")}){return <div className="c-empty">{children}</div>;}
// Báo cáo nằm trong từng case (tab "Báo cáo"); link cũ #reports?reportId=… được đưa về đúng case.
function ReportRedirect({selection,go}){useEffect(()=>{let live=true;const open=(caseId,reportId)=>{if(live)go('cases',caseId?{caseId,tab:'reports',reportId}:{});};if(selection.caseId)open(selection.caseId,selection.reportId);else if(selection.reportId)api('/api/reports/'+encodeURIComponent(selection.reportId)).then(report=>open(report.case_id,selection.reportId)).catch(()=>open());else open();return()=>{live=false;};},[selection.caseId,selection.reportId]);return <div className="c-empty">{L("Đang mở báo cáo…")}</div>;}
function Card({title,subtitle,children,action,className=''}){return <section className={`c-card ${className}`}><header><div><h2>{title}</h2>{subtitle&&<p>{subtitle}</p>}</div>{action}</header>{children}</section>;}
function Fields({value}){return <div className="c-readable-record"><AnalystFields value={value}/></div>;}
function Download({name,text,children}){return <button className="c-button" onClick={()=>{const url=URL.createObjectURL(new Blob([text],{type:'text/plain;charset=utf-8'}));const link=document.createElement('a');link.href=url;link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}}>{children}</button>;}


function Pager({offset,limit,total,onChange}){return <Pagination offset={offset} limit={limit} total={total} onChange={onChange}/>;}

const AUDIT_RESOURCES={case:'Case',run:L('Phiên phân tích'),report:L('Báo cáo'),user:L('Tài khoản'),key:'API key',api_key:'API key',asset:L('Tài sản'),change:L('Thay đổi'),outbox:L('Bàn giao'),integration:L('Tích hợp'),session:L('Phiên đăng nhập'),system:L('Hệ thống')};
const ROLE_LABELS={viewer:L('Chỉ xem'),analyst:'Analyst',responder:'Responder',admin:L('Quản trị')};
function Audit(){
  const AUDIT_PAGE=20;const [offset,setOffset]=useState(0),[query,setQuery]=useState(''),resource=useResource(`/api/audit?offset=${offset}&limit=${AUDIT_PAGE}`,10000),[verification,setVerification]=useState(null),[error,setError]=useState('');
  const verify=()=>api('/api/audit/verify').then(v=>{setVerification(v);setError('');}).catch(e=>setError(e.message));
  const q=query.trim().toLowerCase(),rows=items(resource.data).filter(row=>!q||[row.action,row.resource_type,row.resource_id,row.actor?.display_name,row.actor?.subject].some(v=>String(v||'').toLowerCase().includes(q)));
  return <Card title={L("Nhật ký kiểm toán")} action={<div className="audit-tools">{verification&&<Pill value={verification.valid?'ready':'failed'}>{verification.valid?B(`Chuỗi hợp lệ · ${verification.checked} bản ghi`, `Chain valid · ${verification.checked} records`):B(`Chuỗi bị sai lệch tại ${verification.failed_at}`, `Chain broken at ${verification.failed_at}`)}</Pill>}<input className="audit-filter" placeholder={L("Lọc hành động, người dùng, đối tượng")} value={query} onChange={e=>setQuery(e.target.value)}/><button className="c-button" onClick={verify}>{L("Kiểm tra toàn vẹn")}</button></div>}>
    <Message error={error||resource.error}/>
    {rows.length?<div className="c-table-wrap"><table className="audit-table"><thead><tr><th>{L("Thời gian")}</th><th>{L("Người thực hiện")}</th><th>{L("Hành động")}</th><th>{L("Đối tượng")}</th><th>{L("Chi tiết")}</th></tr></thead><tbody>{rows.map(row=><tr key={row.audit_id}><td>{when(row.created_at)}<small>#{row.audit_id}</small></td><td>{row.actor.display_name||row.actor.subject}<small>{ROLE_LABELS[row.actor.role]||row.actor.role}</small></td><td><code>{row.action}</code></td><td>{AUDIT_RESOURCES[row.resource_type]||row.resource_type}<small>{short(row.resource_id)}</small></td><td><details><summary>Xem</summary><Fields value={row.details}/></details></td></tr>)}</tbody></table></div>:<Empty>{q?L('Không có bản ghi khớp bộ lọc.'):L('Chưa có bản ghi kiểm toán.')}</Empty>}
    <Pagination offset={offset} limit={AUDIT_PAGE} total={resource.data?.total} onChange={setOffset}/>
  </Card>;
}

const COMPONENT_LABELS = {worker: L('Worker phân tích cảnh báo'), 'case-worker': L('Worker điều tra case')};
function System({identity, modelPanel}) {
  const resource = useResource('/api/system', 5000), workflow = useResource('/api/workflow');
  const [result, setResult] = useState(null), [error, setError] = useState('');
  const backup = async () => { try { setResult(await post('/api/admin/backup')); setError(''); } catch (e) { setError(e.message); } };
  const sys = resource.data || {}, db = sys.database || {}, flows = workflow.data?.workflows || [];
  return <>
    <Message error={error || resource.error}/>
    <div className="sys-grid">
      {modelPanel}
      <Card title={L("Runtime & cơ sở dữ liệu")} action={allowed(identity, 'admin') && <button className="c-button" onClick={backup}>{L("Tạo backup")}</button>}>
        <dl className="sys-kv">
          <div><dt>Worker</dt><dd><Pill value={sys.worker_alive ? 'ready' : 'failed'}>{sys.worker_alive ? L('Đang chạy') : L('Đã dừng')}</Pill></dd></div>
          <div><dt>{L("Toàn vẹn SQLite")}</dt><dd>{db.integrity || '—'}</dd></div>
          <div><dt>{L("Chế độ journal")}</dt><dd>{db.journal || '—'}</dd></div>
          <div><dt>{L("Dung lượng")}</dt><dd>{db.bytes != null ? `${(db.bytes / 1048576).toFixed(2)} MiB` : '—'}</dd></div>
          <div><dt>{L("Hàng đợi đang chờ")}</dt><dd>{(sys.queues || []).length || L('Trống')}</dd></div>
          <div><dt>{L("Lease hết hạn")}</dt><dd>{(sys.expired_leases || []).length}</dd></div>
        </dl>
        {result && <p className="sys-note">{B('Đã tạo backup', 'Backup created')}{result.path ? `: ${result.path}` : ''}</p>}
      </Card>
      <Card title={L("Thành phần")}>{(sys.components || []).length ? <div className="c-table-wrap"><table><thead><tr><th>{L("Thành phần")}</th><th>{L("Trạng thái")}</th><th>{L("Nhịp gần nhất")}</th></tr></thead><tbody>{sys.components.map(c => <tr key={c.name}><td>{COMPONENT_LABELS[c.name] || c.name}</td><td><Pill value={c.body?.status === 'running' ? 'ready' : 'failed'}>{c.body?.status === 'running' ? L('Đang chạy') : statusLabel(c.body?.status)}</Pill></td><td>{when(c.updated_at)}</td></tr>)}</tbody></table></div> : <Empty>{L("Chưa có thành phần nào gửi nhịp.")}</Empty>}</Card>
      <Card title="n8n">{flows.length ? <div className="c-table-wrap"><table><thead><tr><th>{L("Tên")}</th><th>Webhook</th><th>{L("Trạng thái")}</th></tr></thead><tbody>{flows.map(flow => <tr key={flow.id}>
        <td><a href={flow.url} target="_blank" rel="noreferrer">{flow.name}</a></td><td>{flow.webhook ? <code>{flow.webhook}</code> : '—'}</td>
        <td><Pill value={flow.active || !flow.webhook ? 'ready' : 'failed'}>{flow.active ? L('Đang chạy') : flow.webhook ? L('Đã dừng') : B('Theo lỗi playbook', 'On playbook error')}</Pill></td></tr>)}</tbody></table></div> : <Empty>{L("Chưa triển khai workflow.")}</Empty>}</Card>
    </div>
  </>;
}

function Accounts({identity}){
  const admin=allowed(identity,'admin'),users=useResource('/api/users'),keys=useResource('/api/keys');
  const blank={username:'',display_name:'',role:'analyst',password:''};
  const [form,setForm]=useState(blank),[creating,setCreating]=useState(false),[keyName,setKeyName]=useState(''),[token,setToken]=useState(null),[error,setError]=useState(''),[message,setMessage]=useState('');
  const create=async e=>{e.preventDefault();try{await post('/api/users',form);setForm(blank);setCreating(false);users.reload();setError('');setMessage(L('Đã tạo tài khoản.'));}catch(e){setError(e.message);}};
  const update=async(id,payload)=>{try{await post(`/api/users/${id}`,payload);users.reload();setError('');}catch(e){setError(e.message);}};
  const issue=async e=>{e.preventDefault();try{const result=await post('/api/keys',{name:keyName});setToken(result);setKeyName('');keys.reload();setError('');}catch(e){setError(e.message);}};
  const roleOptions=['viewer','analyst','responder','admin'].map(role=><option key={role} value={role}>{ROLE_LABELS[role]}</option>);
  return <>
    <Message error={error}/>{message&&<div className="c-callout">{message}</div>}
    <div className="sys-grid">
      <Card title={L("Tài khoản của bạn")}><dl className="sys-kv"><div><dt>{L("Tên hiển thị")}</dt><dd>{identity.display_name}</dd></div><div><dt>{L("Vai trò")}</dt><dd><Pill value={identity.role}>{ROLE_LABELS[identity.role]||identity.role}</Pill></dd></div><div><dt>{L("Mã định danh")}</dt><dd><code>{identity.subject}</code></dd></div><div><dt>{L("Quyền")}</dt><dd>{(identity.permissions||[]).length}</dd></div></dl></Card>
      <Card title={L("API key cá nhân")}>
        <form className="c-inline-form acc-key-form" onSubmit={issue}><input value={keyName} onChange={e=>setKeyName(e.target.value)} placeholder={L("Tên key (mục đích sử dụng)")} required maxLength={120}/><button className="c-button">{L("Tạo key")}</button></form>
        {token&&<div className="c-secret-once"><strong>{L("Key chỉ hiển thị một lần")}</strong><code>{token.token}</code><button className="c-button" onClick={()=>setToken(null)}>{L("Đã lưu")}</button></div>}
        {items(keys.data).length?<div className="c-table-wrap"><table><thead><tr><th>Key</th><th>{L("Hết hạn")}</th><th>{L("Trạng thái")}</th><th/></tr></thead><tbody>{items(keys.data).map(key=><tr key={key.key_id}><td>{key.name}</td><td>{new Date(key.expires_at*1000).toLocaleString('vi-VN')}</td><td><Pill value={key.revoked?'disabled':'ready'}>{key.revoked?L('Đã thu hồi'):L('Hoạt động')}</Pill></td><td>{!key.revoked&&<button className="c-button" onClick={()=>api(`/api/keys/${key.key_id}`,{method:'DELETE'}).then(keys.reload).catch(e=>setError(e.message))}>{L("Thu hồi")}</button>}</td></tr>)}</tbody></table></div>:<Empty>{L("Chưa có API key.")}</Empty>}
      </Card>
    </div>
    {admin&&<Card title={B(`Người dùng · ${items(users.data).length}`, `Users · ${items(users.data).length}`)} action={<button className="c-button" onClick={()=>setCreating(!creating)}>{creating?L('Đóng'):L('Thêm người dùng')}</button>}>
      {creating&&<form className="c-form inv-form" onSubmit={create}><div className="c-form-row"><label>Username<input value={form.username} onChange={e=>setForm(f=>({...f,username:e.target.value}))} pattern="[a-zA-Z0-9_.@-]{3,120}" required autoComplete="off"/></label><label>{L("Tên hiển thị")}<input value={form.display_name} onChange={e=>setForm(f=>({...f,display_name:e.target.value}))} required maxLength={120}/></label><label>{L("Vai trò")}<select value={form.role} onChange={e=>setForm(f=>({...f,role:e.target.value}))}>{roleOptions}</select></label><label>{L("Mật khẩu (tối thiểu 12 ký tự)")}<input type="password" value={form.password} onChange={e=>setForm(f=>({...f,password:e.target.value}))} required minLength={12} maxLength={256} autoComplete="new-password"/></label></div><div className="c-inline-form"><button className="c-button primary">{L("Tạo người dùng")}</button></div></form>}
      {items(users.data).length?<div className="c-table-wrap"><table><thead><tr><th>{L("Người dùng")}</th><th>{L("Vai trò")}</th><th>{L("Trạng thái")}</th><th/></tr></thead><tbody>{items(users.data).map(u=><tr key={u.user_id}><td><strong>{u.display_name}</strong><small>{u.username}</small></td><td><select className="acc-role" value={u.role} disabled={u.user_id===identity.subject} onChange={e=>update(u.user_id,{role:e.target.value})}>{roleOptions}</select></td><td><Pill value={u.active?'ready':'disabled'}>{u.active?L('Hoạt động'):L('Vô hiệu hóa')}</Pill></td><td><button className="c-button" disabled={u.user_id===identity.subject} onClick={()=>update(u.user_id,{active:!u.active})}>{u.active?L('Vô hiệu hóa'):L('Kích hoạt')}</button></td></tr>)}</tbody></table></div>:<Empty>{L("Chưa có người dùng.")}</Empty>}
    </Card>}
  </>;
}

function SignIn({onLogin}){const [mode,setMode]=useState('key'),[form,setForm]=useState({api_key:'',username:'',password:''}),[error,setError]=useState(''),[busy,setBusy]=useState(false);const submit=async event=>{event.preventDefault();setBusy(true);try{await post('/api/session',mode==='key'?{api_key:form.api_key}:{username:form.username,password:form.password});setForm({api_key:'',username:'',password:''});await onLogin();}catch(e){setError(e.message);}finally{setBusy(false);}};return <main className="c-login c-login-min"><form onSubmit={submit}><div className="c-login-head"><div className="c-login-brand">SOC Console</div><span className="c-login-sub">Security Operations Center</span></div><div className="c-login-tabs"><button type="button" className={mode==='key'?'active':''} onClick={()=>setMode('key')}>API key</button><button type="button" className={mode==='password'?'active':''} onClick={()=>setMode('password')}>{L("Tài khoản")}</button></div>{mode==='key'?<label>{L("Khóa truy cập")}<input type="password" value={form.api_key} onChange={e=>setForm(f=>({...f,api_key:e.target.value}))} required autoComplete="off" placeholder={L("Nhập khóa truy cập")}/></label>:<><label>Username<input value={form.username} onChange={e=>setForm(f=>({...f,username:e.target.value}))} required autoComplete="username"/></label><label>{L("Mật khẩu")}<input type="password" value={form.password} onChange={e=>setForm(f=>({...f,password:e.target.value}))} required autoComplete="current-password"/></label></>}<Message error={error}/><button className="c-button primary" disabled={busy}>{busy?L('Đang xác thực…'):L('Đăng nhập')}</button></form></main>;}


function usePanelFocus(open, reference, close) {
  const onClose = useRef(close);
  onClose.current = close;
  useEffect(() => {
    if (!open) return;
    const previous = document.activeElement;
    const panel = reference.current;
    const candidates = () => [...(panel?.querySelectorAll('button:not(:disabled),a[href],input:not(:disabled),select:not(:disabled),textarea:not(:disabled),summary,[tabindex]:not([tabindex="-1"])') || [])].filter(node => node.getClientRects().length);
    const timer = setTimeout(() => (candidates()[0] || panel)?.focus(), 0);
    const key = event => {
      if (event.key === 'Escape') { event.preventDefault(); onClose.current(); }
      if (event.key === 'Tab') {
        const nodes = candidates(), first = nodes[0], last = nodes.at(-1);
        if (!first) { event.preventDefault(); panel?.focus(); }
        else if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
        else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
      }
    };
    panel?.addEventListener('keydown', key);
    const oldOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      clearTimeout(timer); panel?.removeEventListener('keydown', key);
      document.body.style.overflow = oldOverflow;
      if (previous?.isConnected) previous.focus();
    };
  }, [open, reference]);
}

export default function Console() {
  const [identity, setIdentity] = useState(null), [boot, setBoot] = useState(true);
  const [route, setRoute] = useState(() => readWorkspaceRoute(location.hash));
  const page = SETTINGS_IDS.includes(route.page) ? 'settings' : route.page;
  const settingsTab = SETTINGS_IDS.includes(route.page) ? route.page : 'integrations';
  const selection = route.selection;
  const [config, setConfig] = useState(null), [error, setError] = useState('');
  const [collapsed, setCollapsed] = useWorkspacePreference('soc-sidebar-collapsed-v1', false);
  const [theme, setTheme] = useWorkspacePreference('soc-theme-v1', 'gray');
  const [mobileNav, setMobileNav] = useState(false);
  const lang = useLang(), t = useT();
  const [assistantVisited, setAssistantVisited] = useState(initialRoute() === 'assistant');
  const [dockVisited, setDockVisited] = useState(selection.ai === '1');
  const [dockOpen, setDockOpen] = useState(selection.ai === '1');
  const [dockContext, setDockContext] = useState(() => ({ caseId: selection.aiCaseId || selection.caseId, runId: selection.aiRunId || selection.runId, host: selection.aiHost || selection.host }));
  const drawer = useRef(null), navigation = useRef(null), routeRef = useRef(route);
  routeRef.current = route;
  useEffect(() => { const dark = theme === 'dark'; document.documentElement.dataset.theme = dark ? 'dark' : 'light'; document.documentElement.dataset.bg = 'gray'; document.documentElement.style.colorScheme = dark ? 'dark' : 'light'; }, [theme]);
  useEffect(() => { const close = event => document.querySelectorAll('details.c-theme-menu[open]').forEach(menu => { if (!menu.contains(event.target)) menu.open = false; }); document.addEventListener('pointerdown', close); return () => document.removeEventListener('pointerdown', close); }, []);
  useEffect(() => { if (page === 'assistant') setAssistantVisited(true); }, [page]);
  const authenticate = useCallback(async () => { const me = await api('/api/me'); setIdentity(me); setConfig(await api('/api/config')); setError(''); }, []);
  useEffect(() => {
    authenticate().catch(() => setIdentity(null)).finally(() => setBoot(false));
    const expire = () => setIdentity(null);
    window.addEventListener('soc-session-expired', expire);
    return () => window.removeEventListener('soc-session-expired', expire);
  }, [authenticate]);
  const navigate = useCallback((target, payload = {}, replace = false) => {
    const hash = workspaceHash(target, payload);
    if (location.hash !== hash) history[replace ? 'replaceState' : 'pushState']({ socWorkspace: true }, '', hash);
    const next = readWorkspaceRoute(hash);
    routeRef.current = next;
    setRoute(previous => workspaceHash(previous.page, previous.selection) === hash ? previous : next);
    setMobileNav(false);
  }, []);
  useEffect(() => {
    const change = () => {
      const next = readWorkspaceRoute(location.hash); setRoute(next); routeRef.current = next;
      setMobileNav(false); setDockOpen(next.selection.ai === '1');
      if (next.selection.ai === '1') { setDockVisited(true); setDockContext({ caseId: next.selection.aiCaseId || next.selection.caseId, runId: next.selection.aiRunId || next.selection.runId, host: next.selection.aiHost || next.selection.host }); }
    };
    window.addEventListener('hashchange', change); window.addEventListener('popstate', change);
    return () => { window.removeEventListener('hashchange', change); window.removeEventListener('popstate', change); };
  }, []);
  const closeDock = useCallback(() => {
    setDockOpen(false);
    const current = routeRef.current, payload = { ...current.selection };
    delete payload.ai; delete payload.aiCaseId; delete payload.aiRunId; delete payload.aiHost;
    navigate(current.page, payload, true);
  }, [navigate]);
  usePanelFocus(dockOpen && !boot && !!identity, drawer, closeDock);
  usePanelFocus(mobileNav && !boot && !!identity, navigation, () => setMobileNav(false));
  const go = useCallback((target, payload = {}, options = {}) => {
    const current = routeRef.current;
    if (target === 'assistant' && !options.page && ['alerts', 'cases'].includes(current.page)) {
      const context = { caseId: payload.caseId || current.selection.caseId, runId: payload.runId || current.selection.runId, host: payload.host || current.selection.host, title: payload.title };
      setDockContext(context); setDockVisited(true); setDockOpen(true);
      navigate(current.page, { ...current.selection, ai: '1', aiCaseId: context.caseId, aiRunId: context.runId, aiHost: context.host }, true);
      return;
    }
    setDockOpen(false); navigate(target, payload); window.scrollTo({ top: 0, behavior: 'auto' });
  }, [navigate]);
  const syncSelection = useCallback(payload => {
    const current = routeRef.current;
    const ai = current.selection.ai === '1' ? { ai: '1', aiCaseId: current.selection.aiCaseId, aiRunId: current.selection.aiRunId, aiHost: current.selection.aiHost } : {};
    const enteringObject = current.page === 'alerts' ? payload.runId && !current.selection.runId : current.page === 'cases' ? payload.caseId && !current.selection.caseId : false;
    navigate(current.page, { ...payload, ...ai }, !enteringObject);
  }, [navigate]);
  const logout = async () => { try { await api('/api/session', { method: 'DELETE' }); setIdentity(null); setDockOpen(false); } catch (problem) { setError(problem.message); } };
  if (boot) return <div className="c-boot"><Icon name="shield" size={30}/><span>{L("Đang kết nối workspace…")}</span></div>;
  if (!identity) return <SignIn onLogin={authenticate}/>;
  const visible = pages().filter(([id]) => id !== 'assistant' || allowed(identity, 'review'));
  const primary = visible.filter(([id]) => ['overview', 'alerts', 'cases', 'execution', 'assistant'].includes(id));
  const tools = visible.filter(([id]) => ['settings'].includes(id));
  const settingTabs = SETTINGS.filter(([id]) => id !== 'audit' || allowed(identity, 'audit_read'));
  const navButton = ([id, title, icon]) => <button key={id} onClick={() => go(id, {}, { page: true })} title={title} aria-current={page === id ? 'page' : undefined} className={page === id ? 'active' : ''}><Icon name={icon}/><span>{title}</span></button>;
  return <div className={`soc-console ${collapsed ? 'nav-collapsed' : ''} ${mobileNav ? 'mobile-nav-open' : ''}`}>
    <a className="c-skip-link" href="#main-workspace" onClick={event => { event.preventDefault(); document.getElementById('main-workspace')?.focus(); }}>{L("Đến nội dung chính")}</a>
    {mobileNav && <button className="soc-nav-backdrop" aria-label={L("Đóng điều hướng")} tabIndex={-1} onClick={() => setMobileNav(false)}/>}
    <aside ref={navigation} className="c-navigation" aria-label={L("Điều hướng workspace")} inert={dockOpen ? true : undefined}>
      <a href="#overview" className="c-brand" onClick={event => { event.preventDefault(); go('overview'); }} aria-label={L("SOC Agent tổng quan")}><span className="soc-brand-mark"><Icon name="shield" size={23}/></span><span>SOC<span>AGENT</span><small>Security operations</small></span></a>
      <button className="soc-mobile-nav-close soc-icon-button" onClick={() => setMobileNav(false)} aria-label={L("Đóng điều hướng")}><Icon name="close"/></button>
      <nav aria-label="Main">{primary.map(navButton)}</nav>
      <div className="c-nav-bottom">
        <nav aria-label="Settings">{tools.map(navButton)}</nav>
        <button type="button" className="c-nav-collapse" onClick={() => setLang(lang === 'en' ? 'vi' : 'en')} title={t('nav.language')}><Icon name="globe"/><span>{t('nav.language')}</span></button>
        <button type="button" className="c-nav-collapse" aria-expanded={!collapsed} title={collapsed ? t('nav.expand') : t('nav.collapse')} onClick={() => setCollapsed(value => !value)}><Icon name="menu"/><span>{collapsed ? t('nav.expand') : t('nav.collapse')}</span></button>
      </div>
      <div className="c-nav-footer"><div className="soc-user-avatar">{identity.display_name?.slice(0, 2).toUpperCase() || 'SO'}</div><span><strong>{identity.display_name}</strong><small>{identity.role}</small></span></div>
    </aside>
    <div className="c-main" inert={dockOpen || mobileNav ? true : undefined}>
      <header className="c-top"><div className="c-top-title"><button type="button" className="c-sidebar-toggle c-mobile-menu" aria-label={t('nav.menu')} aria-expanded={mobileNav} onClick={() => setMobileNav(value => !value)}><Icon name="menu"/></button><h1>{pages().find(item => item[0] === page)?.[1] || t('nav.settings')}</h1></div><div className="c-top-user"><RuntimeConnection onConfig={setConfig}/><ModelControl identity={identity} compact onModelChange={setConfig}/>{allowed(identity, 'review') && ['alerts', 'cases'].includes(page) && <button className="c-button soc-ai-trigger" onClick={() => go('assistant')}><Icon name="assistant" size={16}/><span>{t('top.ask')}</span></button>}<details className="c-theme-menu"><summary aria-label="Theme" title={theme === 'dark' ? 'Dark' : 'Gray'}><Icon name={theme === 'dark' ? 'moon' : 'sun'} size={16}/></summary><div role="menu">{[['gray', 'Gray', 'sun'], ['dark', 'Dark', 'moon']].map(([value, title, icon]) => { const current = (theme === 'dark' ? 'dark' : 'gray') === value; return <button type="button" role="menuitemradio" aria-checked={current} className={current ? 'active' : ''} key={value} onClick={event => { setTheme(value); event.currentTarget.closest('details').open = false; }}><Icon name={icon} size={14}/>{title}</button>; })}</div></details><button className="soc-icon-button" onClick={logout} title={t('top.logout')} aria-label={t('top.logout')}><Icon name="logout"/></button></div></header>
      <Message error={error}/>
      <main id="main-workspace" tabIndex={-1} className={`c-content ${page === 'execution' ? 'c-execution-page' : ''}`}>
        {page === 'overview' && <OperationsOverview go={go}/>}
        {page === 'reports' && <ReportRedirect selection={selection} go={go}/>}
        {page === 'cases' && <CaseList identity={identity} go={go} initialCaseId={selection.caseId} initialFilters={selection} onSelectionChange={syncSelection}/>}
        {page === 'alerts' && <AlertInbox identity={identity} go={go} initialRunId={selection.runId} initialFilters={selection} onSelectionChange={syncSelection}/>}
        {page === 'execution' && <Pipeline initialRunId={selection.runId}/>}
        {assistantVisited && <div hidden={page !== 'assistant'}><AnalystAssistant identity={identity} config={config} go={go} initialContext={page === 'assistant' ? selection : undefined} active={page === 'assistant'}/></div>}
        {page === 'responses' && <ReportRedirect selection={{}} go={go}/>}
        {page === 'settings' && <><div className="c-settings-tabs" role="tablist" aria-label={L("Nhóm cài đặt")} onKeyDown={event => { if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return; event.preventDefault(); const index = settingTabs.findIndex(([id]) => id === settingsTab); const next = event.key === 'Home' ? 0 : event.key === 'End' ? settingTabs.length - 1 : (index + (event.key === 'ArrowRight' ? 1 : -1) + settingTabs.length) % settingTabs.length; go(settingTabs[next][0]); requestAnimationFrame(() => document.getElementById(`settings-tab-${settingTabs[next][0]}`)?.focus()); }}>{settingTabs.map(([id, title]) => <button id={`settings-tab-${id}`} key={id} role="tab" aria-selected={settingsTab === id} aria-controls={`settings-panel-${id}`} tabIndex={settingsTab === id ? 0 : -1} onClick={() => go(id)} className={settingsTab === id ? 'active' : ''}>{title}</button>)}</div><div id={`settings-panel-${settingsTab}`} role="tabpanel" aria-labelledby={`settings-tab-${settingsTab}`} className="soc-settings-panel">{settingsTab === 'integrations' && <Integrations identity={identity} go={go}/>} {settingsTab === 'audit' && allowed(identity, 'audit_read') && <Audit/>} {settingsTab === 'system' && <System identity={identity} modelPanel={<ModelControl identity={identity} onModelChange={setConfig}/>}/>} {settingsTab === 'accounts' && <Accounts identity={identity}/>}</div></>}
      </main>
    </div>
    {dockOpen && <button className="soc-assistant-backdrop" aria-label={L("Đóng trợ lý")} tabIndex={-1} onClick={closeDock}/>}
    {dockVisited && <aside ref={drawer} className="soc-assistant-drawer" hidden={!dockOpen} role="dialog" aria-modal="true" aria-label={L("Trợ lý AI theo ngữ cảnh")} tabIndex={-1}><AnalystAssistant identity={identity} config={config} go={go} initialContext={dockContext} active={dockOpen} embedded onClose={closeDock}/></aside>}
  </div>;
}
