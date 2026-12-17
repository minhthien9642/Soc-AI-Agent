import { L, B } from './i18n.js';
import { useEffect, useState } from 'react';
import { api, post } from './api.js';

const EMPTY_ASSET = { asset_id: '', name: '', hostnames: '', ip_addresses: '', criticality: 'p3', owner: '', business_role: '', external_reference: '' };
const EMPTY_CHANGE = { asset_id: '', account: '', description: '', approved_commands: '', external_reference: '', valid_from: '', valid_until: '' };
const ASSET_FIELDS = [['asset_id', L('Mã tài sản / agent')], ['name', L('Tên tài sản')], ['hostnames', L('Hostname (phân cách dấu phẩy)')], ['ip_addresses', L('Địa chỉ IP (phân cách dấu phẩy)')], ['owner', L('Người / nhóm phụ trách')], ['business_role', L('Vai trò nghiệp vụ')], ['external_reference', L('Tham chiếu CMDB')]];

function changeState(item) {
  if (!item.active) return ['disabled', L('Đã thu hồi')];
  const now = Date.now();
  if (now < Date.parse(item.valid_from)) return ['pending', L('Chưa hiệu lực')];
  if (now > Date.parse(item.valid_until)) return ['disabled', L('Hết hiệu lực')];
  return ['ready', L('Đang hiệu lực')];
}
const commands = item => Array.isArray(item.approved_commands) ? item.approved_commands : JSON.parse(item.approved_commands || '[]');
const time = value => new Date(value).toLocaleString('vi-VN');

export function useInventory() {
  const [data, setData] = useState({ items: [], changes: [] }), [error, setError] = useState('');
  const load = () => api('/api/assets').then(value => { setData(value); setError(''); }).catch(e => setError(e.message));
  useEffect(() => { load(); }, []);
  return { data, error, setError, load };
}

export function AssetRegistry({ identity, inventory }) {
  const { data, error, setError, load } = inventory;
  const [asset, setAsset] = useState(EMPTY_ASSET), [open, setOpen] = useState(false);
  const admin = identity.permissions.includes('admin');
  const save = async event => {
    event.preventDefault();
    try {
      const list = value => value.split(',').map(v => v.trim()).filter(Boolean);
      await post('/api/assets', { ...asset, hostnames: list(asset.hostnames), ip_addresses: list(asset.ip_addresses) });
      setAsset(EMPTY_ASSET); setOpen(false); load();
    } catch (e) { setError(e.message); }
  };
  const edit = item => { setAsset(Object.fromEntries(Object.keys(EMPTY_ASSET).map(key => [key, ['hostnames', 'ip_addresses'].includes(key) ? (item[key] || []).join(', ') : item[key] ?? '']))); setOpen(true); };
  return <section className="c-card">
    <header><div><h2>{L("Danh mục tài sản")}</h2></div>{admin && <button className="c-button" onClick={() => { if (open) setAsset(EMPTY_ASSET); setOpen(!open); }}>{open ? L('Đóng') : L('Thêm tài sản')}</button>}</header>
    {error && <div className="c-error">{error}</div>}
    {open && <form className="c-form inv-form" onSubmit={save}>
      <div className="c-form-row">{ASSET_FIELDS.map(([key, title]) => <label key={key}>{title}<input value={asset[key]} onChange={e => setAsset(v => ({ ...v, [key]: e.target.value }))} required={['asset_id', 'name'].includes(key)} maxLength={key === 'asset_id' ? 120 : 1000}/></label>)}
        <label>{L("Mức quan trọng")}<select value={asset.criticality} onChange={e => setAsset(v => ({ ...v, criticality: e.target.value }))}>{['p1', 'p2', 'p3', 'p4'].map(p => <option key={p} value={p}>{p.toUpperCase()}</option>)}</select></label></div>
      <div className="c-inline-form"><button className="c-button primary">{L("Lưu tài sản")}</button></div>
    </form>}
    {data.items.length ? <div className="c-table-wrap"><table><thead><tr><th>{L("Tài sản")}</th><th>Host / IP</th><th>{L("Mức")}</th><th>{L("Phụ trách")}</th>{admin && <th/>}</tr></thead><tbody>{data.items.map(item => <tr key={item.asset_id}>
      <td><strong>{item.name}</strong><small>{item.asset_id}</small></td>
      <td>{item.hostnames.join(', ') || '—'}<small>{item.ip_addresses.join(', ')}</small></td>
      <td>{item.criticality.toUpperCase()}</td>
      <td>{item.owner || '—'}<small>{item.business_role}</small></td>
      {admin && <td><button className="c-button" onClick={() => edit(item)}>{L("Sửa")}</button></td>}
    </tr>)}</tbody></table></div> : <div className="c-empty">{L("Chưa có tài sản.")}</div>}
  </section>;
}

export function ApprovedChanges({ identity, inventory }) {
  const { data, setError, load } = inventory;
  const [change, setChange] = useState(EMPTY_CHANGE), [open, setOpen] = useState(false);
  const responder = identity.permissions.includes('response_decide');
  const set = key => e => setChange(v => ({ ...v, [key]: e.target.value }));
  const save = async event => {
    event.preventDefault();
    try {
      await post('/api/changes', { ...change, approved_commands: change.approved_commands.split('\n').map(v => v.trim()).filter(Boolean), account: change.account || null, valid_from: new Date(change.valid_from).toISOString(), valid_until: new Date(change.valid_until).toISOString() });
      setChange(EMPTY_CHANGE); setOpen(false); load();
    } catch (e) { setError(e.message); }
  };
  const revoke = id => post(`/api/changes/${id}/revoke`).then(load).catch(e => setError(e.message));
  return <section className="c-card">
    <header><div><h2>{L("Thay đổi đã phê duyệt")}</h2></div>{responder && <button className="c-button" disabled={!data.items.length} onClick={() => setOpen(!open)}>{open ? L('Đóng') : L('Ghi nhận thay đổi')}</button>}</header>
    {open && <form className="c-form inv-form" onSubmit={save}>
      <div className="c-form-row">
        <label>{L("Tài sản")}<select value={change.asset_id} onChange={set('asset_id')} required><option value="">{L("Chọn tài sản")}</option>{data.items.map(item => <option value={item.asset_id} key={item.asset_id}>{item.name}</option>)}</select></label>
        <label>{L("Tài khoản áp dụng")}<input value={change.account} onChange={set('account')}/></label>
        <label>{L("Hiệu lực từ")}<input type="datetime-local" value={change.valid_from} onChange={set('valid_from')} required/></label>
        <label>{L("Hiệu lực đến")}<input type="datetime-local" value={change.valid_until} onChange={set('valid_until')} required/></label>
        <label>{L("Mã ticket / quyết định")}<input value={change.external_reference} onChange={set('external_reference')} required minLength={3}/></label>
      </div>
      <label>{L("Nội dung thay đổi")}<textarea value={change.description} onChange={set('description')} required minLength={10} maxLength={4000} rows={2}/></label>
      <label>{L("Lệnh được phép (mỗi dòng một lệnh)")}<textarea value={change.approved_commands} onChange={set('approved_commands')} maxLength={80000} rows={2}/></label>
      <div className="c-inline-form"><button className="c-button primary">{L("Lưu thay đổi")}</button></div>
    </form>}
    {data.changes.length ? <div className="c-table-wrap"><table><thead><tr><th>{L("Nội dung")}</th><th>{L("Tài sản / tài khoản")}</th><th>{L("Hiệu lực")}</th><th>Ticket</th><th>{L("Trạng thái")}</th>{responder && <th/>}</tr></thead><tbody>{data.changes.map(item => { const [tone, text] = changeState(item); return <tr key={item.change_id}>
      <td>{item.description}{commands(item).map((command, index) => <code className="c-command" key={index}>{command}</code>)}<small>{B('Ghi nhận bởi', 'Recorded by')} {item.approved_by}</small></td>
      <td>{item.asset_id}<small>{item.account || L('Mọi tài khoản')}</small></td>
      <td>{time(item.valid_from)}<small>{B('đến', 'until')} {time(item.valid_until)}</small></td>
      <td>{item.external_reference}</td>
      <td><span className={`c-pill c-${tone}`}>{text}</span></td>
      {responder && <td>{item.active && <button className="c-button" onClick={() => revoke(item.change_id)}>{L("Thu hồi")}</button>}</td>}
    </tr>; })}</tbody></table></div> : <div className="c-empty">{L("Chưa có thay đổi nào được ghi nhận.")}</div>}
  </section>;
}
