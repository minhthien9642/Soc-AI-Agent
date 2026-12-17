import { L, B } from './i18n.js';
import { useEffect, useState } from 'react';
import { api, post } from './api.js';
import { useInventory, AssetRegistry, ApprovedChanges } from './Inventory.jsx';
import AnalystFields from './AnalystFields.jsx';

const READINESS = { ready: L('Sẵn sàng'), configured: L('Đã cấu hình'), not_configured: L('Chưa cấu hình'), disabled: L('Đang tắt') };
const SOURCES = {
  intake: [L('Tiếp nhận cảnh báo OpenSearch'), L('Nguồn')],
  model: [L('Mô hình LLM cục bộ'), L('Phân loại')],
  local_tools: [L('Thu thập bằng chứng cục bộ'), L('Điều tra')],
  cmdb: [L('Danh mục tài sản & ủy quyền'), L('Ngữ cảnh')],
  virustotal: ['VirusTotal', 'Threat intel'],
  abuseipdb: ['AbuseIPDB', 'Threat intel'],
  delivery: ['n8n playbook · Telegram', B('Điều phối', 'Orchestration')],
  identity: [L('Danh tính & nhật ký kiểm toán'), L('Bảo mật')],
};

export default function Integrations({ identity, go }) {
  const [system, setSystem] = useState(null);
  const [error, setError] = useState('');
  const [probe, setProbe] = useState(null);
  const [checking, setChecking] = useState(false);
  const inventory = useInventory();
  const admin = identity?.permissions?.includes('admin');

  useEffect(() => {
    let live = true;
    const read = async () => {
      try { const value = await api('/api/system'); if (live) { setSystem(value); setError(''); } }
      catch (problem) {
        if (!live) return;
        setError(problem.message);
        if (problem.status === 401) window.dispatchEvent(new Event('soc-session-expired'));
      }
    };
    read();
    const timer = setInterval(read, 10000);
    return () => { live = false; clearInterval(timer); };
  }, []);

  const checkModel = async () => {
    setChecking(true);
    try { setProbe(await post('/api/model/check')); setError(''); }
    catch (problem) { setError(problem.message); }
    finally { setChecking(false); }
  };

  const readiness = system?.readiness || [];
  return <>
    {error && <div className="c-error" role="alert">{error}</div>}
    <div className="sys-grid">
      <section className="c-card">
        <header><div><h2>{L("Nguồn & công cụ")}</h2></div>{admin && <button className="c-button" onClick={checkModel} disabled={checking}>{checking ? L('Đang kiểm tra…') : L('Kiểm tra model')}</button>}</header>
        {readiness.length ? <div className="c-table-wrap"><table><thead><tr><th>{L("Thành phần")}</th><th>{L("Vai trò")}</th><th>{L("Trạng thái")}</th></tr></thead><tbody>{readiness.map(item => <tr key={item.id}>
          <td>{SOURCES[item.id]?.[0] || item.name}</td>
          <td>{SOURCES[item.id]?.[1] || '—'}</td>
          <td><span className={`c-pill c-${item.status}`}>{READINESS[item.status] || item.status}</span></td>
        </tr>)}</tbody></table></div> : <div className="c-empty">{L("Đang đọc trạng thái…")}</div>}
        {probe && <details className="sys-probe"><summary>{L("Kết quả kiểm tra model")}</summary><div className="c-readable-record"><AnalystFields value={probe} compact/></div></details>}
      </section>
      <AssetRegistry identity={identity} inventory={inventory}/>
    </div>
    <ApprovedChanges identity={identity} inventory={inventory}/>
  </>;
}
