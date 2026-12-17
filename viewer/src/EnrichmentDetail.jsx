// What one enrichment check did and found, laid out for an analyst; unknown shapes fall back to the generic field viewer.
import AnalystFields from './AnalystFields.jsx';
import { TerminalBlock } from './TechnicalValue.jsx';
import { checkPurpose, decodedCommands, reputationSignal, siemDigest } from './enrichment.js';
import { addMessages, formatTime, useT } from './i18n.js';

addMessages({
  'ed.purpose': ['What this check does', 'Bước này làm gì'], 'ed.found': ['What it found', 'Kết quả tìm được'], 'ed.limits': ['Limits', 'Giới hạn'],
  'ed.raw': ['All recorded fields', 'Toàn bộ trường đã ghi'], 'ed.decodedNote': ['Decoded text only; decoding does not prove the script ran.', 'Chỉ là văn bản giải mã; giải mã không chứng minh script đã chạy.'],
  'ed.window': ['{n} logs in ±{w} min (showing the {r} nearest)', '{n} log trong ±{w} phút (hiển thị {r} log gần nhất)'],
  'ed.byAction': ['By event type', 'Theo loại sự kiện'], 'ed.byUser': ['By account', 'Theo tài khoản'], 'ed.on': ['Matched on', 'Khớp theo'],
  'ed.time': ['Time', 'Thời gian'], 'ed.event': ['Event', 'Sự kiện'], 'ed.what': ['What happened', 'Nội dung'],
  'ed.asset': ['Asset', 'Tài sản'], 'ed.role': ['Role', 'Vai trò'], 'ed.crit': ['Criticality', 'Mức quan trọng'], 'ed.owner': ['Owner', 'Phụ trách'],
  'ed.change': ['Approved change', 'Change đã duyệt'], 'ed.valid': ['Valid', 'Hiệu lực'], 'ed.commands': ['Approved commands', 'Lệnh được duyệt'],
  'ed.noAsset': ['Not in the asset registry. Add it under Settings → Assets so role and approved changes can be checked.', 'Chưa có trong danh mục tài sản. Thêm ở Cài đặt → Tài sản để kiểm tra được vai trò và change đã duyệt.'],
  'ed.param': ['Parameter', 'Tham số'], 'ed.value': ['Value', 'Giá trị'], 'ed.reading': ['Reading', 'Nhận định'],
  'ed.provider': ['Provider', 'Nguồn'], 'ed.indicator': ['Indicator', 'Chỉ số'], 'ed.signal': ['Signal', 'Tín hiệu'], 'ed.country': ['Country / network', 'Quốc gia / mạng'],
});

function SiemEvents({ digest }) {
  const t = useT();
  if (!digest.events.length) return null;
  return <div className="ed-table-wrap"><table className="ed-table"><thead><tr><th>{t('ed.time')}</th><th>{t('ed.event')}</th><th>{t('ed.what')}</th></tr></thead>
    <tbody>{digest.events.map((event, index) => <tr key={event.id || index}><td>{formatTime(event.time)}</td><td>{[event.code, event.action].filter(value => value != null && value !== '').join(' · ') || '—'}</td><td className="ed-mono">{event.text || '—'}</td></tr>)}</tbody></table></div>;
}

function Counts({ title, rows }) {
  if (!rows?.length) return null;
  return <div className="ed-counts"><small>{title}</small>{rows.map(([name, count]) => <span key={name}>{name} <b>{count}</b></span>)}</div>;
}

function Found({ item }) {
  const t = useT();
  const data = item.data || {};
  if (item.tool === 'inspect_encoded_command') {
    const decoded = decodedCommands(data);
    if (!decoded.length) return null;
    return <>{decoded.map((entry, index) => <TerminalBlock key={index} value={entry.text}/>)}<p className="ed-note">{t('ed.decodedNote')}</p></>;
  }
  if (item.tool === 'query_siem_logs' || item.tool === 'get_finding_documents') {
    const digest = siemDigest(data);
    if (!digest) return null;
    const on = Object.entries(digest.correlatedOn).map(([kind, values]) => `${kind}: ${[].concat(values).join(', ')}`).join(' · ');
    return <>{item.tool === 'query_siem_logs' && <p>{t('ed.window', { n: digest.total, w: digest.window ?? '?', r: digest.returned })}</p>}
      {on && <p className="ed-muted">{t('ed.on')}: {on}</p>}
      <Counts title={t('ed.byAction')} rows={digest.actions}/><Counts title={t('ed.byUser')} rows={digest.users}/><SiemEvents digest={digest}/></>;
  }
  if (item.tool === 'get_asset_authorization') {
    const assets = data.assets || [], changes = data.matching_change_context || [];
    if (!assets.length && !changes.length) return <p className="ed-muted">{t('ed.noAsset')}</p>;
    return <>{assets.map(asset => <dl className="ed-facts" key={asset.asset_id}><div><dt>{t('ed.asset')}</dt><dd>{asset.name || asset.asset_id}</dd></div>
        <div><dt>{t('ed.role')}</dt><dd>{asset.business_role || '—'}</dd></div><div><dt>{t('ed.crit')}</dt><dd>{String(asset.criticality || '—').toUpperCase()}</dd></div>
        <div><dt>{t('ed.owner')}</dt><dd>{asset.owner || '—'}</dd></div></dl>)}
      {changes.map(change => <dl className="ed-facts" key={change.change_id}><div><dt>{t('ed.change')}</dt><dd>{change.external_reference || '—'} · {change.description || ''}</dd></div>
        <div><dt>{t('ed.valid')}</dt><dd>{formatTime(change.valid_from)} → {formatTime(change.valid_until)}</dd></div>
        <div className="is-wide"><dt>{t('ed.commands')}</dt><dd className="ed-mono">{(change.approved_commands || []).join('\n') || '—'}</dd></div></dl>)}</>;
  }
  if (item.tool === 'inspect_web_request') {
    const findings = data.findings || [];
    if (!findings.length) return null;
    return <div className="ed-table-wrap"><table className="ed-table"><thead><tr><th>{t('ed.param')}</th><th>{t('ed.value')}</th><th>{t('ed.reading')}</th></tr></thead>
      <tbody>{findings.map((finding, index) => <tr key={index}><td>{finding.parameter || finding.field}</td><td className="ed-mono">{finding.value}</td>
        <td>{finding.path_traversal ? `path traversal${finding.sensitive_target ? ' → ' + finding.sensitive_target : ''}` : finding.sql_syntax_markers?.length ? finding.sql_syntax_markers.join(', ')
          : finding.natural_language_text ? 'plain text' : (finding.sql_keywords || []).join(', ') || '—'}</td></tr>)}</tbody></table></div>;
  }
  if (item.tool === 'lookup_indicator' && data.attributes) {
    const signal = reputationSignal(data, t), attributes = data.attributes;
    return <dl className="ed-facts"><div><dt>{t('ed.provider')}</dt><dd>{data.provider}</dd></div><div><dt>{t('ed.indicator')}</dt><dd className="ed-mono">{data.indicator}</dd></div>
      <div><dt>{t('ed.signal')}</dt><dd>{t('lv.' + signal.level)} · {signal.detail}</dd></div>
      <div><dt>{t('ed.country')}</dt><dd>{[attributes.countryCode || attributes.country, attributes.isp || attributes.as_owner, attributes.usageType || attributes.type_description].filter(Boolean).join(' · ') || '—'}</dd></div></dl>;
  }
  return null;
}

export default function EnrichmentDetail({ item, showRaw = true }) {
  const t = useT();
  const purpose = checkPurpose(item.tool, t);
  const limits = [].concat(item.data?.limitations || []).filter(value => typeof value === 'string');
  return <div className="ed">
    {purpose && <p className="ed-purpose"><b>{t('ed.purpose')}:</b> {purpose}</p>}
    <div className="ed-found"><Found item={item}/></div>
    {limits.length > 0 && <details className="ed-limits"><summary>{t('ed.limits')}</summary><ul>{limits.map((text, index) => <li key={index}>{text}</li>)}</ul></details>}
    {showRaw && <details className="ed-raw"><summary>{t('ed.raw')}</summary><AnalystFields value={item.data || item} compact/></details>}
  </div>;
}
