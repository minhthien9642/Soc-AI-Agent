import { useEffect, useMemo, useState } from 'react';
import { api, items } from './api.js';
import { PRIORITY_LABELS, PRIORITY_SLA, STATUS_LABELS, VERDICT_LABELS } from './graph.js';
import { addMessages, formatNumber as fmt, formatTime, useT } from './i18n.js';
import { Severity, VerdictMark } from './Marks.jsx';
import Sla from './Sla.jsx';
import { effectivePriority, firstSentence, age } from './triage.js';
import './overview.css';

addMessages({
  'ov.actionNow': ['{n} alerts need action now', '{n} cảnh báo cần xử lý ngay'], 'ov.overdue': ['{n} cases past SLA', '{n} case quá hạn SLA'],
  'ov.nothing': ['Nothing waiting for action', 'Không có gì đang chờ xử lý'], 'ov.verifyOnly': ['No urgent alerts · {n} to verify', 'Không có cảnh báo khẩn · {n} cần xác minh'],
  'ov.updated': ['Updated {t}', 'Cập nhật {t}'], 'ov.stale': ['Data may be stale', 'Dữ liệu có thể đã cũ'], 'ov.refresh': ['Refresh', 'Làm mới'],
  'ov.openUrgent': ['Handle urgent alerts', 'Xử lý cảnh báo khẩn'], 'ov.openVerify': ['Open verification queue', 'Mở hàng đợi xác minh'],
  'k.urgent': ['Need action', 'Cần xử lý ngay'], 'k.urgentHint': ['Malicious or Critical/High, not reviewed', 'Độc hại hoặc Khẩn cấp/Cao, chưa review'],
  'k.verify': ['To verify', 'Cần xác minh'], 'k.verifyHint': ['Not enough evidence yet', 'Chưa đủ bằng chứng'],
  'k.alerts24': ['Alerts, last 24 h', 'Cảnh báo 24 giờ qua'], 'k.alertsTotal': ['{n} stored in total', 'Tổng {n} đã lưu'],
  'k.cases': ['Open cases', 'Case đang mở'], 'k.overdue': ['{n} past SLA', '{n} quá hạn SLA'],
  'k.review': ['Awaiting review', 'Chờ review'], 'k.reviewHint': ['All severities', 'Mọi mức độ'],
  'c.timeline': ['Alerts over time', 'Cảnh báo theo thời gian'], 'c.24h': ['24 h', '24 giờ'], 'c.7d': ['7 days', '7 ngày'],
  'c.timelineEmpty': ['No alerts in this window.', 'Không có cảnh báo trong khoảng này.'], 'c.now': ['now', 'bây giờ'],
  'c.severity': ['By severity', 'Theo mức độ'], 'c.assessment': ['Assessment', 'Phân loại'], 'c.pending': ['Not assessed', 'Chưa phân loại'],
  'c.tactics': ['MITRE ATT&CK tactics', 'Chiến thuật MITRE ATT&CK'], 'c.rules': ['Top rules', 'Rule báo nhiều nhất'],
  'c.sources': ['Top source IPs', 'IP nguồn nhiều nhất'], 'c.hosts': ['Most targeted hosts', 'Host bị nhắm nhiều nhất'],
  'c.urgent': ['Needs action now', 'Cần xử lý ngay'], 'c.cases': ['Cases by status', 'Case theo trạng thái'], 'c.openCases': ['Open cases', 'Case đang mở'],
  'c.none': ['No data yet.', 'Chưa có dữ liệu.'], 'c.noUrgent': ['No urgent alert is waiting.', 'Không có cảnh báo khẩn đang chờ.'],
  'c.scope': ['Charts use the latest {n} alerts.', 'Biểu đồ tính trên {n} cảnh báo gần nhất.'], 'c.alerts': ['alerts', 'cảnh báo'],
});

const SEVERITIES = ['p1', 'p2', 'p3', 'p4'];
const ASSESSMENTS = ['malicious', 'inconclusive', 'benign', 'none'];
const TACTICS = { 'initial-access': 'Initial Access', execution: 'Execution', persistence: 'Persistence', 'privilege-escalation': 'Privilege Escalation',
  'defense-evasion': 'Defense Evasion', 'defense-impairment': 'Defense Evasion', 'credential-access': 'Credential Access', discovery: 'Discovery',
  'lateral-movement': 'Lateral Movement', collection: 'Collection', 'command-and-control': 'Command and Control', exfiltration: 'Exfiltration',
  impact: 'Impact', reconnaissance: 'Reconnaissance' };
const pending = row => row.review_status !== 'completed';
const isUrgent = row => pending(row) && (row.ai_verdict === 'malicious' || ['p1', 'p2'].includes(effectivePriority(row)));
const isVerify = row => pending(row) && row.ai_verdict === 'inconclusive' && !isUrgent(row);
const titleOf = row => row.normalized?.title || 'Alert';
const tagsOf = row => { try { const value = typeof row.attack_tags === 'string' ? JSON.parse(row.attack_tags) : row.attack_tags; return Array.isArray(value) ? value : []; } catch { return []; } };
const top = (rows, keyOf, limit = 6) => Object.values(rows.reduce((acc, row) => {
  for (const key of [].concat(keyOf(row) || [])) { if (!key) continue; const entry = acc[key] || (acc[key] = { key, count: 0, severity: {} }); entry.count += 1; const level = effectivePriority(row) || 'p4'; entry.severity[level] = (entry.severity[level] || 0) + 1; }
  return acc;
}, {})).sort((a, b) => b.count - a.count || String(a.key).localeCompare(String(b.key))).slice(0, limit);

function Timeline({ rows, range, onRange, go }) {
  const t = useT();
  const buckets = range === '24h' ? 24 : 7, span = range === '24h' ? 3600e3 : 86400e3;
  const now = Date.now(), end = range === '24h' ? Math.ceil(now / span) * span : new Date(new Date().setHours(24, 0, 0, 0)).getTime();
  const series = Array.from({ length: buckets }, (_, index) => ({ start: end - (buckets - index) * span, p1: 0, p2: 0, p3: 0, p4: 0, total: 0 }));
  for (const row of rows) {
    const at = Date.parse(row.received_at || row.created_at), slot = buckets - 1 - Math.floor((end - at - 1) / span);
    if (slot >= 0 && slot < buckets) { const level = effectivePriority(row) || 'p4'; series[slot][level] += 1; series[slot].total += 1; }
  }
  const peak = Math.max(1, ...series.map(bucket => bucket.total)), total = series.reduce((sum, bucket) => sum + bucket.total, 0);
  const W = 720, H = 190, pad = 26, bw = (W - pad) / buckets;
  const ticks = [0, Math.ceil(peak / 2), peak];
  const label = start => range === '24h' ? new Date(start).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : new Date(start).toLocaleDateString([], { day: '2-digit', month: '2-digit' });
  return <section className="ov3-panel ov3-timeline">
    <header><h3>{t('c.timeline')}</h3><span className="ov3-sub">{fmt(total)} {t('c.alerts')}</span>
      <div className="ov3-seg" role="group">{['24h', '7d'].map(id => <button type="button" key={id} className={range === id ? 'active' : ''} onClick={() => onRange(id)}>{t('c.' + id)}</button>)}</div></header>
    {total ? <svg viewBox={`0 0 ${W} ${H + 20}`} className="ov3-chart" role="img" aria-label={t('c.timeline')}>
      {ticks.map(value => { const y = H - value / peak * (H - 10); return <g key={value}><line x1={pad} x2={W} y1={y} y2={y} className="ov3-grid"/><text x={pad - 6} y={y + 4} className="ov3-axis" textAnchor="end">{value}</text></g>; })}
      {series.map((bucket, index) => { let y = H; return <g key={index} className="ov3-bar" onClick={() => go('alerts', { period: range === '24h' ? '24' : '168', view: 'all' })}>
        <title>{`${label(bucket.start)} · ${bucket.total}` + SEVERITIES.filter(level => bucket[level]).map(level => ` · ${PRIORITY_LABELS[level]} ${bucket[level]}`).join('')}</title>
        {SEVERITIES.slice().reverse().map(level => { if (!bucket[level]) return null; const h = bucket[level] / peak * (H - 10); y -= h; return <rect key={level} x={pad + index * bw + 2} y={y} width={Math.max(2, bw - 4)} height={h} className={`sev-fill-${level}`}/>; })}
        {(range === '7d' || index % 4 === 0) && <text x={pad + index * bw + bw / 2} y={H + 16} className="ov3-axis" textAnchor="middle">{label(bucket.start)}</text>}
      </g>; })}
    </svg> : <p className="ov3-empty">{t('c.timelineEmpty')}</p>}
    <ul className="ov3-legend">{SEVERITIES.map(level => <li key={level}><i className={`sev-fill-${level}`}/>{PRIORITY_LABELS[level]}<small>{PRIORITY_SLA[level]}</small></li>)}</ul>
  </section>;
}

function BarList({ title, rows, labelOf = row => row.key, onPick, empty, stacked = true }) {
  const t = useT(), peak = Math.max(1, ...rows.map(row => row.count));
  return <section className="ov3-panel"><header><h3>{title}</h3></header>
    {rows.length ? <ul className="ov3-bars">{rows.map(row => <li key={row.key}><button type="button" onClick={() => onPick?.(row)} title={`${labelOf(row)} · ${row.count}`}>
      <span className="ov3-bar-label">{labelOf(row)}</span><b>{fmt(row.count)}</b>
      <span className="ov3-track" style={{ width: `${row.count / peak * 100}%` }}>{stacked ? SEVERITIES.map(level => row.severity[level] ? <i key={level} className={`sev-fill-${level}`} style={{ flexGrow: row.severity[level] }}/> : null) : <i className="sev-fill-neutral" style={{ flexGrow: 1 }}/>}</span>
    </button></li>)}</ul> : <p className="ov3-empty">{empty || t('c.none')}</p>}
  </section>;
}

export default function OperationsOverview({ go }) {
  const t = useT();
  const [alerts, setAlerts] = useState([]), [alertTotal, setAlertTotal] = useState(null), [data, setData] = useState(null), [cases, setCases] = useState([]);
  const [error, setError] = useState(''), [loading, setLoading] = useState(true), [refresh, setRefresh] = useState(0), [updated, setUpdated] = useState(null), [range, setRange] = useState('24h');
  useEffect(() => {
    let live = true;
    const read = async () => {
      const [overview, list, open] = await Promise.allSettled([api('/api/overview'), api('/api/alerts?limit=200&sort=received_desc'), api('/api/cases?limit=100&view=open')]);
      if (!live) return;
      if (overview.status === 'fulfilled') { setData(overview.value); setError(''); setUpdated(new Date()); } else setError(overview.reason.message);
      if (list.status === 'fulfilled') { setAlerts(items(list.value)); setAlertTotal(list.value?.total ?? null); }
      if (open.status === 'fulfilled') setCases(items(open.value));
      setLoading(false);
    };
    read(); const timer = setInterval(read, 15000);
    return () => { live = false; clearInterval(timer); };
  }, [refresh]);
  const totals = data?.totals || {};
  const derived = useMemo(() => {
    const day = Date.now() - 86400e3;
    const severity = SEVERITIES.map(level => ({ key: level, count: alerts.filter(row => (effectivePriority(row) || 'p4') === level).length, severity: { [level]: 1 } }));
    severity.forEach(row => { row.severity = { [row.key]: row.count }; });
    const assessment = ASSESSMENTS.map(key => ({ key, count: alerts.filter(row => (row.ai_verdict || 'none') === key).length }));
    return {
      urgent: alerts.filter(isUrgent).sort((a, b) => (effectivePriority(a) || 'p9').localeCompare(effectivePriority(b) || 'p9')),
      verify: alerts.filter(isVerify), last24: alerts.filter(row => Date.parse(row.received_at || row.created_at) >= day).length,
      severity, assessment,
      tactics: top(alerts, row => [...new Set(tagsOf(row).filter(tag => String(tag).startsWith('attack.') && !/^attack\.t\d/i.test(tag)).map(tag => TACTICS[tag.slice(7)] || tag.slice(7)))]),
      rules: top(alerts, titleOf), sources: top(alerts, row => row.source_ip), hosts: top(alerts, row => row.normalized?.entities?.hosts || []),
      caseStatus: Object.entries(cases.reduce((acc, item) => { acc[item.status] = (acc[item.status] || 0) + 1; return acc; }, {})).map(([key, count]) => ({ key, count, severity: {} })),
    };
  }, [alerts, cases]);
  const overdue = cases.filter(item => item.sla_breached).length;
  const finding = loading ? t('common.loading') : derived.urgent.length ? t('ov.actionNow', { n: fmt(derived.urgent.length) }) + (overdue ? ' · ' + t('ov.overdue', { n: fmt(overdue) }) : '')
    : derived.verify.length ? t('ov.verifyOnly', { n: fmt(derived.verify.length) }) : t('ov.nothing');
  const queue = view => go('alerts', { view, period: 'all' });
  const search = q => go('alerts', { q, period: 'all', view: 'all' });

  return <div className="ov3">
    <header className="ov3-title">
      <div><h2>{finding}</h2><p>{updated ? t('ov.updated', { t: updated.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) }) : ''}{error ? ' · ' + t('ov.stale') : ''}{alertTotal > alerts.length ? ' · ' + t('c.scope', { n: fmt(alerts.length) }) : ''}</p></div>
      <div className="ov3-actions"><button className="c-button" onClick={() => setRefresh(value => value + 1)}>{t('ov.refresh')}</button><button className="c-button primary" onClick={() => queue(derived.urgent.length ? 'urgent' : 'verify')}>{derived.urgent.length ? t('ov.openUrgent') : t('ov.openVerify')}</button></div>
    </header>
    {error && <p className="c-error" role="alert">{error}</p>}

    <section className="ov3-kpis">{[
      [t('k.urgent'), derived.urgent.length, t('k.urgentHint'), () => queue('urgent'), derived.urgent.length > 0],
      [t('k.verify'), derived.verify.length, t('k.verifyHint'), () => queue('verify'), false],
      [t('k.alerts24'), derived.last24, t('k.alertsTotal', { n: fmt(alertTotal ?? totals.alerts) }), () => go('alerts', { period: '24', view: 'all' }), false],
      [t('k.cases'), totals.open_cases ?? cases.length, t('k.overdue', { n: fmt(totals.sla_breached ?? overdue) }), () => go('cases', { view: 'open' }), false],
      [t('k.review'), totals.pending_reviews, t('k.reviewHint'), () => queue('review'), false],
    ].map(([label, value, hint, action, alert]) => <button key={label} className={`ov3-kpi ${alert ? 'is-alert' : ''}`} onClick={action}><span>{label}</span><strong>{fmt(value)}</strong><small>{hint}</small></button>)}</section>

    <div className="ov3-row ov3-row-main">
      <Timeline rows={alerts} range={range} onRange={setRange} go={go}/>
      <div className="ov3-stack">
        <BarList title={t('c.severity')} rows={derived.severity} labelOf={row => PRIORITY_LABELS[row.key]} onPick={row => go('alerts', { priority: row.key, period: 'all', view: 'custom' })}/>
        <section className="ov3-panel"><header><h3>{t('c.assessment')}</h3></header><ul className="ov3-assess">{derived.assessment.map(row => <li key={row.key}><button type="button" onClick={() => row.key === 'malicious' ? queue('urgent') : row.key === 'inconclusive' ? queue('verify') : row.key === 'benign' ? queue('benign') : queue('all')}>
          <VerdictMark verdict={row.key}>{row.key === 'none' ? t('c.pending') : VERDICT_LABELS[row.key]}</VerdictMark><b>{fmt(row.count)}</b></button></li>)}</ul></section>
      </div>
    </div>

    <div className="ov3-row ov3-row-quad">
      <BarList title={t('c.tactics')} rows={derived.tactics} onPick={row => search(row.key)}/>
      <BarList title={t('c.rules')} rows={derived.rules} onPick={row => search(row.key)}/>
      <BarList title={t('c.sources')} rows={derived.sources} onPick={row => search(row.key)}/>
      <BarList title={t('c.hosts')} rows={derived.hosts} onPick={row => search(row.key)}/>
    </div>

    <div className="ov3-row ov3-row-main">
      <section className="ov3-panel"><header><h3>{t('c.urgent')}</h3>{derived.urgent.length > 6 && <button className="ov3-link" onClick={() => queue('urgent')}>{t('common.viewAll', { n: fmt(derived.urgent.length) })}</button>}</header>
        {derived.urgent.length ? <ul className="ov3-alerts">{derived.urgent.slice(0, 6).map(row => <li key={row.run_id}><button type="button" onClick={() => go('alerts', { runId: row.run_id, view: 'urgent', period: 'all' })}>
          <Severity level={effectivePriority(row)} row={row}/>
          <span className="ov3-alert-main"><strong>{titleOf(row)}</strong><span>{firstSentence(row.ai_summary, 150) || '—'}</span></span>
          <span className="ov3-alert-host">{row.normalized?.entities?.hosts?.[0] || '—'}{row.source_ip ? <small>{row.source_ip}</small> : null}</span>
          <time>{age(row.received_at || row.created_at)}</time>
        </button></li>)}</ul> : <p className="ov3-empty">{loading ? t('common.loading') : t('c.noUrgent')}</p>}
      </section>
      <div className="ov3-stack">
        <BarList title={t('c.cases')} rows={derived.caseStatus} labelOf={row => STATUS_LABELS[row.key] || row.key} stacked={false} onPick={() => go('cases', { view: 'open' })}/>
        <section className="ov3-panel"><header><h3>{t('c.openCases')}</h3><button className="ov3-link" onClick={() => go('cases', { view: 'open' })}>{t('common.viewAll', { n: fmt(totals.open_cases ?? cases.length) })}</button></header>
          <ul className="ov3-cases">{cases.slice(0, 5).map(item => <li key={item.case_id}><button type="button" onClick={() => go('cases', { caseId: item.case_id })}>
            <Severity level={item.priority}/><span>{item.title}</span><span className="ov3-sla"><Sla due={item.sla_due_at} breached={item.sla_breached}/></span>
          </button></li>)}</ul></section>
      </div>
    </div>
  </div>;
}
