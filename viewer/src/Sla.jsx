import { addMessages, getLang, t } from './i18n.js';

addMessages({ 'sla.late': ['{s} overdue', 'Trễ {s}'], 'sla.left': ['{s} left', 'Còn {s}'] });
// Ô hạn SLA kiểu hệ thống ticket: hạn chót một dòng, bên dưới là thời gian trễ/còn lại.
const span = ms => {
  const m = Math.round(Math.abs(ms) / 60000);
  const vi = getLang() === 'vi';
  if (m < 60) return vi ? `${m} phút` : `${m} min`;
  const h = Math.round(m / 60);
  if (h < 48) return vi ? `${h} giờ` : `${h} h`;
  return vi ? `${Math.round(h / 24)} ngày` : `${Math.round(h / 24)} d`;
};

const pad = n => String(n).padStart(2, '0');
export const slaShort = due => { const d = new Date(due); return `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ${pad(d.getHours())}:${pad(d.getMinutes())}`; };

export function slaRelative(due, breached) {
  if (!due) return null;
  const diff = new Date(due).getTime() - Date.now();
  return breached || diff < 0 ? { late: true, text: t('sla.late', { s: span(diff) }) } : { late: false, text: t('sla.left', { s: span(diff) }) };
}

export default function Sla({ due, breached }) {
  if (!due) return <span className="sla-cell">—</span>;
  const date = new Date(due);
  const rel = slaRelative(due, breached);
  const short = slaShort(due);
  return <span className="sla-cell" title={date.toLocaleString()}>
    <span className="sla-date">{short}</span>
    <small className={rel.late ? 'sla-late' : 'sla-left'}>{rel.text}</small>
  </span>;
}
