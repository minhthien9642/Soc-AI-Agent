import { VERDICT_LABELS } from './graph.js';
import { getLang } from './i18n.js';
import { priorityLabel, priorityExplanation } from './triage.js';

const LEVELS = { p1: 4, p2: 3, p3: 2, p4: 1 };

// Severity in words with a small 4-step meter; the meter, not a filled badge, carries the colour.
export function Severity({ level, row, title }) {
  const filled = LEVELS[level] || 0;
  return <span className={`sev sev-${level || 'none'}`} title={title || (row ? priorityExplanation(row) : priorityLabel(level))}>
    <i className="sev-meter" aria-hidden="true">{[1, 2, 3, 4].map(step => <b key={step} className={step <= filled ? 'on' : ''}/>)}</i>
    {priorityLabel(level)}
  </span>;
}

// AI or analyst verdict as plain text with a small dot.
export function VerdictMark({ verdict, children, prefix = '' }) {
  return <span className={`vd vd-${verdict || 'none'}`}><i aria-hidden="true"/>{prefix}{children || VERDICT_LABELS[verdict] || (getLang() === 'vi' ? 'Chưa có' : 'None')}</span>;
}
