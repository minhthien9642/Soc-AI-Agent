import { PRIORITY_LABELS, PRIORITY_SLA } from './graph.js';
// One priority for the analyst: the AI-adjusted triage priority, falling back to the rule's.
// The rule's own level stays visible only as the explanation of that single value.
export const effectivePriority = row => row?.ai_priority || row?.result?.ai_priority?.priority || row?.priority || null;

import { addMessages, getLang, t } from './i18n.js';

addMessages({
  'pr.blocked': ['AI: malicious, attempt blocked', 'AI: độc hại, đã bị chặn'], 'pr.critical': ['AI: malicious on an important asset', 'AI: độc hại trên tài sản quan trọng'],
  'pr.malicious': ['AI: malicious, executed or outcome unknown', 'AI: độc hại, đã thực thi hoặc chưa rõ kết quả'], 'pr.low': ['AI: malicious although the rule is low', 'AI: độc hại dù rule ở mức thấp'],
  'pr.inconclusive': ['AI: needs verification, one level below the rule', 'AI: cần xác minh, hạ một mức so với rule'], 'pr.benign': ['AI: benign, legitimacy confirmed', 'AI: hợp lệ, có căn cứ xác nhận'],
  'pr.none': ['No AI assessment, rule level kept', 'Chưa có nhận định AI, giữ mức của rule'], 'pr.unset': ['Not prioritised', 'Chưa xếp mức độ'],
  'pr.changed': ['rule level {from}, adjusted to {to}', 'rule báo mức {from}, điều chỉnh thành {to}'],
});
const REASONS = [[/^AI: malicious, attempt blocked/, 'pr.blocked'], [/on a critical asset/, 'pr.critical'], [/^AI: malicious, attempted or outcome unknown/, 'pr.malicious'],
  [/^AI: malicious from a low-severity rule/, 'pr.low'], [/^AI: inconclusive/, 'pr.inconclusive'], [/^AI: benign/, 'pr.benign'], [/^No AI assessment/, 'pr.none']];
const translateReason = text => { for (const [pattern, key] of REASONS) if (pattern.test(text || '')) return t(key); return text || ''; };

// Shown as a tooltip only: the severity word is the visible value.
export function priorityExplanation(row) {
  const rule = row?.priority, effective = effectivePriority(row);
  const reason = translateReason(row?.ai_priority_reason || row?.result?.ai_priority?.reason || '');
  if (!effective) return t('pr.unset');
  const head = `${PRIORITY_LABELS[effective]}: ${PRIORITY_SLA[effective]}`;
  if (!rule || rule === effective) return reason ? `${head} · ${reason}` : head;
  return `${head} · ${t('pr.changed', { from: String(PRIORITY_LABELS[rule]).toLowerCase(), to: String(PRIORITY_LABELS[effective]).toLowerCase() })}${reason ? ` · ${reason}` : ''}`;
}

export const VERDICT_TONE = { malicious: 'danger', inconclusive: 'warning', benign: 'good' };

// First sentence of a stored AI summary, for one-line previews in lists.
export function firstSentence(text, limit = 180) {
  const value = String(text || '').replace(/\s+/g, ' ').trim();
  const cut = value.split(/(?<=[.!?])\s/)[0] || value;
  return cut.length > limit ? cut.slice(0, limit - 1) + '…' : cut;
}

export function age(value) {
  const seconds = Math.max(0, (Date.now() - Date.parse(value)) / 1000);
  if (!Number.isFinite(seconds)) return '—';
  const vi = getLang() === 'vi';
  if (seconds < 60) return vi ? `${Math.floor(seconds)} giây` : `${Math.floor(seconds)}s`;
  if (seconds < 3600) return vi ? `${Math.floor(seconds / 60)} phút` : `${Math.floor(seconds / 60)}m`;
  if (seconds < 86400) return vi ? `${Math.floor(seconds / 3600)} giờ` : `${Math.floor(seconds / 3600)}h`;
  return vi ? `${Math.floor(seconds / 86400)} ngày` : `${Math.floor(seconds / 86400)}d`;
}

export const priorityLabel = level => PRIORITY_LABELS[level] || '—';
// A severity mark: a small level indicator and the word. Colour stays on the indicator only.
export const SEVERITY_ORDER = ['p1', 'p2', 'p3', 'p4'];
