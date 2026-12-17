// Interface language: English by default, Vietnamese on request. One store, read by hooks and by label tables.
import { useSyncExternalStore } from 'react';
import EN from './l10n-en.js';

const KEY = 'soc-lang-v1';
let lang = (() => { try { const value = JSON.parse(localStorage.getItem(KEY)); return value === 'vi' ? 'vi' : 'en'; } catch { return 'en'; } })();
const listeners = new Set();

export function getLang() { return lang; }
export function setLang(value) {
  lang = value === 'vi' ? 'vi' : 'en';
  try { localStorage.setItem(KEY, JSON.stringify(lang)); } catch { /* the choice still applies for this visit */ }
  if (typeof document !== 'undefined') document.documentElement.lang = lang;
  listeners.forEach(listener => listener());
  // Label tables built at module load (L(...) in constants) follow the language only after a reload.
  if (typeof location !== 'undefined') location.reload();
}

// Older screens keep their Vietnamese text in the source; L() returns the English translation when English is selected.
export function L(vietnamese) { return lang === 'en' ? (EN[vietnamese] ?? vietnamese) : vietnamese; }
export const B = (vietnamese, english) => (lang === 'vi' ? vietnamese : english);
export function useLang() {
  return useSyncExternalStore(listener => { listeners.add(listener); return () => listeners.delete(listener); }, () => lang, () => lang);
}

// A label table whose values follow the current language: TABLE[key] and Object.entries(TABLE) both work.
export function localized(tables) {
  const current = () => tables[lang] || tables.en;
  return new Proxy({}, {
    get: (_, key) => current()[key] ?? tables.en[key],
    has: (_, key) => key in tables.en,
    ownKeys: () => Reflect.ownKeys(tables.en),
    getOwnPropertyDescriptor: (_, key) => key in tables.en ? { enumerable: true, configurable: true, value: current()[key] ?? tables.en[key] } : undefined,
  });
}

const format = (text, vars) => vars ? String(text).replace(/\{(\w+)\}/g, (_, name) => vars[name] ?? '') : text;
const DICT = { en: {}, vi: {} };
export function addMessages(messages) {
  for (const [key, pair] of Object.entries(messages)) { DICT.en[key] = pair[0]; DICT.vi[key] = pair[1] ?? pair[0]; }
}
export function t(key, vars) { return format(DICT[lang][key] ?? DICT.en[key] ?? key, vars); }
// Components call useT() so they re-render when the language changes.
export function useT() { useLang(); return t; }

export const numberLocale = () => (lang === 'vi' ? 'vi-VN' : 'en-GB');
export const formatTime = (value, options) => value ? new Date(value).toLocaleString(numberLocale(), options) : '—';
export const formatNumber = value => value == null ? '—' : new Intl.NumberFormat(numberLocale()).format(value);

addMessages({
  'nav.overview': ['Overview', 'Tổng quan'], 'nav.alerts': ['Alerts', 'Cảnh báo'], 'nav.cases': ['Cases', 'Case'],
  'nav.execution': ['Pipeline', 'Luồng xử lý'], 'nav.assistant': ['Assistant', 'Trợ lý'], 'nav.settings': ['Settings', 'Cài đặt'],
  'nav.collapse': ['Collapse', 'Thu gọn'], 'nav.expand': ['Expand', 'Mở rộng'], 'nav.language': ['Tiếng Việt', 'English'],
  'nav.menu': ['Open navigation', 'Mở điều hướng'], 'top.ask': ['Ask AI', 'Hỏi AI'], 'top.logout': ['Sign out', 'Đăng xuất'],
  'top.online': ['Runtime online', 'Runtime online'], 'top.offline': ['Runtime offline', 'Mất kết nối'], 'top.connecting': ['Connecting', 'Đang kết nối'],
  'common.copy': ['Copy', 'Sao chép'], 'common.copied': ['Copied', 'Đã sao chép'], 'common.refresh': ['Refresh', 'Làm mới'],
  'common.viewAll': ['View all {n}', 'Xem tất cả {n}'], 'common.none': ['None', 'Không có'], 'common.loading': ['Loading…', 'Đang tải…'],
});
