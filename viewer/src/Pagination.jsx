import { L } from './i18n.js';
// Phân trang gọn kiểu bảng dữ liệu: "1–25 / 120  ‹ ›".
export const Chevron = ({ dir }) => <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d={dir === 'left' ? 'M10 3 5 8l5 5' : 'M6 3l5 5-5 5'} fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"/></svg>;

export function PagerArrows({ info, canPrev, canNext, onPrev, onNext, className = '' }) {
  return <nav className={`c-pagination ${className}`} aria-label={L("Phân trang")}>
    <span className="c-pagination-info">{info}</span>
    <div className="c-pagination-pages">
      <button type="button" aria-label={L("Trang trước")} title={L("Trang trước")} disabled={!canPrev} onClick={onPrev}><Chevron dir="left"/></button>
      <button type="button" aria-label="Trang sau" title="Trang sau" disabled={!canNext} onClick={onNext}><Chevron dir="right"/></button>
    </div>
  </nav>;
}

export default function Pagination({ offset = 0, limit = 25, total, onChange, disabled = false, className = '' }) {
  const known = total != null;
  const info = !known ? '…' : total ? `${(offset + 1).toLocaleString('vi-VN')}–${Math.min(offset + limit, total).toLocaleString('vi-VN')} / ${total.toLocaleString('vi-VN')}` : '0 / 0';
  return <PagerArrows className={className} info={info}
    canPrev={!disabled && offset > 0} canNext={!disabled && known && offset + limit < total}
    onPrev={() => onChange(Math.max(0, offset - limit))} onNext={() => onChange(offset + limit)}/>;
}
