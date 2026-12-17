import { L, B } from './i18n.js';
import { useState } from 'react';

// Mã định danh hiển thị thống nhất: "Mã case: be5f1812" / "Mã cảnh báo: bfa6dab4".
// copy=true thêm nút sao chép mã đầy đủ (chỉ dùng ngoài các nút/hàng có thể bấm).
export default function IdTag({ label, id, copy = false, className = '' }) {
  const [done, setDone] = useState(false);
  if (!id) return null;
  const copyId = async event => {
    event.stopPropagation();
    try { await navigator.clipboard.writeText(id); setDone(true); setTimeout(() => setDone(false), 1500); } catch { /* trình duyệt chặn clipboard */ }
  };
  return <span className={`soc-id ${className}`} title={id}>
    <span className="soc-id-label">{label}:</span>
    <code className="soc-id-value">{String(id).slice(0, 8)}</code>
    {copy && <button type="button" className="soc-id-copy" aria-label={B(`Sao chép ${label.toLowerCase()}`, `Copy ${label.toLowerCase()}`)} title={done ? L('Đã sao chép') : L('Sao chép mã đầy đủ')} onClick={copyId}>
      {done
        ? <svg width="12" height="12" viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8.5 6.5 12 13 4.5" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"/></svg>
        : <svg width="12" height="12" viewBox="0 0 16 16" aria-hidden="true"><rect x="5" y="5" width="8" height="8" rx="1.5" fill="none" stroke="currentColor" strokeWidth="1.5"/><path d="M3 10.5V4a1 1 0 0 1 1-1h6.5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round"/></svg>}
    </button>}
  </span>;
}
