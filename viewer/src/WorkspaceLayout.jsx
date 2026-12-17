import { L, B } from './i18n.js';
import { useEffect, useState } from 'react';
import { moveWidget, shiftWidget } from './analystPresentation.js';

export function useWorkspacePreference(key, fallback) {
  const [value, setValue] = useState(() => {
    try { const stored = localStorage.getItem(key); return stored === null ? fallback : JSON.parse(stored); } catch { return fallback; }
  });
  useEffect(() => { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* UI preferences do not block work. */ } }, [key, value]);
  return [value, setValue];
}

export default function WidgetBoard({ widgets }) {
  const keys = widgets.map(widget => widget.id);
  const [savedOrder, setOrder] = useWorkspacePreference('soc-dashboard-order-v1', keys);
  const [wide, setWide] = useWorkspacePreference('soc-dashboard-wide-v1', []);
  const [heights, setHeights] = useWorkspacePreference('soc-dashboard-heights-v1', {});
  const order = [...(Array.isArray(savedOrder) ? savedOrder.filter(id => keys.includes(id)) : []), ...keys.filter(id => !Array.isArray(savedOrder) || !savedOrder.includes(id))];
  const widths = Array.isArray(wide) ? wide : [];
  const [dragged, setDragged] = useState(null);
  const change = (source, target) => { setOrder(moveWidget(order, source, target)); setDragged(null); };
  return <><div className="c-board-help"><span>{L("Bố cục dashboard")}</span><button className="c-button" onClick={() => { setOrder(keys); setWide([]); setHeights({}); }}>{L("Đặt lại bố cục")}</button></div><div className="c-widget-board">{order.map((id, index) => {
    const widget = widgets.find(item => item.id === id);
    return <div key={id} data-widget-id={id} style={Number.isFinite(heights?.[id]) ? { height: `${heights[id]}px` } : undefined} className={`c-dashboard-widget ${widths.includes(id) ? 'wide' : ''} ${dragged === id ? 'dragging' : ''}`}
      onPointerUp={event => { const height = parseFloat(event.currentTarget.style.height); if (Number.isFinite(height) && height !== heights?.[id]) setHeights(previous => ({ ...previous, [id]: Math.max(230, Math.min(1800, height)) })); }}
      onDragOver={event => { if (dragged) event.preventDefault(); }} onDrop={event => { event.preventDefault(); const source = event.dataTransfer.getData('text/plain'); if (keys.includes(source)) change(source, id); }}>
      <div className="c-widget-handle"><button type="button" className="c-drag-handle" draggable onDragStart={event => { setDragged(id); event.dataTransfer.setData('text/plain', id); event.dataTransfer.effectAllowed = 'move'; }} onDragEnd={() => setDragged(null)} aria-label={B(`Kéo đổi vị trí: ${widget.label}`, `Drag to move: ${widget.label}`)} title={L("Kéo để đổi vị trí")}>⠿ <span>{widget.label}</span></button><div><button type="button" aria-label={B(`Chuyển ${widget.label} lên`, `Move ${widget.label} up`)} disabled={index === 0} onClick={() => setOrder(shiftWidget(order,id,-1))}>↑</button><button type="button" aria-label={B(`Chuyển ${widget.label} xuống`, `Move ${widget.label} down`)} disabled={index === order.length - 1} onClick={() => setOrder(shiftWidget(order,id,1))}>↓</button><button type="button" aria-pressed={widths.includes(id)} onClick={() => setWide(widths.includes(id) ? widths.filter(key => key !== id) : [...widths, id])}>{widths.includes(id) ? L('Thu gọn') : L('Mở rộng')}</button></div></div>
      <div className="c-widget-content">{widget.content}</div>
    </div>;
  })}</div></>;
}
