import { L, B } from './i18n.js';
import { useState } from 'react';
import { technicalKind } from './technicalFields.js';
import { EntityChip, ProcessPair, TerminalBlock } from './TechnicalValue.jsx';
import { decodeDisplayValue, displayScalar, humanLabel } from './analystPresentation.js';

function Value({ value, fieldKey = '', depth = 0, compact = false }) {
  const [expanded, setExpanded] = useState(false);
  const decoded = decodeDisplayValue(value);
  if (decoded === null || decoded === undefined || decoded === '') return <span className="analyst-muted">{L("Chưa có thông tin")}</span>;
  if (typeof decoded !== 'object') {
    const text = displayScalar(decoded);
    const incomplete = typeof decoded === 'string' && /^\s*[\[{]\s*["{\[]/.test(decoded);
    if (incomplete) return <span className="analyst-muted">{L("Trích đoạn nguồn chưa đầy đủ. Các trường đã chuẩn hóa được hiển thị trong phần sự kiện và bằng chứng.")}</span>;
    const kind=technicalKind(fieldKey,decoded);
    if(kind==='command')return <TerminalBlock value={decoded}/>;
    if(kind)return <EntityChip kind={kind} value={decoded}/>;
    return <span className={text.length > 100 || /\\|\.exe\b|https?:/i.test(text) ? 'analyst-literal' : ''}>{text}</span>;
  }
  if (depth > 7) return <span className="analyst-muted">{L("Nhóm dữ liệu lồng sâu; xem các trường sự kiện đã chuẩn hóa.")}</span>;
  if (Array.isArray(decoded)) {
    if (!decoded.length) return <span className="analyst-muted">{L("Chưa có bản ghi")}</span>;
    const count = expanded ? decoded.length : compact ? 4 : 8;
    return <div className="analyst-list"><ul>{decoded.slice(0, count).map((item, index) => <li key={index}><Value value={item} fieldKey={fieldKey} depth={depth + 1} compact={compact}/></li>)}</ul>{decoded.length > count && <button type="button" className="analyst-expand" onClick={() => setExpanded(true)}>{B(`Hiện thêm ${decoded.length - count} mục`, `Show ${decoded.length - count} more`)}</button>}</div>;
  }
  const parent=decoded.parentImage||decoded.parent_image, image=decoded.image;
  const processPair=typeof parent==='string'&&typeof image==='string';
  const entries = Object.entries(decoded).filter(([key]) => !['model_output', 'last_model_output', 'report_markdown'].includes(key) && !(processPair&&['parentImage','parent_image','image'].includes(key)));
  if (!entries.length && !processPair) return <span className="analyst-muted">{L("Không có trường bổ sung")}</span>;
  const count = expanded ? entries.length : compact ? 6 : 14;
  return <div>{processPair&&<ProcessPair parent={parent} image={image}/>}<dl className={`analyst-fields ${compact ? 'compact' : ''}`}>{entries.slice(0, count).map(([key, item]) => <div key={key} className="analyst-field"><dt>{humanLabel(key)}</dt><dd><Value value={item} fieldKey={key==='value'&&typeof decoded.field==='string'?decoded.field:key} depth={depth + 1} compact={compact}/></dd></div>)}</dl>{entries.length > count && <button type="button" className="analyst-expand" onClick={() => setExpanded(true)}>{B(`Hiện thêm ${entries.length - count} trường`, `Show ${entries.length - count} more fields`)}</button>}</div>;
}

export default function AnalystFields({ value, compact = false }) {
  return <div className="analyst-data"><Value value={value} compact={compact}/></div>;
}
