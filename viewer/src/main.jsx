import React from 'react';
import { createRoot } from 'react-dom/client';
import '@xyflow/react/dist/style.css';
import './fonts.css';
import '@fontsource-variable/manrope';
import '@fontsource/fira-mono/400.css';
import '@fontsource/fira-mono/500.css';
import './styles.css';
import App from './Console.jsx';
import { B } from './i18n.js';
import './theme.css';
import './ui-refinement.css';
import './app-shell.css';
import './analyst-ui.css';

class AppBoundary extends React.Component {
  state = { error: null };
  static getDerivedStateFromError(error) { return { error }; }
  render() {
    if (this.state.error) return <main className="fatal"><h1>{B('Không thể hiển thị giao diện', 'The console could not be displayed')}</h1><p>{B('Tải lại trang để kết nối lại với dữ liệu đã lưu.', 'Reload the page to reconnect to the saved data.')}</p><button onClick={() => location.reload()}>{B('Tải lại', 'Reload')}</button></main>;
    return this.props.children;
  }
}

createRoot(document.getElementById('root')).render(<AppBoundary><App /></AppBoundary>);
