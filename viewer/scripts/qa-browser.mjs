/** Local browser acceptance checks. Reuses the workspace-owned Chrome CDP instance.
 * No business mutations: only authentication, navigation, read/export and network emulation.
 * The protocol fixture verifies plumbing and observability, not model quality.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const base = 'http://127.0.0.1:8000';
const cdpBase = 'http://127.0.0.1:9223';
const screenshots = path.join(root, '.cache', 'qa-screenshots');
const downloads = path.join(root, '.cache', 'browser-downloads');
const proofPath = path.join(root, '.cache', 'browser-qa-result.json');
const wait = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
const checks = [];
const runtimeExceptions = [];
let browser;

function check(name, passed, details = {}) {
  checks.push({ name, passed: Boolean(passed), ...details });
}

class CDP {
  constructor(url) {
    this.socket = new WebSocket(url); this.nextId = 0; this.pending = new Map();
    this.socket.addEventListener('message', event => {
      const packet = JSON.parse(String(event.data));
      if (packet.id && this.pending.has(packet.id)) {
        const pending = this.pending.get(packet.id); this.pending.delete(packet.id); clearTimeout(pending.timer);
        if (packet.error) pending.reject(new Error(`CDP command failed (${packet.error.code})`));
        else pending.resolve(packet.result);
      }
      if (packet.method === 'Runtime.exceptionThrown') runtimeExceptions.push({ kind: 'uncaught_browser_exception' });
    });
  }
  async ready() {
    if (this.socket.readyState === WebSocket.OPEN) return;
    await new Promise((resolve, reject) => {
      this.socket.addEventListener('open', resolve, { once: true });
      this.socket.addEventListener('error', () => reject(new Error('Cannot connect local Chrome CDP')), { once: true });
    });
  }
  send(method, params = {}) {
    const id = ++this.nextId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`CDP timeout: ${method}`)); }, 20000);
      this.pending.set(id, { resolve, reject, timer });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }
  async evaluate(expression) {
    const result = await this.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (result.exceptionDetails) throw new Error('Browser evaluation failed');
    return result.result?.value;
  }
  close() { this.socket.close(); }
}

async function until(expression, milliseconds = 12000) {
  const deadline = Date.now() + milliseconds;
  while (Date.now() < deadline) {
    if (await browser.evaluate(expression)) return true;
    await wait(75);
  }
  return false;
}

async function clickText(selector, text) {
  const found = await browser.evaluate(`(() => { const node = [...document.querySelectorAll(${JSON.stringify(selector)})].find(item => item.textContent.includes(${JSON.stringify(text)})); if (!node) return false; node.click(); return true; })()`);
  if (!found) throw new Error(`Expected control missing: ${selector}`);
}

async function page(id, title) {
  await clickText('.c-navigation nav button', title);
  return until(`document.querySelector('.c-top h1')?.textContent === ${JSON.stringify(title)} && location.hash === ${JSON.stringify(`#${id}`)}`);
}

async function screenshot(name) {
  const result = await browser.send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false });
  await fs.writeFile(path.join(screenshots, name), Buffer.from(result.data, 'base64'));
}

async function chooseSelect(selector, value) {
  return browser.evaluate(`(() => { const node = document.querySelector(${JSON.stringify(selector)}); if (!node) return false; node.value = ${JSON.stringify(value)}; node.dispatchEvent(new Event('change', {bubbles:true})); return true; })()`);
}

async function graphViewport() {
  return browser.evaluate(`(() => {
    const canvas = document.querySelector('.graph-canvas .react-flow')?.getBoundingClientRect();
    const nodes = [...document.querySelectorAll('.graph-canvas .react-flow__node')].map(node => node.getBoundingClientRect());
    if (!canvas || !nodes.length) return null;
    const left = Math.min(...nodes.map(node => node.left)); const right = Math.max(...nodes.map(node => node.right));
    const top = Math.min(...nodes.map(node => node.top)); const bottom = Math.max(...nodes.map(node => node.bottom));
    return { centered: Math.abs((left + right) / 2 - (canvas.left + canvas.right) / 2) < canvas.width * .08
      && Math.abs((top + bottom) / 2 - (canvas.top + canvas.bottom) / 2) < canvas.height * .08,
      visible: left >= canvas.left - 2 && right <= canvas.right + 2 && top >= canvas.top - 2 && bottom <= canvas.bottom + 2,
      occupancy: Math.max((right - left) / canvas.width, (bottom - top) / canvas.height),
      transform: document.querySelector('.graph-canvas .react-flow__viewport')?.style.transform };
  })()`);
}

async function downloaded(extension, runId, after) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const names = await fs.readdir(downloads);
    for (const name of names.filter(name => name.startsWith(`soc-${runId}`) && name.endsWith(extension))) {
      const filename = path.join(downloads, name);
      const stat = await fs.stat(filename);
      if (stat.mtimeMs >= after - 1000 && stat.size > 0) return { filename, bytes: stat.size };
    }
    await wait(75);
  }
  return null;
}

let secret = '';
try {
  await fs.mkdir(screenshots, { recursive: true }); await fs.mkdir(downloads, { recursive: true });
  const env = await fs.readFile(path.join(root, '.env'), 'utf8');
  const entry = env.split(/\r?\n/).find(line => /^\s*SOC_RUNTIME_API_KEY\s*=/.test(line));
  if (!entry) throw new Error('Runtime login key is not configured');
  secret = entry.slice(entry.indexOf('=') + 1).trim().replace(/^(['"])(.*)\1$/, '$2');
  const fixtures = JSON.parse(await fs.readFile(path.join(root, '.cache', 'browser-fixture-runs.json'), 'utf8'));
  const selected = fixtures.find(item => item.scenario === 'malicious') || fixtures[0];
  const targets = await (await fetch(`${cdpBase}/json/list`)).json();
  const target = targets.find(target => target.type === 'page' && target.url.startsWith(base)) || targets.find(target => target.type === 'page');
  if (!target?.webSocketDebuggerUrl) throw new Error('No workspace Chrome page is available');
  browser = new CDP(target.webSocketDebuggerUrl); await browser.ready();
  await browser.send('Page.enable'); await browser.send('Runtime.enable'); await browser.send('Network.enable');
  await browser.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads });
  await browser.send('Emulation.setDeviceMetricsOverride', { width: 1600, height: 1050, deviceScaleFactor: 1, mobile: false });
  await browser.send('Page.navigate', { url: base });
  if (!await until(`document.readyState === 'complete' && !!document.querySelector('#root')`)) throw new Error('Local dashboard did not load');
  const loginStatus = await browser.evaluate(`(async () => { const response = await fetch('/api/session', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({api_key:${JSON.stringify(secret)}})}); return response.status; })()`);
  check('authenticated_local_session', loginStatus === 200, { status: loginStatus });
  await browser.send('Page.reload', { ignoreCache: true });
  if (!await until(`!!document.querySelector('.soc-console')`)) throw new Error('Authenticated dashboard did not load');
  check('no_browser_local_storage_key', await browser.evaluate(`localStorage.length === 0`));
  const cookies = await browser.send('Network.getCookies', { urls: [base] });
  check('session_cookie_http_only', cookies.cookies.some(cookie => cookie.httpOnly && /soc/i.test(cookie.name)));

  const navigation = [
    ['overview', 'Tổng quan', '.c-stats'], ['cases', 'Quản lý case', '.c-filters'],
    ['alerts', 'Alert & phân tích', '.c-filters'], ['execution', 'Execution graph', '.graph-canvas'],
    ['responses', 'Phản ứng & phê duyệt', '.c-callout'], ['integrations', 'Nguồn dữ liệu & tool', '.integration-queue'],
    ['audit', 'Nhật ký kiểm toán', '.c-table-wrap'], ['system', 'Vận hành hệ thống', '.c-system-values'],
    ['accounts', 'Tài khoản & quyền', '.c-identity'],
  ];
  for (const [id, title, selector] of navigation) {
    const navigated = await page(id, title);
    const rendered = await until(`!!document.querySelector(${JSON.stringify(selector)})`, 8000);
    const fatal = await browser.evaluate(`!!document.querySelector('.fatal')`);
    check(`navigation_${id}`, navigated && rendered && !fatal);
  }

  await page('execution', 'Execution graph');
  if (!await until(`!![...document.querySelectorAll('.run-card')].find(node => node.textContent.includes(${JSON.stringify(selected.run_id)}))`)) throw new Error('Fixture run was not listed');
  await browser.evaluate(`document.querySelectorAll('.run-card').forEach(node => {if(node.textContent.includes(${JSON.stringify(selected.run_id)})) node.click();})`);
  await until(`document.querySelector('.flow-identifiers')?.textContent.includes(${JSON.stringify(selected.run_id)}) && document.querySelectorAll('.react-flow__node').length > 5`);
  await until(`document.querySelector('.execution-summary')?.textContent.includes('6')`);
  await until(`Array.from(document.querySelectorAll('.react-flow__node')).filter(node => node.dataset.id?.startsWith('tool_') && !node.querySelector('.node-idle')).length >= 5`);
  const summary = await browser.evaluate(`document.querySelector('.execution-summary')?.textContent || ''`);
  check('execution_summary_actual_calls', summary.includes('6') && summary.includes('5'));
  const toolNodes = await browser.evaluate(`Array.from(document.querySelectorAll('.react-flow__node')).filter(node => node.dataset.id?.startsWith('tool_')).map(node => ({id:node.dataset.id,executed:!node.querySelector('.node-idle')}))`);
  check('agent_graph_explicit_tool_nodes', toolNodes.length >= 8 && toolNodes.filter(node => node.executed).length >= 5, { catalog_nodes: toolNodes.length, executed_nodes: toolNodes.filter(node => node.executed).length });
  const executedTool = toolNodes.find(node => node.executed);
  if (executedTool) await browser.evaluate(`document.querySelector('[data-id="${executedTool.id}"]').dispatchEvent(new MouseEvent('click',{bubbles:true}))`);
  check('tool_node_inspector', await until(`document.querySelector('.inspector')?.textContent.includes('Observation đã lưu')`));
  await wait(150);
  const designView = await graphViewport();
  check('agent_design_initial_view_fits_and_centers', designView?.centered && designView.visible && designView.occupancy > .6, designView || {});
  const planInMainRow = await browser.evaluate(`(() => { const plan=document.querySelector('[data-id="plan"]')?.getBoundingClientRect(); const context=document.querySelector('[data-id="context"]')?.getBoundingClientRect(); const decide=document.querySelector('[data-id="decide"]')?.getBoundingClientRect(); return !!plan && !!context && !!decide && Math.abs(plan.top-context.top)<2 && plan.left>context.left && plan.left<decide.left; })()`);
  check('planning_node_on_main_investigation_path', planInMainRow);
  await browser.evaluate(`document.querySelector('.react-flow__controls-zoomin')?.click()`);
  await wait(250);
  const analystView = await graphViewport();
  await wait(5300);
  const afterRefresh = await graphViewport();
  check('saved_analyst_zoom_survives_poll_refresh', !!analystView && analystView.transform === afterRefresh?.transform);
  await screenshot('desktop-execution.png');

  await clickText('.segmented button', 'Từng lần thực thi');
  await until(`document.querySelectorAll('.react-flow__node').length >= 15`);
  const invocations = await browser.evaluate(`Array.from(document.querySelectorAll('.react-flow__node')).map(node => node.dataset.id)`);
  check('actual_invocations_expanded', invocations.length >= 15 && !invocations.includes('decide'), { invocation_nodes: invocations.length });
  await chooseSelect('select[aria-label="Lọc node trên graph"]', 'issues');
  check('issues_filter_no_fabricated_nodes', await until(`document.querySelectorAll('.react-flow__node').length === 0 && document.querySelector('.graph-canvas')?.textContent.includes('Không có node lỗi')`));
  await chooseSelect('select[aria-label="Lọc node trên graph"]', 'all');
  await until(`document.querySelectorAll('.react-flow__node').length >= 15`);
  await browser.evaluate(`(() => { const input=document.querySelector('input[aria-label="Vị trí phát lại trace"]'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(input,'0'); input.dispatchEvent(new Event('input',{bubbles:true})); input.dispatchEvent(new Event('change',{bubbles:true})); })()`);
  check('replay_zero_has_no_future_steps', await until(`document.querySelectorAll('.react-flow__node').length === 0`));
  await clickText('.replay-controls button', 'Mới nhất');
  check('replay_latest_restores_saved_steps', await until(`document.querySelectorAll('.react-flow__node').length >= 15`));
  await clickText('.flow-actions button', 'Phóng lớn');
  check('graph_fullscreen', await until(`!!document.querySelector('.graph-maximized')`));
  await wait(200);
  const fullscreenView = await graphViewport();
  check('fullscreen_view_refits_and_centers_actual_trace', fullscreenView?.centered && fullscreenView.visible && fullscreenView.occupancy > .6, fullscreenView || {});
  await screenshot('execution-fullscreen.png');
  await browser.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape' });
  await browser.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape' });
  check('graph_fullscreen_escape', await until(`!document.querySelector('.graph-maximized')`));

  await clickText('.detail-tabs button', 'Dòng thời gian');
  let started = Date.now(); await clickText('.trace-tools button', 'Xuất trace JSON');
  const jsonDownload = await downloaded('.json', selected.run_id, started);
  if (jsonDownload) {
    const body = await fs.readFile(jsonDownload.filename, 'utf8');
    let parsed; try { parsed = JSON.parse(body); } catch {}
    check('export_trace_json_real_download', Boolean(parsed) && !body.includes(secret), { bytes: jsonDownload.bytes });
  } else check('export_trace_json_real_download', false);
  await clickText('.detail-tabs button', 'Báo cáo');
  await until(`!!document.querySelector('.markdown-report')`);
  started = Date.now(); await clickText('.report-meta button', 'Tải báo cáo Markdown');
  const markdownDownload = await downloaded('.md', selected.run_id, started);
  if (markdownDownload) {
    const body = await fs.readFile(markdownDownload.filename, 'utf8');
    check('export_report_markdown_real_download', body.length > 100 && !body.includes(secret), { bytes: markdownDownload.bytes });
  } else check('export_report_markdown_real_download', false);

  await page('integrations', 'Nguồn dữ liệu & tool');
  await until(`document.querySelector('.integration-stats')?.textContent.includes('0') || document.querySelector('.integration-queue .c-table-wrap')`);
  const integrationData = await browser.evaluate(`({stats:document.querySelectorAll('.integration-stats button').length,queue:!!document.querySelector('.integration-queue'),disclosure:document.querySelector('.integration-queue')?.textContent.includes('biên nhận riêng')})`);
  check('integration_queue_and_delivery_distinction', integrationData.stats === 4 && integrationData.queue && integrationData.disclosure);

  await page('execution', 'Execution graph');
  await until(`document.querySelectorAll('.react-flow__node').length > 5`);
  await browser.send('Network.emulateNetworkConditions', { offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0 });
  const offlineWarning = await until(`!!document.querySelector('.error-banner') || document.querySelector('.runtime-connection')?.classList.contains('offline')`, 10000);
  const preserved = await browser.evaluate(`document.querySelectorAll('.react-flow__node').length > 5 && !document.querySelector('.fatal')`);
  check('offline_keeps_persisted_graph_and_warns', offlineWarning && preserved);
  await browser.send('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
  const recovered = await until(`document.querySelector('.runtime-connection')?.classList.contains('online') && !document.querySelector('.error-banner')`, 18000);
  check('online_recovery_clears_stale_connection_warning', recovered);
  if (!recovered) await screenshot('recovery-warning.png');

  await browser.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await page('overview', 'Tổng quan'); await wait(250);
  let widths = await browser.evaluate(`({viewport:innerWidth,document:document.documentElement.scrollWidth,body:document.body.scrollWidth})`);
  check('mobile_overview_has_no_page_overflow', widths.viewport <= 391 && widths.document <= 391 && widths.body <= 391, widths);
  await screenshot('mobile-overview.png');
  await page('execution', 'Execution graph'); await until(`document.querySelectorAll('.react-flow__node').length > 5`); await wait(250);
  widths = await browser.evaluate(`({viewport:innerWidth,document:document.documentElement.scrollWidth,body:document.body.scrollWidth})`);
  check('mobile_execution_has_no_page_overflow', widths.viewport <= 391 && widths.document <= 391 && widths.body <= 391, widths);
  await screenshot('mobile-execution.png');
  await browser.evaluate(`document.querySelector('.graph-canvas')?.scrollIntoView({block:'center'})`);
  await screenshot('mobile-execution-graph.png');
  check('no_uncaught_browser_exceptions', runtimeExceptions.length === 0, { count: runtimeExceptions.length });
} catch (problem) {
  check('acceptance_run_completed', false, { error: problem.message.includes(secret) && secret ? 'Sanitized browser QA error' : problem.message });
} finally {
  if (browser) {
    try { await browser.send('Network.emulateNetworkConditions', { offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1 }); } catch {}
    browser.close();
  }
  const result = { generated_at: new Date().toISOString(), scope: 'local_dashboard_browser_acceptance',
    model_fixture: 'scripted-protocol-fixture; validates HTTP/tool/trace plumbing, not AI quality',
    total: checks.length, passed: checks.filter(item => item.passed).length, failed: checks.filter(item => !item.passed).length, checks };
  await fs.writeFile(proofPath, `${JSON.stringify(result, null, 2)}\n`);
  console.log(JSON.stringify({ proof: path.relative(root, proofPath), total: result.total, passed: result.passed, failed: result.failed,
    failures: result.checks.filter(item => !item.passed) }, null, 2));
  process.exitCode = result.failed ? 1 : 0;
}
