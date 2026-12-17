const PAGES = new Set(['overview', 'alerts', 'cases', 'reports', 'execution', 'assistant', 'responses', 'settings', 'integrations', 'system', 'audit', 'accounts']);
const FIELDS = ['caseId', 'runId', 'reportId', 'q', 'status', 'priority', 'review', 'period', 'sort', 'offset', 'view', 'readyReview', 'owner', 'tab', 'host', 'ai', 'aiCaseId', 'aiRunId', 'aiHost'];

export function readWorkspaceRoute(hash = '') {
  const [requested, query = ''] = hash.replace(/^#\/?/, '').split('?');
  const page = PAGES.has(requested) ? requested : 'overview';
  const params = new URLSearchParams(query);
  const selection = {};
  for (const name of FIELDS) {
    const value = params.get(name);
    if (value != null && value !== '') selection[name] = value.slice(0, name === 'q' ? 200 : 256);
  }
  if (selection.offset != null) selection.offset = String(Math.max(0, Math.min(1000000, Math.trunc(Number(selection.offset) || 0))));
  return { page, selection };
}

export function workspaceHash(page, selection = {}) {
  const params = new URLSearchParams();
  for (const name of FIELDS) {
    const value = selection[name];
    if (value !== undefined && value !== null && value !== '' && value !== false) params.set(name, String(value));
  }
  return `#${PAGES.has(page) ? page : 'overview'}${params.size ? `?${params}` : ''}`;
}
