export class ApiError extends Error {
  constructor(message, status) { super(message); this.status = status; }
}

export async function api(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {
      credentials: 'same-origin',
      ...options,
      signal: options.signal || AbortSignal.timeout(20000),
      headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...options.headers },
    });
  } catch (problem) {
    if (problem.name === 'AbortError' && options.signal) throw problem;
    throw new ApiError(problem.name === 'TimeoutError' ? 'Runtime chưa phản hồi trong 20 giây.' : 'Không thể kết nối runtime. Dữ liệu đang hiển thị có thể đã cũ.', 0);
  }
  let body;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) body = await response.json();
  else body = await response.text();
  if (!response.ok) {
    if (response.status === 401) window.dispatchEvent(new Event('soc-session-expired'));
    const detail = body && typeof body === 'object' ? (body.detail || body.message || body.error) : body;
    throw new ApiError(typeof detail === 'string' ? detail : `Yêu cầu không thành công (${response.status})`, response.status);
  }
  return body;
}

export const post = (path, body = {}) => api(path, { method: 'POST', body: JSON.stringify(body) });
export const items = (value) => Array.isArray(value) ? value : (value?.items || []);
