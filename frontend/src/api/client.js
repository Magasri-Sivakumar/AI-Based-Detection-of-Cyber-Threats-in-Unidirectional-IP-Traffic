const TOKEN_KEY = 'cyber_threats_jwt';
const USER_KEY = 'cyber_threats_user';

export function getStoredToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function getStoredUser() {
  try {
    const raw = localStorage.getItem(USER_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function storeAuth(token, user) {
  localStorage.setItem(TOKEN_KEY, token);
  localStorage.setItem(USER_KEY, JSON.stringify(user));
}

export function clearAuth() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

let onUnauthorized = null;
export function setUnauthorizedHandler(fn) {
  onUnauthorized = fn;
}

export async function apiRequest(path, options = {}) {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(path, { ...options, headers });

  if (res.status === 401 && path !== '/api/auth/login' && path !== '/api/auth/register') {
    clearAuth();
    if (onUnauthorized) onUnauthorized();
    throw new Error('Session expired. Please log in again.');
  }

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody.details && typeof errBody.details === 'object') {
        const firstDetail = Object.values(errBody.details).join(', ');
        message = `${errBody.message || 'Validation error'}: ${firstDetail}`;
      } else if (errBody.message) {
        message = errBody.message;
      } else if (errBody.error) {
        message = errBody.error;
      }
    } catch {
      // ignore json parse failure
    }
    throw new Error(message);
  }

  if (options.responseType === 'blob') {
    return res.blob();
  }
  if (res.status === 204) {
    return null;
  }
  return res.json();
}

export async function downloadFile(path, filename) {
  const blob = await apiRequest(path, { responseType: 'blob' });
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.URL.revokeObjectURL(url);
}
