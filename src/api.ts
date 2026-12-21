import type { PeerServer } from './types.ts';

const AUTH_TOKEN_STORAGE_KEY = 'samba_console_auth_token';

function readStoredToken(): string | null {
  try {
    return typeof window !== 'undefined' ? window.sessionStorage.getItem(AUTH_TOKEN_STORAGE_KEY) : null;
  } catch {
    return null;
  }
}

function writeStoredToken(token: string | null): void {
  try {
    if (typeof window === 'undefined') return;
    if (token) {
      window.sessionStorage.setItem(AUTH_TOKEN_STORAGE_KEY, token);
    } else {
      window.sessionStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
}

let memoryToken: string | null = readStoredToken();
let activePeer: PeerServer | null = null;
let onUnauthorizedHandler: (() => void) | null = null;
let onPeerAuthRequiredHandler: ((prompt: { peerId: string; peerName: string; error: string }) => void) | null = null;

export function setAuthToken(token: string | null): void {
  memoryToken = token;
  writeStoredToken(token);
}

export function getAuthToken(): string | null {
  return memoryToken;
}

export function setActivePeer(peer: PeerServer | null): void {
  activePeer = peer;
}

export function getActivePeer(): PeerServer | null {
  return activePeer;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  onUnauthorizedHandler = handler;
}

export function setPeerAuthRequiredHandler(
  handler: ((prompt: { peerId: string; peerName: string; error: string }) => void) | null
): void {
  onPeerAuthRequiredHandler = handler;
}

export class ApiError extends Error {
  status: number;
  needsPeerAuth?: boolean;
  constructor(message: string, status: number, needsPeerAuth?: boolean) {
    super(message);
    this.status = status;
    this.needsPeerAuth = needsPeerAuth;
  }
}

function shouldStayLocal(url: string): boolean {
  return (
    url.startsWith('/api/auth/') ||
    url.startsWith('/api/peers') ||
    url.startsWith('/api/fleet/') ||
    url.startsWith('/api/nextcloud') ||
    url.startsWith('/api/system/updates/') ||
    url.startsWith('/api/settings/network') ||
    (url.startsWith('/api/system/status') && !activePeer)
  );
}

export async function apiFetchForPeer<T>(
  peerId: string | null | undefined,
  url: string,
  options: RequestInit = {}
): Promise<T> {
  const isRemote = Boolean(peerId && peerId !== 'local' && url.startsWith('/api/'));
  const effectiveUrl = isRemote
    ? `/api/peers/${encodeURIComponent(peerId!)}/proxy/${url.slice('/api/'.length)}`
    : url;

  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (memoryToken) {
    headers.set('Authorization', `Bearer ${memoryToken}`);
  }
  const response = await fetch(effectiveUrl, { cache: 'no-store', ...options, headers });
  const contentType = response.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await response.json() : null;

  if (response.status === 401 && data && data.needsPeerAuth && data.peerId) {
    throw new ApiError(String(data.error || 'Peer authentication required.'), 401, true);
  }

  if (
    response.status === 401 &&
    memoryToken &&
    !url.includes('/api/auth/login') &&
    !url.includes('/api/auth/change-password')
  ) {
    memoryToken = null;
    writeStoredToken(null);
    if (onUnauthorizedHandler) onUnauthorizedHandler();
  }
  if (!response.ok) {
    const message = (data && typeof data.error === 'string' && data.error) || `Request failed (${response.status})`;
    throw new ApiError(message, response.status);
  }
  return data as T;
}

export async function apiFetch<T>(url: string, options: RequestInit = {}): Promise<T> {
  const effectiveUrl =
    activePeer && url.startsWith('/api/') && !shouldStayLocal(url)
      ? `/api/peers/${encodeURIComponent(activePeer.id)}/proxy/${url.slice('/api/'.length)}`
      : url;

  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (memoryToken) {
    headers.set('Authorization', `Bearer ${memoryToken}`);
  }
  const response = await fetch(effectiveUrl, { cache: 'no-store', ...options, headers });
  const contentType = response.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await response.json() : null;

  if (response.status === 401 && data && data.needsPeerAuth && data.peerId) {
    if (onPeerAuthRequiredHandler) {
      onPeerAuthRequiredHandler({
        peerId: String(data.peerId),
        peerName: String(data.peerName || activePeer?.name || 'Peer Server'),
        error: String(data.error || 'Authentication required on peer server.'),
      });
    }
    throw new ApiError(String(data.error || 'Peer authentication required.'), 401, true);
  }

  if (response.status === 401 && memoryToken && !url.includes('/api/auth/login') && !url.includes('/api/auth/change-password')) {
    memoryToken = null;
    writeStoredToken(null);
    if (onUnauthorizedHandler) onUnauthorizedHandler();
  }
  if (!response.ok) {
    const message = (data && typeof data.error === 'string' && data.error) || `Request failed (${response.status})`;
    throw new ApiError(message, response.status);
  }
  return data as T;
}

export async function apiFetchNdjsonStream<T>(
  url: string,
  options: RequestInit = {},
  onEvent: (event: T) => void
): Promise<void> {
  const effectiveUrl =
    activePeer && url.startsWith('/api/') && !shouldStayLocal(url)
      ? `/api/peers/${encodeURIComponent(activePeer.id)}/proxy/${url.slice('/api/'.length)}`
      : url;

  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  headers.set('Accept', 'application/x-ndjson');
  if (memoryToken) {
    headers.set('Authorization', `Bearer ${memoryToken}`);
  }

  const response = await fetch(effectiveUrl, { cache: 'no-store', ...options, headers });
  const contentType = response.headers.get('content-type') || '';

  if (!response.ok) {
    const errData = contentType.includes('application/json') ? await response.json().catch(() => null) : null;
    if (
      response.status === 401 &&
      memoryToken &&
      !url.includes('/api/auth/login') &&
      !url.includes('/api/auth/change-password')
    ) {
      memoryToken = null;
      writeStoredToken(null);
      if (onUnauthorizedHandler) onUnauthorizedHandler();
    }
    const message =
      (errData && typeof errData.error === 'string' && errData.error) ||
      `Request failed (${response.status})`;
    throw new ApiError(message, response.status);
  }

  if (!response.body) {
    const text = await response.text();
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      onEvent(JSON.parse(trimmed) as T);
    }
    return;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let newlineIdx = buffer.indexOf('\n');
    while (newlineIdx >= 0) {
      const line = buffer.slice(0, newlineIdx).trim();
      buffer = buffer.slice(newlineIdx + 1);
      if (line) {
        onEvent(JSON.parse(line) as T);
      }
      newlineIdx = buffer.indexOf('\n');
    }
  }

  const tail = (buffer + decoder.decode()).trim();
  if (tail) {
    onEvent(JSON.parse(tail) as T);
  }
}

export function formatRoleLabel(role: string): string {
  if (role === 'ad_dc') return 'AD Domain Controller';
  if (role === 'member') return 'AD Member Server';
  return 'Standalone Server';
}

export function formatRelativeTime(iso: string | null): string {
  if (!iso) return 'Never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
  if (diffSec < 60) return `${Math.max(1, diffSec)}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

export function formatDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatBytes(bytes: number | null): string {
  if (bytes === null || bytes === undefined) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatOuPath(dn: string | null | undefined): string {
  if (!dn || !dn.trim()) return '—';
  // Split DN on unescaped commas
  const parts: string[] = [];
  let current = '';
  for (let i = 0; i < dn.length; i += 1) {
    const ch = dn[i];
    if (ch === '\\' && i + 1 < dn.length) {
      current += dn[i + 1];
      i += 1;
      continue;
    }
    if (ch === ',') {
      if (current.trim()) parts.push(current.trim());
      current = '';
      continue;
    }
    current += ch;
  }
  if (current.trim()) parts.push(current.trim());

  const nonDc = parts.filter((p) => !/^dc=/i.test(p));
  if (nonDc.length === 0) return 'Domain Root';

  const labels = nonDc.map((p) => p.replace(/^(ou|cn)=/i, '').trim()).filter(Boolean);
  if (labels.length === 0) return 'Domain Root';
  return labels.reverse().join(' / ');
}

