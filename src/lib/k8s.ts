// /k8s: Kubernetes explorer (read-only unless the bridge runs with --write). The browser talks to the local bridge
// (public/k8s/k8s-bridge.py → kubectl proxy) on http://127.0.0.1, never to duvoux.net.

export interface Bridge { base: string; token: string }
export interface BridgeContext { id: string; name: string; cluster: string; namespace: string; file: string }
export interface BridgeInfo {
  version: string; context: string; contextId?: string; contexts?: BridgeContext[];
  secrets: boolean; exec?: boolean; write: boolean; /** --all: --write and --exec at once */ all?: boolean; flows?: string;
}

export interface Res {
  group: string; version: string; resource: string; kind: string;
  singular: string; short: string[]; namespaced: boolean;
}

export interface Column { name: string; type: string; format: string; priority: number }
export interface Meta {
  name: string; namespace?: string; uid: string; creationTimestamp?: string;
  labels?: Record<string, string>; resourceVersion?: string;
}
export interface Row { cells: unknown[]; object: { metadata: Meta } }
export interface Table { kind: 'Table'; columnDefinitions: Column[]; rows: Row[]; metadata: { resourceVersion?: string; continue?: string } }

export class K8sError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

const TABLE = 'application/json;as=Table;v=v1;g=meta.k8s.io,application/json';
const DISCOVERY = 'application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,application/json';

// ── Bridge connection (token kept in sessionStorage, never in the URL once read) ──

const KEY = 'k8s-bridge';

export function loadBridge(): Bridge | null {
  const h = new URLSearchParams(location.hash.slice(1));
  if (h.has('demo')) return { base: DEMO_BASE, token: 'demo' };
  if (h.get('bridge') && h.get('token')) {
    const b = { base: `http://${h.get('bridge')}`, token: h.get('token')! };
    sessionStorage.setItem(KEY, JSON.stringify(b));
    // Drop the token from the address bar, keep the view state (also in the fragment: never sent to a server)
    h.delete('bridge'); h.delete('token');
    // Old links carried the view in the query string: move it to the fragment
    for (const [k, v] of new URLSearchParams(location.search)) if (!h.has(k)) h.set(k, v);
    history.replaceState(null, '', location.pathname + (h.toString() ? `#${h}` : ''));
    return b;
  }
  try { return JSON.parse(sessionStorage.getItem(KEY) || 'null'); } catch { return null; }
}

export function saveBridge(b: Bridge | null) {
  if (b) sessionStorage.setItem(KEY, JSON.stringify(b)); else sessionStorage.removeItem(KEY);
}

// Demo mode (#demo): base "demo:" = a fictitious cluster simulated in the page (k8sDemo.ts, loaded on first use)
export const DEMO_BASE = 'demo:';
export const isDemo = (b: Bridge | null | undefined) => b?.base === DEMO_BASE;
let demo: typeof import('./k8sDemo') | null = null;
async function call(b: Bridge, path: string, init: { method?: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }): Promise<Response> {
  if (!isDemo(b)) return fetch(b.base + path, { ...init, cache: 'no-store' });
  demo ??= await import('./k8sDemo');
  return demo.demoFetch(path, init);
}

export async function get(b: Bridge, path: string, accept = 'application/json', signal?: AbortSignal): Promise<Response> {
  const r = await call(b, path, { headers: { Authorization: `Bearer ${b.token}`, Accept: accept }, signal });
  if (!r.ok) {
    let msg = `HTTP ${r.status}`;
    try { const s = await r.json(); if (s?.message) msg = s.message; } catch { /* not JSON */ }
    throw new K8sError(r.status, msg);
  }
  return r;
}

export const getJson = async <T>(b: Bridge, path: string, accept?: string, signal?: AbortSignal): Promise<T> =>
  (await get(b, path, accept, signal)).json();

/** Bridge --write: PUT / PATCH / DELETE on one object (POST: network policies only); returns the API server's JSON answer */
export async function send<T = any>(b: Bridge, method: 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string, body?: string, contentType?: string): Promise<T> {
  const headers: Record<string, string> = { Authorization: `Bearer ${b.token}`, Accept: 'application/json' };
  if (contentType) headers['Content-Type'] = contentType;
  const r = await call(b, path, { method, headers, body });
  let data: any = null;
  try { data = await r.json(); } catch { /* empty */ }
  if (!r.ok) throw new K8sError(r.status, data?.message ?? `HTTP ${r.status}`);
  return data as T;
}

export const bridgeInfo = (b: Bridge) => getJson<BridgeInfo>(b, '/bridge');
/** Move the bridge to another kubeconfig context (no restart) */
export const selectContext = (b: Bridge, id: string) => send(b, 'POST', '/context', JSON.stringify({ id }), 'application/json');

/** Shell in a pod (bridge started with --exec): bash if present, else sh. k8s channel protocol v4:
 *  binary frames, first byte = channel (0 stdin, 1 stdout, 2 stderr, 3 status, 4 resize). */
export function execSocket(b: Bridge, ns: string, pod: string, container: string): WebSocket {
  if (isDemo(b) && demo) return demo.demoSocket(ns, pod, container);
  const q = new URLSearchParams({ container, stdin: 'true', stdout: 'true', tty: 'true' });
  for (const c of ['sh', '-c', 'TERM=xterm-256color; export TERM; command -v bash >/dev/null 2>&1 && exec bash || exec sh']) q.append('command', c);
  const url = `${b.base.replace(/^http/, 'ws')}/api/v1/namespaces/${encodeURIComponent(ns)}/pods/${encodeURIComponent(pod)}/exec?${q}`;
  // browsers cannot set headers on a WebSocket: the bridge token goes as a sub-protocol
  const ws = new WebSocket(url, ['v4.channel.k8s.io', `bridge.token.${b.token}`]);
  ws.binaryType = 'arraybuffer';
  return ws;
}
export const serverVersion = (b: Bridge) => getJson<{ gitVersion: string; platform: string }>(b, '/version');

// ── Discovery: aggregated (Kubernetes ≥ 1.27), legacy per-group fallback ──

type AggResource = { resource: string; singularResource?: string; responseKind?: { kind: string }; scope: string; shortNames?: string[]; verbs: string[] };
type AggGroup = { metadata?: { name?: string }; versions: { version: string; resources: AggResource[] }[] };

const GROUP_ORDER = ['', 'apps', 'batch', 'networking.k8s.io', 'autoscaling', 'policy', 'rbac.authorization.k8s.io', 'storage.k8s.io'];

function rank(r: Res) {
  const i = GROUP_ORDER.indexOf(r.group);
  return (i < 0 ? GROUP_ORDER.length : i) * 1000;
}

export async function discover(b: Bridge): Promise<Res[]> {
  const out: Res[] = [];
  const add = (group: string, version: string, r: AggResource) => {
    if (r.resource.includes('/') || !r.verbs?.includes('list')) return;
    out.push({
      group, version, resource: r.resource, kind: r.responseKind?.kind ?? '',
      singular: r.singularResource || r.responseKind?.kind?.toLowerCase() || '',
      short: r.shortNames ?? [], namespaced: r.scope === 'Namespaced',
    });
  };
  const [core, apis] = await Promise.all([getJson<any>(b, '/api', DISCOVERY), getJson<any>(b, '/apis', DISCOVERY)]);
  if (core.kind === 'APIGroupDiscoveryList' && apis.kind === 'APIGroupDiscoveryList') {
    for (const list of [core, apis]) {
      for (const g of list.items as AggGroup[]) {
        const v = g.versions[0];
        if (v) for (const r of v.resources) add(g.metadata?.name ?? '', v.version, r);
      }
    }
  } else {
    const fetchList = async (group: string, gv: string) => {
      try {
        const l = await getJson<any>(b, group ? `/apis/${gv}` : `/api/${gv}`);
        for (const r of l.resources) add(group, gv.split('/').pop()!, { resource: r.name, singularResource: r.singularName, responseKind: { kind: r.kind }, scope: r.namespaced ? 'Namespaced' : 'Cluster', shortNames: r.shortNames, verbs: r.verbs });
      } catch { /* group unavailable (e.g. broken metrics API): skip */ }
    };
    await Promise.all([
      fetchList('', 'v1'),
      ...(apis.groups ?? []).map((g: any) => fetchList(g.name, g.preferredVersion.groupVersion)),
    ]);
  }
  return out.sort((a, b2) => rank(a) - rank(b2) || a.resource.localeCompare(b2.resource));
}

/** "po", "pods", "pod", "Pod", "deploy", "deployments.apps" → resource (core and common groups win) */
export function resolve(all: Res[], q: string): Res | undefined {
  const s = q.trim().toLowerCase();
  const [name, ...g] = s.split('.');
  const group = g.join('.');
  return all.find((r) => (!group || r.group === group) &&
    (r.resource === name || r.singular === name || r.kind.toLowerCase() === name || r.short.includes(name)));
}

export const resLabel = (r: Res) => (r.group ? `${r.resource}.${r.group}` : r.resource);

export function basePath(r: Res, ns: string) {
  const root = r.group ? `/apis/${r.group}/${r.version}` : `/api/${r.version}`;
  return r.namespaced && ns ? `${root}/namespaces/${encodeURIComponent(ns)}/${r.resource}` : `${root}/${r.resource}`;
}

export const objectPath = (r: Res, ns: string | undefined, name: string) =>
  `${basePath(r, r.namespaced ? ns ?? '' : '')}/${encodeURIComponent(name)}`;

// ── Tables: list then watch (server-side columns, same as kubectl get) ──

export interface Selectors { label?: string; field?: string }

function qs(p: Record<string, string | undefined>) {
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(p)) if (v) u.set(k, v);
  return u.toString();
}

export async function listTable(b: Bridge, r: Res, ns: string, sel: Selectors, signal?: AbortSignal): Promise<Table> {
  let t: Table | null = null;
  let cont: string | undefined;
  for (let page = 0; page < 6; page++) {
    const q = qs({ limit: '500', includeObject: 'Metadata', labelSelector: sel.label, fieldSelector: sel.field, continue: cont });
    const p = await getJson<Table>(b, `${basePath(r, ns)}?${q}`, TABLE, signal);
    if (p.kind !== 'Table') throw new K8sError(0, 'the API server did not return a table');
    if (!t) t = p; else t.rows.push(...p.rows);
    t.metadata = p.metadata;
    cont = p.metadata.continue;
    if (!cont) break;
  }
  return t!;
}

export type WatchEvent = { type: 'ADDED' | 'MODIFIED' | 'DELETED' | 'BOOKMARK' | 'ERROR'; object: any };

/** Streams watch events until the server closes the stream (resolve) or the signal aborts. */
export async function watchTable(b: Bridge, r: Res, ns: string, sel: Selectors, rv: string, onEvent: (e: WatchEvent) => void, signal: AbortSignal) {
  const q = qs({ watch: '1', resourceVersion: rv, allowWatchBookmarks: 'true', includeObject: 'Metadata', labelSelector: sel.label, fieldSelector: sel.field });
  const res = await get(b, `${basePath(r, ns)}?${q}`, TABLE, signal);
  await readLines(res, (line) => { if (line.trim()) onEvent(JSON.parse(line)); });
}

export async function readLines(res: Response, onLine: (l: string) => void) {
  const reader = res.body!.pipeThrough(new TextDecoderStream()).getReader();
  let buf = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += value;
    let i;
    while ((i = buf.indexOf('\n')) >= 0) { onLine(buf.slice(0, i)); buf = buf.slice(i + 1); }
  }
  if (buf) onLine(buf);
}

// ── Formatting ──

/** kubectl's HumanDuration */
export function age(ts?: string): string {
  if (!ts) return '';
  const s = Math.max(0, Math.floor((Date.now() - Date.parse(ts)) / 1000));
  const m = Math.floor(s / 60), h = Math.floor(s / 3600), d = Math.floor(s / 86400);
  if (s < 120) return `${s}s`;
  if (m < 10) return s % 60 ? `${m}m${s % 60}s` : `${m}m`;
  if (h < 3) return `${m}m`;
  if (h < 8) return m % 60 ? `${h}h${m % 60}m` : `${h}h`;
  if (h < 48) return `${h}h`;
  if (d < 8) return h % 24 ? `${d}d${h % 24}h` : `${d}d`;
  if (d < 730) return `${d}d`;
  return `${Math.floor(d / 365)}y`;
}

const BAD = /(Error|CrashLoopBackOff|Failed|ImagePull|ErrImage|OOMKilled|Evicted|BackOff|Lost|Invalid|Unschedulable|NotReady|False)/;
const WARN = /^(Pending|ContainerCreating|PodInitializing|Terminating|Init:|Waiting|Unknown|Released|SchedulingDisabled|Suspended)/;
const DONE = /^(Completed|Succeeded|Complete)$/;

/** 'bad' | 'warn' | 'done' | '' from a table row (status-like cells, READY x/y) */
export function rowHealth(cols: Column[], cells: unknown[]): string {
  let status = '', ready = '';
  cols.forEach((c, i) => {
    const v = String(cells[i] ?? '');
    const n = c.name.toLowerCase();
    if (n === 'status' || n === 'phase' || n === 'state') {
      if (BAD.test(v)) status = 'bad';
      else if (WARN.test(v) && status !== 'bad') status = 'warn';
      else if (DONE.test(v) && !status) status = 'done';
    }
    if (n === 'type' && v === 'Warning') status = 'warn';
    if (n === 'ready' && /^\d+\/\d+$/.test(v)) {
      const [a, b] = v.split('/').map(Number);
      if (a < b) ready = 'warn';
    }
  });
  // a finished pod is never "ready": its status wins
  return status || ready;
}

// ── YAML (kubectl -o yaml style) ──

const PLAIN = /^[A-Za-z0-9_./][A-Za-z0-9_./ :@=,+-]*$/;
const RESERVED = /^(true|false|yes|no|on|off|null|~|y|n|[-+]?(\d[\d_]*)?(\.\d+)?([eE][-+]?\d+)?|0x[0-9a-fA-F]+|0o[0-7]+|\.inf|\.nan)$/i;

// YAML 1.1 (the API server's parser) also reads 1:30 as a number and 2024-01-02 as a date
const AMBIGUOUS = /^[-+]?\d[\d_]*(:[0-5]?\d)+(\.\d*)?$|^\d{4}-\d\d?-\d\d?([Tt ]|$)/;

function str(s: string) {
  return s === '' || !PLAIN.test(s) || RESERVED.test(s) || AMBIGUOUS.test(s) || s.endsWith(' ') || s.endsWith(':') || s.includes(': ') || s.includes(' #')
    ? JSON.stringify(s) : s;
}

function scalar(v: unknown) {
  return v === null || v === undefined ? 'null' : typeof v === 'string' ? str(v) : String(v);
}

const isBlock = (v: unknown) => v !== null && typeof v === 'object' && (Array.isArray(v) ? v.length > 0 : Object.keys(v as object).length > 0);
// Literal blocks only when they read back identically: no leading spaces, CR, tabs at line start or trailing spaces
const isMultiline = (v: unknown) => typeof v === 'string' && v.includes('\n') && !/^[ \t]|\r|[ \t]\n|\n\n+$|[ \t]$/.test(v);

function literal(s: string, pad: string) {
  const chomp = s.endsWith('\n') ? '' : '-';
  const body = s.replace(/\n$/, '').split('\n').map((l) => (l ? pad + l : '')).join('\n');
  return `|${chomp}\n${body}\n`;
}

export function toYaml(v: unknown, ind = 0): string {
  const pad = ' '.repeat(ind);
  if (Array.isArray(v)) {
    return v.map((item) => {
      if (isBlock(item)) return `${pad}- ${toYaml(item, ind + 2).slice(ind + 2)}`;
      if (isMultiline(item)) return `${pad}- ${literal(item as string, pad + '  ')}`;
      return `${pad}- ${Array.isArray(item) ? '[]' : item && typeof item === 'object' ? '{}' : scalar(item)}\n`;
    }).join('');
  }
  if (v && typeof v === 'object') {
    return Object.entries(v as Record<string, unknown>).map(([k, val]) => {
      const key = str(k);
      if (isBlock(val)) return `${pad}${key}:\n${toYaml(val, Array.isArray(val) ? ind : ind + 2)}`;
      if (isMultiline(val)) return `${pad}${key}: ${literal(val as string, pad + '  ')}`;
      return `${pad}${key}: ${Array.isArray(val) ? '[]' : val && typeof val === 'object' ? '{}' : scalar(val)}\n`;
    }).join('');
  }
  return `${pad}${scalar(v)}\n`;
}

export const escapeHtml = (s: string) => s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));

/** Escaped YAML with keys coloured */
export function yamlHtml(y: string) {
  return y.split('\n').map((l) => {
    const e = escapeHtml(l);
    const m = e.match(/^(\s*(?:- )?)([^\s:#-][^:]*?|&quot;.*?&quot;):( |$)(.*)$/);
    return m ? `${m[1]}<span class="k8s-key">${m[2]}</span>:${m[3]}${m[4]}` : e;
  }).join('\n');
}
