// /k8s demo mode: a fictitious cluster simulated in the browser. Nothing here talks to a network: the explorer's
// bridge calls (k8s.ts get / send / execSocket) land in demoFetch / demoSocket when the bridge base is "demo:".
// In-memory store with resourceVersions, a few controllers (Deployment → ReplicaSet → Pod, StatefulSet, DaemonSet),
// pod lifecycles with faults to find, events, metrics, endpoint slices, watch streams, logs, flows, whois and a
// small fake shell. Everything is lost on reload.

import { age } from './k8s';

type Obj = any;

// ── Small helpers ──

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function hashStr(s: string) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return h >>> 0;
}
const SAFE = 'bcdfghjklmnpqrstvwxz2456789';
function safeId(seed: number, n: number) {
  const r = rng(seed);
  let s = '';
  for (let i = 0; i < n; i++) s += SAFE[Math.floor(r() * SAFE.length)];
  return s;
}
let uidSeq = 0;
function uid() {
  const r = rng(++uidSeq * 2654435761);
  const h = () => Math.floor(r() * 0x10000).toString(16).padStart(4, '0');
  return `${h()}${h()}-${h()}-4${h().slice(1)}-a${h().slice(1)}-${h()}${h()}${h()}`;
}
const clone = <T>(o: T): T => JSON.parse(JSON.stringify(o));
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z');
const isoNano = (ms: number) => new Date(ms).toISOString().replace(/Z$/, `${String(Math.floor((ms % 1) * 1e6) + (Math.floor(ms) * 7919) % 1000000).padStart(6, '0').slice(-6)}Z`);
const pick = <T>(r: () => number, a: T[]) => a[Math.floor(r() * a.length)];

const NOW0 = Date.now();
const BORN = NOW0 - 12 * 86400e3 - 3 * 3600e3; // cluster creation

function qty(v: string | number | undefined): number {
  if (v === undefined) return 0;
  if (typeof v === 'number') return v;
  const m = /^([\d.]+)([a-zA-Z]*)$/.exec(v);
  if (!m) return 0;
  const n = Number(m[1]);
  const u: Record<string, number> = { '': 1, m: 1e-3, n: 1e-9, u: 1e-6, k: 1e3, M: 1e6, G: 1e9, Ki: 1024, Mi: 1024 ** 2, Gi: 1024 ** 3, Ti: 1024 ** 4 };
  return n * (u[m[2]] ?? 1);
}

// ── API resources ──

interface Kind { group: string; version: string; resource: string; kind: string; namespaced: boolean; short?: string[]; verbs?: string[] }
const RW = ['create', 'delete', 'get', 'list', 'patch', 'update', 'watch'];
const KINDS: Kind[] = [
  { group: '', version: 'v1', resource: 'pods', kind: 'Pod', namespaced: true, short: ['po'] },
  { group: '', version: 'v1', resource: 'services', kind: 'Service', namespaced: true, short: ['svc'] },
  { group: '', version: 'v1', resource: 'configmaps', kind: 'ConfigMap', namespaced: true, short: ['cm'] },
  { group: '', version: 'v1', resource: 'events', kind: 'Event', namespaced: true, short: ['ev'] },
  { group: '', version: 'v1', resource: 'namespaces', kind: 'Namespace', namespaced: false, short: ['ns'] },
  { group: '', version: 'v1', resource: 'nodes', kind: 'Node', namespaced: false, short: ['no'] },
  { group: '', version: 'v1', resource: 'persistentvolumeclaims', kind: 'PersistentVolumeClaim', namespaced: true, short: ['pvc'] },
  { group: '', version: 'v1', resource: 'persistentvolumes', kind: 'PersistentVolume', namespaced: false, short: ['pv'] },
  { group: '', version: 'v1', resource: 'serviceaccounts', kind: 'ServiceAccount', namespaced: true, short: ['sa'] },
  { group: 'apps', version: 'v1', resource: 'deployments', kind: 'Deployment', namespaced: true, short: ['deploy'] },
  { group: 'apps', version: 'v1', resource: 'replicasets', kind: 'ReplicaSet', namespaced: true, short: ['rs'] },
  { group: 'apps', version: 'v1', resource: 'statefulsets', kind: 'StatefulSet', namespaced: true, short: ['sts'] },
  { group: 'apps', version: 'v1', resource: 'daemonsets', kind: 'DaemonSet', namespaced: true, short: ['ds'] },
  { group: 'batch', version: 'v1', resource: 'jobs', kind: 'Job', namespaced: true },
  { group: 'batch', version: 'v1', resource: 'cronjobs', kind: 'CronJob', namespaced: true, short: ['cj'] },
  { group: 'networking.k8s.io', version: 'v1', resource: 'networkpolicies', kind: 'NetworkPolicy', namespaced: true, short: ['netpol'] },
  { group: 'networking.k8s.io', version: 'v1', resource: 'ingresses', kind: 'Ingress', namespaced: true, short: ['ing'] },
  { group: 'discovery.k8s.io', version: 'v1', resource: 'endpointslices', kind: 'EndpointSlice', namespaced: true },
  { group: 'storage.k8s.io', version: 'v1', resource: 'storageclasses', kind: 'StorageClass', namespaced: false, short: ['sc'] },
  { group: 'apiextensions.k8s.io', version: 'v1', resource: 'customresourcedefinitions', kind: 'CustomResourceDefinition', namespaced: false, short: ['crd', 'crds'] },
  { group: 'shop.demo.io', version: 'v1', resource: 'featureflags', kind: 'FeatureFlag', namespaced: true, short: ['ff'] },
  { group: 'metrics.k8s.io', version: 'v1beta1', resource: 'nodes', kind: 'NodeMetrics', namespaced: false, verbs: ['get', 'list'] },
  { group: 'metrics.k8s.io', version: 'v1beta1', resource: 'pods', kind: 'PodMetrics', namespaced: true, verbs: ['get', 'list'] },
];
const kindOf = (res: string, group = '') => KINDS.find((k) => k.resource === res && k.group === group);
const apiVersion = (k: Kind) => (k.group ? `${k.group}/${k.version}` : k.version);

// ── Store, resourceVersions and the change log watches replay from ──

interface Change { rv: number; type: 'ADDED' | 'MODIFIED' | 'DELETED'; res: string; obj: Obj; prev?: Obj }
let rvSeq = 1000;
const store = new Map<string, Obj>(); // `${group}/${res}|${ns}|${name}`
const changes: Change[] = [];
const watchers = new Set<(c: Change) => void>();
const key = (gr: string, ns: string, name: string) => `${gr}|${ns}|${name}`;
const grOf = (k: Kind) => `${k.group}/${k.resource}`;

function emit(c: Change) {
  changes.push(c);
  if (changes.length > 3000) changes.splice(0, changes.length - 3000);
  for (const w of watchers) w(c);
}
const strip = (o: Obj) => { const c = { ...o, metadata: { ...o.metadata } }; delete c.metadata.resourceVersion; return JSON.stringify(c); };

function put(gr: string, o: Obj, silent = false): Obj {
  const k = key(gr, o.metadata.namespace ?? '', o.metadata.name);
  const old = store.get(k);
  if (old && strip(old) === strip(o)) return old;
  o.metadata.resourceVersion = String(++rvSeq);
  store.set(k, o);
  if (!silent) emit({ rv: rvSeq, type: old ? 'MODIFIED' : 'ADDED', res: gr, obj: clone(o), prev: old ? clone(old) : undefined });
  return o;
}
function remove(gr: string, ns: string, name: string): Obj | null {
  const k = key(gr, ns, name);
  const o = store.get(k);
  if (!o) return null;
  store.delete(k);
  o.metadata.resourceVersion = String(++rvSeq);
  emit({ rv: rvSeq, type: 'DELETED', res: gr, obj: clone(o) });
  forget(o.metadata.uid);
  return o;
}
function all(gr: string, ns = ''): Obj[] {
  const out: Obj[] = [];
  for (const [k, o] of store) if (k.startsWith(`${gr}|`) && (!ns || o.metadata.namespace === ns)) out.push(o);
  return out;
}
const one = (gr: string, ns: string, name: string): Obj | undefined => store.get(key(gr, ns, name));

const POD = '/pods', SVC = '/services', NODE = '/nodes', NS = '/namespaces', EV = '/events', PVC = '/persistentvolumeclaims';
const DEP = 'apps/deployments', RS = 'apps/replicasets', STS = 'apps/statefulsets', DS = 'apps/daemonsets';
const EPS = 'discovery.k8s.io/endpointslices', NP = 'networking.k8s.io/networkpolicies';

function meta(name: string, ns: string | undefined, created: number, extra: Obj = {}): Obj {
  const m: Obj = { name, uid: uid(), creationTimestamp: iso(created), ...extra };
  if (ns) m.namespace = ns;
  return m;
}

// ── Cluster: nodes ──

const NODES = [
  { name: 'demo-control-plane', ip: '172.18.0.2', cidr: 0, zone: 'eu-demo-1a', cp: true },
  { name: 'demo-worker-1', ip: '172.18.0.3', cidr: 1, zone: 'eu-demo-1b', cp: false },
  { name: 'demo-worker-2', ip: '172.18.0.4', cidr: 2, zone: 'eu-demo-1c', cp: false, pressure: true },
];
const ipNext = [10, 10, 10];
const nodeIp = (n: string) => NODES.find((x) => x.name === n)?.ip ?? '';

function makeNode(n: typeof NODES[number]) {
  const cond = (type: string, status: string, reason: string, message: string, since = BORN + 60e3) =>
    ({ type, status, lastHeartbeatTime: iso(Date.now() - 20e3), lastTransitionTime: iso(since), reason, message });
  const labels: Obj = {
    'beta.kubernetes.io/arch': 'amd64', 'beta.kubernetes.io/os': 'linux', 'kubernetes.io/arch': 'amd64',
    'kubernetes.io/hostname': n.name, 'kubernetes.io/os': 'linux', 'topology.kubernetes.io/zone': n.zone,
  };
  if (n.cp) { labels['node-role.kubernetes.io/control-plane'] = ''; labels['node.kubernetes.io/exclude-from-external-load-balancers'] = ''; }
  const taints: Obj[] = [];
  if (n.cp) taints.push({ key: 'node-role.kubernetes.io/control-plane', effect: 'NoSchedule' });
  if (n.pressure) taints.push({ key: 'node.kubernetes.io/memory-pressure', effect: 'NoSchedule', timeAdded: iso(NOW0 - 47 * 60e3) });
  put(NODE, {
    apiVersion: 'v1', kind: 'Node',
    metadata: meta(n.name, undefined, BORN, { labels, annotations: { 'node.alpha.kubernetes.io/ttl': '0', 'volumes.kubernetes.io/controller-managed-attach-detach': 'true' } }),
    spec: { podCIDR: `10.244.${n.cidr}.0/24`, podCIDRs: [`10.244.${n.cidr}.0/24`], providerID: `demo://${n.name}`, ...(taints.length ? { taints } : {}) },
    status: {
      capacity: { cpu: '4', 'ephemeral-storage': '102626232Ki', memory: '8029552Ki', pods: '110' },
      allocatable: { cpu: '4', 'ephemeral-storage': '102626232Ki', memory: '7927152Ki', pods: '110' },
      conditions: [
        n.pressure ? cond('MemoryPressure', 'True', 'KubeletHasInsufficientMemory', 'kubelet has insufficient memory available', NOW0 - 47 * 60e3)
          : cond('MemoryPressure', 'False', 'KubeletHasSufficientMemory', 'kubelet has sufficient memory available'),
        cond('DiskPressure', 'False', 'KubeletHasNoDiskPressure', 'kubelet has no disk pressure'),
        cond('PIDPressure', 'False', 'KubeletHasSufficientPID', 'kubelet has sufficient PID available'),
        cond('Ready', 'True', 'KubeletReady', 'kubelet is posting ready status'),
      ],
      addresses: [{ type: 'InternalIP', address: n.ip }, { type: 'Hostname', address: n.name }],
      daemonEndpoints: { kubeletEndpoint: { Port: 10250 } },
      nodeInfo: {
        machineID: safeId(hashStr(n.name), 32), systemUUID: uid(), bootID: uid(), kernelVersion: '6.8.0-45-generic',
        osImage: 'Debian GNU/Linux 12 (bookworm)', containerRuntimeVersion: 'containerd://1.7.18', kubeletVersion: 'v1.31.2',
        kubeProxyVersion: 'v1.31.2', operatingSystem: 'linux', architecture: 'amd64',
      },
      images: [],
    },
  });
}

// ── Workloads ──

interface App {
  ns: string; name: string; kind?: 'Deployment' | 'StatefulSet' | 'DaemonSet'; replicas?: number; image: string; port: number;
  svcPort?: number; svc?: string | false; labels?: Obj; env?: Obj; cpu?: string; mem?: string; limMem?: string; claim?: string;
  pvc?: boolean; host?: boolean; user?: string; use: [number, number]; // usage: millicores, MiB
  nodes?: string[]; born?: number;
}
const APPS: App[] = [
  { ns: 'shop', name: 'frontend', replicas: 4, image: 'ghcr.io/demo-shop/frontend:1.14.2', port: 8080, svcPort: 80, labels: { tier: 'web' }, env: { CART_URL: 'http://cart:8080', CATALOG_URL: 'http://catalog:8080', SEARCH_URL: 'http://search:8080', PAYMENTS_URL: 'http://payments:8080' }, use: [45, 92] },
  { ns: 'shop', name: 'cart', replicas: 2, image: 'ghcr.io/demo-shop/cart:2.3.1', port: 8080, labels: { tier: 'backend' }, env: { REDIS_ADDR: 'redis:6379', REDIS_TIMEOUT: '5s' }, use: [30, 64] },
  { ns: 'shop', name: 'catalog', replicas: 3, image: 'ghcr.io/demo-shop/catalog:4.0.7', port: 8080, labels: { tier: 'backend', role: 'cache-client' }, env: { REDIS_ADDR: 'redis:6379' }, use: [70, 150] },
  { ns: 'shop', name: 'search', replicas: 2, image: 'ghcr.io/demo-shop/search:1.9.0', port: 8080, labels: { tier: 'backend' }, use: [120, 310] },
  { ns: 'shop', name: 'payments', replicas: 2, image: 'ghcr.io/demo-shop/payments:3.2.0', port: 8080, labels: { tier: 'backend' }, env: { PROVIDER_URL: 'https://198.51.100.24/v1', PROVIDER_TIMEOUT: '10s' }, use: [25, 80] },
  { ns: 'shop', name: 'payments-worker', replicas: 1, image: 'ghcr.io/demo-shop/payments:3.2.0', port: 9090, svc: false, labels: { tier: 'worker' }, env: { MODE: 'worker', DB_HOST: 'postgres', DB_PORT: '5432', QUEUE: 'payments' }, use: [5, 20], nodes: ['demo-worker-2'] },
  { ns: 'shop', name: 'recommendations', replicas: 1, image: 'ghcr.io/demo-shop/recommendations:v2.3.0-rc', port: 8080, labels: { tier: 'backend' }, use: [0, 0], born: NOW0 - 26 * 60e3 },
  { ns: 'shop', name: 'notifications', replicas: 2, image: 'ghcr.io/demo-shop/notifications:0.8.4', port: 8080, labels: { tier: 'backend' }, limMem: '128Mi', env: { SMTP_HOST: '203.0.113.50', SMTP_PORT: '587' }, use: [15, 118], nodes: ['demo-worker-2', 'demo-worker-2'] },
  { ns: 'shop', name: 'loadgen', replicas: 1, image: 'ghcr.io/demo-shop/loadgen:1.0.3', port: 8089, svc: false, labels: { tier: 'tools' }, env: { TARGET: 'http://frontend', USERS: '40' }, use: [90, 70] },
  { ns: 'shop', name: 'redis', kind: 'StatefulSet', replicas: 1, image: 'redis:7.2-alpine', port: 6379, pvc: true, user: 'redis', use: [20, 210], nodes: ['demo-worker-1'] },
  { ns: 'monitoring', name: 'prometheus', kind: 'StatefulSet', replicas: 1, image: 'quay.io/prometheus/prometheus:v2.54.1', port: 9090, pvc: true, use: [180, 620], nodes: ['demo-worker-1'] },
  { ns: 'monitoring', name: 'alertmanager', kind: 'StatefulSet', replicas: 1, image: 'quay.io/prometheus/alertmanager:v0.27.0', port: 9093, use: [4, 30] },
  { ns: 'monitoring', name: 'grafana', replicas: 1, image: 'grafana/grafana:11.2.0', port: 3000, claim: 'grafana-storage', use: [0, 0], born: NOW0 - 2 * 3600e3 },
  { ns: 'monitoring', name: 'kube-state-metrics', replicas: 1, image: 'registry.k8s.io/kube-state-metrics/kube-state-metrics:v2.13.0', port: 8080, use: [10, 45] },
  { ns: 'monitoring', name: 'node-exporter', kind: 'DaemonSet', image: 'quay.io/prometheus/node-exporter:v1.8.2', port: 9100, host: true, svc: 'node-exporter', use: [8, 22] },
  { ns: 'kube-system', name: 'coredns', replicas: 2, image: 'registry.k8s.io/coredns/coredns:v1.11.3', port: 53, svc: 'kube-dns', labels: { 'k8s-app': 'kube-dns' }, use: [6, 28] },
  { ns: 'kube-system', name: 'calico-kube-controllers', replicas: 1, image: 'docker.io/calico/kube-controllers:v3.28.1', port: 9094, svc: false, labels: { 'k8s-app': 'calico-kube-controllers' }, use: [3, 25] },
  { ns: 'kube-system', name: 'metrics-server', replicas: 1, image: 'registry.k8s.io/metrics-server/metrics-server:v0.7.2', port: 10250, svcPort: 443, labels: { 'k8s-app': 'metrics-server' }, use: [9, 30] },
  { ns: 'kube-system', name: 'kube-proxy', kind: 'DaemonSet', image: 'registry.k8s.io/kube-proxy:v1.31.2', port: 10249, host: true, svc: false, labels: { 'k8s-app': 'kube-proxy' }, use: [2, 20] },
  { ns: 'kube-system', name: 'calico-node', kind: 'DaemonSet', image: 'docker.io/calico/node:v3.28.1', port: 9091, host: true, svc: false, labels: { 'k8s-app': 'calico-node' }, use: [35, 120] },
];
const appOf = (o: Obj) => o?.metadata?.labels?.app ?? o?.metadata?.labels?.['k8s-app'] ?? o?.metadata?.labels?.component ?? '';
const appDef = (ns: string, name: string) => APPS.find((a) => a.ns === ns && (a.name === name || (a.labels?.['k8s-app'] && a.labels['k8s-app'] === name)));

function podTemplate(a: App): Obj {
  const labels = { app: a.name, ...(a.labels ?? {}), 'app.kubernetes.io/name': a.name, 'app.kubernetes.io/part-of': a.ns === 'shop' ? 'demo-shop' : a.ns };
  if (a.labels?.['k8s-app']) delete (labels as Obj).app;
  const c: Obj = {
    name: a.name, image: a.image, imagePullPolicy: 'IfNotPresent',
    ports: [{ name: a.port === 53 ? 'dns' : 'http', containerPort: a.port, protocol: a.port === 53 ? 'UDP' : 'TCP' }],
    resources: { requests: { cpu: a.cpu ?? '50m', memory: a.mem ?? '64Mi' }, limits: { memory: a.limMem ?? '512Mi' } },
    terminationMessagePath: '/dev/termination-log', terminationMessagePolicy: 'File',
  };
  if (a.env) c.env = Object.entries(a.env).map(([name, value]) => ({ name, value }));
  if (!a.host && a.port !== 53) c.readinessProbe = { httpGet: { path: '/healthz', port: a.port, scheme: 'HTTP' }, periodSeconds: 10, timeoutSeconds: 1, successThreshold: 1, failureThreshold: 3 };
  const spec: Obj = { containers: [c], restartPolicy: 'Always', terminationGracePeriodSeconds: 30, dnsPolicy: a.host ? 'ClusterFirstWithHostNet' : 'ClusterFirst', serviceAccountName: 'default', schedulerName: 'default-scheduler' };
  if (a.host) { spec.hostNetwork = true; spec.tolerations = [{ operator: 'Exists' }]; spec.priorityClassName = 'system-node-critical'; }
  if (a.pvc) { c.volumeMounts = [{ name: 'data', mountPath: a.name === 'redis' ? '/data' : '/prometheus' }]; }
  if (a.claim) { spec.volumes = [{ name: 'storage', persistentVolumeClaim: { claimName: a.claim } }]; c.volumeMounts = [{ name: 'storage', mountPath: '/var/lib/grafana' }]; }
  if (a.user) spec.securityContext = { runAsUser: 999, fsGroup: 999 };
  return { metadata: { labels }, spec };
}
const selOf = (t: Obj) => {
  const l = { ...t.metadata.labels };
  for (const k of Object.keys(l)) if (k.startsWith('app.kubernetes.io/') || k === 'tier' || k === 'role') delete l[k];
  return l;
};

function makeWorkload(a: App) {
  const kind = a.kind ?? 'Deployment';
  const created = a.born ?? BORN + 5 * 60e3 + hashStr(a.name) % 3600e3;
  const tpl = podTemplate(a);
  const m = meta(a.name, a.ns, created, { labels: { app: a.name, ...(a.labels?.['k8s-app'] ? { 'k8s-app': a.labels['k8s-app'] } : {}) }, generation: 1, annotations: kind === 'Deployment' ? { 'deployment.kubernetes.io/revision': '1' } : {} });
  if (a.labels?.['k8s-app']) delete m.labels.app;
  const sel = { matchLabels: selOf(tpl) };
  if (kind === 'Deployment') {
    put(DEP, { apiVersion: 'apps/v1', kind, metadata: m, spec: { replicas: a.replicas ?? 1, selector: sel, template: tpl, strategy: { type: 'RollingUpdate', rollingUpdate: { maxSurge: '25%', maxUnavailable: '25%' } }, revisionHistoryLimit: 10, progressDeadlineSeconds: 600 }, status: {} });
  } else if (kind === 'StatefulSet') {
    const spec: Obj = { replicas: a.replicas ?? 1, selector: sel, serviceName: a.name, template: tpl, podManagementPolicy: 'OrderedReady', updateStrategy: { type: 'RollingUpdate', rollingUpdate: { partition: 0 } } };
    if (a.pvc) spec.volumeClaimTemplates = [{ apiVersion: 'v1', kind: 'PersistentVolumeClaim', metadata: { name: 'data' }, spec: { accessModes: ['ReadWriteOnce'], storageClassName: 'standard', resources: { requests: { storage: a.name === 'redis' ? '2Gi' : '10Gi' } }, volumeMode: 'Filesystem' } }];
    put(STS, { apiVersion: 'apps/v1', kind, metadata: m, spec, status: {} });
  } else {
    put(DS, { apiVersion: 'apps/v1', kind, metadata: m, spec: { selector: sel, template: tpl, updateStrategy: { type: 'RollingUpdate', rollingUpdate: { maxUnavailable: 1, maxSurge: 0 } }, revisionHistoryLimit: 10 }, status: {} });
  }
}

// ── Pod lifecycles: faults come from the pod's spec, so fixing the spec (image, env, limits, claim) fixes the pod ──

type Fault = 'ok' | 'crash' | 'pull' | 'oom' | 'unbound' | 'done';
interface Life { created: number; anchor: number; fault: Fault; base: number; seen: number; node: string; ip: string; phaseSeen: string }
const lives = new Map<string, Life>();
function forget(u: string) { lives.delete(u); }

function faultOf(spec: Obj, ns: string): Fault {
  const c = spec.containers?.[0] ?? {};
  if (/:v2\.3\.0-rc$/.test(c.image ?? '') || !c.image) return 'pull';
  const env = Object.fromEntries((c.env ?? []).map((e: Obj) => [e.name, e.value]));
  if (env.DB_HOST && !one(SVC, ns, String(env.DB_HOST).split('.')[0])) return 'crash';
  for (const v of spec.volumes ?? []) {
    const pvc = v.persistentVolumeClaim && one(PVC, ns, v.persistentVolumeClaim.claimName);
    if (v.persistentVolumeClaim && (!pvc || pvc.status?.phase !== 'Bound')) return 'unbound';
  }
  if ((c.image ?? '').includes('notifications') && qty(c.resources?.limits?.memory) <= 128 * 1024 ** 2) return 'oom';
  return 'ok';
}

const CRASH_T = 45e3, OOM_T = 170e3;
// Crashing / OOM containers restart every T from an anchor: the page's opening for pods older than it
const period = (L: Life) => (L.fault === 'crash' ? CRASH_T : L.fault === 'oom' ? OOM_T : 0);
function restartsAt(L: Life, now: number) {
  const T = period(L);
  return T ? L.base + Math.max(0, Math.floor((now - L.anchor) / T)) : L.base;
}
function lastStart(L: Life, now: number) {
  const T = period(L);
  if (!T) return L.created + 3000;
  return L.anchor + Math.max(0, Math.floor((now - L.anchor) / T)) * T;
}

function podStatus(p: Obj, L: Life, now: number): Obj {
  const c = p.spec.containers[0];
  const since = now - L.created;
  const cs: Obj = { name: c.name, image: c.image, imageID: '', restartCount: restartsAt(L, now), started: false, ready: false, containerID: '' };
  const tr = (s: number) => iso(L.created + s);
  const conds = (sched: boolean, init: boolean, ready: boolean, readyAt: number) => [
    { type: 'PodReadyToStartContainers', status: init ? 'True' : 'False', lastProbeTime: null, lastTransitionTime: tr(1500) },
    { type: 'Initialized', status: 'True', lastProbeTime: null, lastTransitionTime: tr(0) },
    { type: 'Ready', status: ready ? 'True' : 'False', lastProbeTime: null, lastTransitionTime: iso(readyAt), ...(ready ? {} : { reason: 'ContainersNotReady', message: `containers with unready status: [${c.name}]` }) },
    { type: 'ContainersReady', status: ready ? 'True' : 'False', lastProbeTime: null, lastTransitionTime: iso(readyAt), ...(ready ? {} : { reason: 'ContainersNotReady', message: `containers with unready status: [${c.name}]` }) },
    { type: 'PodScheduled', status: sched ? 'True' : 'False', lastProbeTime: null, lastTransitionTime: tr(0) },
  ];
  const base = { hostIP: nodeIp(L.node), hostIPs: [{ ip: nodeIp(L.node) }], startTime: tr(0), qosClass: c.resources?.limits?.cpu ? 'Guaranteed' : 'Burstable' };
  const withIp = (s: Obj) => ({ ...s, podIP: L.ip, podIPs: [{ ip: L.ip }] });
  const cid = `containerd://${safeId(hashStr(p.metadata.uid + cs.restartCount), 16)}${'0'.repeat(48)}`.slice(0, 77);
  if (L.fault === 'unbound') {
    return {
      phase: 'Pending', qosClass: base.qosClass,
      conditions: [{ type: 'PodScheduled', status: 'False', lastProbeTime: null, lastTransitionTime: tr(0), reason: 'Unschedulable', message: '0/3 nodes are available: pod has unbound immediate PersistentVolumeClaims. preemption: 0/3 nodes are available: 3 Preemption is not helpful for scheduling.' }],
    };
  }
  if (L.fault === 'done') {
    cs.state = { terminated: { exitCode: 0, reason: 'Completed', startedAt: tr(2000), finishedAt: tr(14000), containerID: cid } };
    cs.containerID = cid; cs.imageID = `${c.image.split(':')[0]}@sha256:${safeId(hashStr(c.image), 16)}`;
    return withIp({ ...base, phase: 'Succeeded', conditions: conds(true, false, false, L.created + 14000), containerStatuses: [cs] });
  }
  if (since < 1500) {
    cs.state = { waiting: { reason: 'ContainerCreating' } };
    return { ...base, phase: 'Pending', conditions: conds(true, false, false, L.created), containerStatuses: [cs] };
  }
  if (L.fault === 'pull') {
    const back = Math.floor(since / 20e3) % 2 === 0;
    cs.state = { waiting: back ? { reason: 'ImagePullBackOff', message: `Back-off pulling image "${c.image}"` } : { reason: 'ErrImagePull', message: `rpc error: code = NotFound desc = failed to pull and unpack image "${c.image}": not found` } };
    return withIp({ ...base, phase: 'Pending', conditions: conds(true, true, false, L.created), containerStatuses: [cs] });
  }
  cs.containerID = cid;
  cs.imageID = `${c.image.split(':')[0]}@sha256:${safeId(hashStr(c.image), 16)}${'a'.repeat(48)}`.slice(0, 120);
  if (since < 3000) {
    cs.state = { waiting: { reason: 'ContainerCreating' } };
    return withIp({ ...base, phase: 'Pending', conditions: conds(true, true, false, L.created), containerStatuses: [cs] });
  }
  const start = lastStart(L, now);
  if (L.fault === 'crash') {
    const run = now - start < 5000;
    const last = run ? start - CRASH_T : start;
    cs.lastState = { terminated: { exitCode: 1, reason: 'Error', startedAt: iso(last), finishedAt: iso(last + 5000), containerID: cid } };
    if (run) { cs.state = { running: { startedAt: iso(start) } }; cs.started = true; }
    else cs.state = { waiting: { reason: 'CrashLoopBackOff', message: `back-off 5m0s restarting failed container=${c.name} pod=${p.metadata.name}_${p.metadata.namespace}(${p.metadata.uid})` } };
    if (!cs.restartCount) delete cs.lastState;
    return withIp({ ...base, phase: 'Running', conditions: conds(true, true, false, start), containerStatuses: [cs] });
  }
  cs.state = { running: { startedAt: iso(start) } };
  cs.started = true;
  const ready = now - start > 5000;
  cs.ready = ready;
  if (L.fault === 'oom' && cs.restartCount) cs.lastState = { terminated: { exitCode: 137, reason: 'OOMKilled', startedAt: iso(start - OOM_T + 3000), finishedAt: iso(start - 500), containerID: cid } };
  return withIp({ ...base, phase: 'Running', conditions: conds(true, true, ready, start + 5000), containerStatuses: [cs] });
}

function schedule(spec: Obj, prefer?: string): string {
  if (spec.nodeName) return spec.nodeName;
  if (prefer) return prefer;
  const tol = (spec.tolerations ?? []).some((t: Obj) => t.operator === 'Exists' && !t.key);
  const ok = NODES.filter((n) => tol || (!n.cp && !n.pressure));
  const count = (n: string) => all(POD).filter((p) => p.spec.nodeName === n).length;
  return ok.sort((a, b) => count(a.name) - count(b.name))[0]?.name ?? 'demo-worker-1';
}

let booting = false;
function makePod(name: string, ns: string, tpl: Obj, owner: Obj | null, extraLabels: Obj, opts: { created?: number; node?: string; base?: number } = {}): Obj {
  const created = opts.created ?? (booting ? Date.parse(owner?.metadata.creationTimestamp ?? iso(BORN)) + 40e3 : Date.now());
  const spec = clone(tpl.spec);
  const fault = faultOf(spec, ns);
  const node = fault === 'unbound' ? '' : schedule(spec, opts.node);
  if (node) spec.nodeName = node;
  spec.tolerations = [...(spec.tolerations ?? []),
    { key: 'node.kubernetes.io/not-ready', operator: 'Exists', effect: 'NoExecute', tolerationSeconds: 300 },
    { key: 'node.kubernetes.io/unreachable', operator: 'Exists', effect: 'NoExecute', tolerationSeconds: 300 }];
  spec.enableServiceLinks = true; spec.preemptionPolicy = 'PreemptLowerPriority'; spec.priority = spec.priorityClassName ? 2000001000 : 0;
  const n = NODES.find((x) => x.name === node);
  const ip = !n ? '' : spec.hostNetwork ? n.ip : `10.244.${n.cidr}.${ipNext[n.cidr]++ % 250 + 2}`;
  const m = meta(name, ns, created, { labels: { ...(tpl.metadata?.labels ?? {}), ...extraLabels }, ...(tpl.metadata?.annotations ? { annotations: clone(tpl.metadata.annotations) } : {}) });
  if (owner) m.ownerReferences = [{ apiVersion: owner.apiVersion, kind: owner.kind, name: owner.metadata.name, uid: owner.metadata.uid, controller: true, blockOwnerDeletion: true }];
  const p: Obj = { apiVersion: 'v1', kind: 'Pod', metadata: m, spec, status: {} };
  const T = fault === 'crash' ? CRASH_T : OOM_T;
  const anchor = created >= NOW0 ? created + 3000 : NOW0 - (fault === 'crash' ? 20e3 : hashStr(name) % (T - 10e3) + 8e3);
  const L: Life = { created, anchor, fault, base: opts.base ?? 0, seen: -1, node, ip, phaseSeen: '' };
  lives.set(m.uid, L);
  p.status = podStatus(p, L, Date.now());
  L.seen = p.status.containerStatuses?.[0]?.restartCount ?? 0;
  put(POD, p);
  if (!booting) podEvents(p, L);
  return p;
}

function tplHash(t: Obj) { return safeId(hashStr(JSON.stringify(t)), 10); }
const owned = (pods: Obj[], o: Obj) => pods.filter((p) => p.metadata.ownerReferences?.some((r: Obj) => r.uid === o.metadata.uid));

// ── Events ──

let evSeq = 0;
function event(obj: Obj, type: 'Normal' | 'Warning', reason: string, message: string, component = 'kubelet', at = Date.now(), count = 1, first?: number) {
  const ns = obj.metadata.namespace ?? 'default';
  const ek = `${obj.metadata.uid}|${reason}|${message.slice(0, 40)}`;
  const ex = all(EV, ns).find((e) => e._k === ek);
  if (ex) {
    const e = clone(ex);
    e.count += count; e.lastTimestamp = iso(at); e.message = message;
    put(EV, e);
    return;
  }
  const e: Obj = {
    apiVersion: 'v1', kind: 'Event', _k: ek,
    metadata: meta(`${obj.metadata.name}.${(0x17f0000000000000 + ++evSeq * 7919 + hashStr(ek)).toString(16).slice(0, 16)}`, ns, first ?? at),
    involvedObject: { kind: obj.kind, namespace: obj.metadata.namespace, name: obj.metadata.name, uid: obj.metadata.uid, apiVersion: obj.apiVersion, ...(obj.kind === 'Pod' ? { fieldPath: `spec.containers{${obj.spec?.containers?.[0]?.name}}` } : {}) },
    reason, message, source: { component, ...(component === 'kubelet' && obj.spec?.nodeName ? { host: obj.spec.nodeName } : {}) },
    firstTimestamp: iso(first ?? at), lastTimestamp: iso(at), count, type, eventTime: null, reportingComponent: component, reportingInstance: obj.spec?.nodeName ?? '',
  };
  if (!obj.metadata.namespace) delete e.involvedObject.namespace;
  put(EV, e);
  const evs = all(EV);
  if (evs.length > 400) {
    evs.sort((a, b) => a.lastTimestamp.localeCompare(b.lastTimestamp));
    for (const x of evs.slice(0, evs.length - 400)) remove(EV, x.metadata.namespace, x.metadata.name);
  }
}

function podEvents(p: Obj, L: Life) {
  const c = p.spec.containers[0];
  if (L.fault === 'unbound') { event(p, 'Warning', 'FailedScheduling', p.status.conditions[0].message, 'default-scheduler'); return; }
  event(p, 'Normal', 'Scheduled', `Successfully assigned ${p.metadata.namespace}/${p.metadata.name} to ${L.node}`, 'default-scheduler');
  if (L.fault === 'pull') {
    event(p, 'Normal', 'Pulling', `Pulling image "${c.image}"`);
    event(p, 'Warning', 'Failed', `Failed to pull image "${c.image}": rpc error: code = NotFound desc = failed to pull and unpack image "${c.image}": failed to resolve reference "${c.image}": ${c.image}: not found`);
    event(p, 'Warning', 'Failed', 'Error: ErrImagePull');
    return;
  }
  event(p, 'Normal', 'Pulled', `Container image "${c.image}" already present on machine`);
  event(p, 'Normal', 'Created', `Created container ${c.name}`);
  event(p, 'Normal', 'Started', `Started container ${c.name}`);
}

// ── Controllers, run every 2 s ──

function syncDeployment(d: Obj, pods: Obj[]) {
  const hash = tplHash(d.spec.template);
  const mine = all(RS, d.metadata.namespace).filter((r) => r.metadata.ownerReferences?.[0]?.uid === d.metadata.uid);
  let cur = mine.find((r) => r.metadata.labels?.['pod-template-hash'] === hash);
  if (!cur) {
    const rev = String(Math.max(0, ...mine.map((r) => Number(r.metadata.annotations?.['deployment.kubernetes.io/revision'] ?? 0))) + 1);
    const tpl = clone(d.spec.template);
    tpl.metadata.labels = { ...tpl.metadata.labels, 'pod-template-hash': hash };
    cur = put(RS, {
      apiVersion: 'apps/v1', kind: 'ReplicaSet',
      metadata: meta(`${d.metadata.name}-${hash}`, d.metadata.namespace, Date.now(), {
        labels: { ...tpl.metadata.labels }, annotations: { 'deployment.kubernetes.io/desired-replicas': String(d.spec.replicas), 'deployment.kubernetes.io/max-replicas': String(d.spec.replicas + 1), 'deployment.kubernetes.io/revision': rev },
        ownerReferences: [{ apiVersion: 'apps/v1', kind: 'Deployment', name: d.metadata.name, uid: d.metadata.uid, controller: true, blockOwnerDeletion: true }], generation: 1,
      }),
      spec: { replicas: d.spec.replicas, selector: { matchLabels: { ...d.spec.selector.matchLabels, 'pod-template-hash': hash } }, template: tpl }, status: { replicas: 0 },
    });
    const nd = clone(d);
    nd.metadata.annotations = { ...nd.metadata.annotations, 'deployment.kubernetes.io/revision': rev };
    put(DEP, nd);
    d = nd;
    event(d, 'Normal', 'ScalingReplicaSet', `Scaled up replica set ${cur.metadata.name} to ${d.spec.replicas}`, 'deployment-controller');
  }
  for (const r of mine) {
    const want = r === cur ? d.spec.replicas : 0;
    if (r.spec.replicas !== want) {
      const nr = clone(r);
      const was = nr.spec.replicas;
      nr.spec.replicas = want;
      nr.metadata.annotations['deployment.kubernetes.io/desired-replicas'] = String(d.spec.replicas);
      put(RS, nr);
      event(d, 'Normal', 'ScalingReplicaSet', `Scaled ${want > was ? 'up' : 'down'} replica set ${r.metadata.name} from ${was} to ${want}`, 'deployment-controller');
    }
  }
  const sets = all(RS, d.metadata.namespace).filter((x) => x.metadata.ownerReferences?.[0]?.uid === d.metadata.uid);
  for (const r of sets) syncReplicaSet(r, pods);
  const rsPods = (r: Obj) => owned(all(POD, d.metadata.namespace), r);
  const allPods = sets.flatMap(rsPods);
  const ready = allPods.filter((p) => p.status.conditions?.find((c: Obj) => c.type === 'Ready')?.status === 'True').length;
  const updated = cur ? rsPods(cur).length : 0;
  const nd = clone(one(DEP, d.metadata.namespace, d.metadata.name) ?? d);
  const avail = ready >= Math.max(1, nd.spec.replicas - Math.ceil(nd.spec.replicas * 0.25)) || nd.spec.replicas === 0;
  nd.status = {
    observedGeneration: nd.metadata.generation, replicas: allPods.length, updatedReplicas: updated, readyReplicas: ready || undefined, availableReplicas: ready || undefined,
    ...(allPods.length - ready > 0 ? { unavailableReplicas: allPods.length - ready } : {}),
    conditions: [
      { type: 'Available', status: avail ? 'True' : 'False', lastUpdateTime: iso(nd._avail ?? NOW0 - 3600e3), lastTransitionTime: iso(nd._avail ?? NOW0 - 3600e3), reason: avail ? 'MinimumReplicasAvailable' : 'MinimumReplicasUnavailable', message: avail ? 'Deployment has minimum availability.' : 'Deployment does not have minimum availability.' },
      { type: 'Progressing', status: 'True', lastUpdateTime: d.metadata.creationTimestamp, lastTransitionTime: d.metadata.creationTimestamp, reason: 'NewReplicaSetAvailable', message: `ReplicaSet "${cur?.metadata.name}" has successfully progressed.` },
    ],
  };
  for (const k of Object.keys(nd.status)) if (nd.status[k] === undefined) delete nd.status[k];
  put(DEP, nd);
}

function syncReplicaSet(r: Obj, _pods: Obj[]) {
  const mine = owned(all(POD, r.metadata.namespace), r);
  const want = r.spec.replicas ?? 0;
  const a = appDef(r.metadata.namespace, r.metadata.ownerReferences?.[0]?.name ?? '');
  for (let i = mine.length; i < want; i++) {
    const name = `${r.metadata.name}-${safeId(hashStr(r.metadata.uid) + Date.now() + i * 31, 5)}`;
    const p = makePod(name, r.metadata.namespace, r.spec.template, r, {});
    mine.push(p);
    void a;
  }
  if (mine.length > want) {
    const extra = mine.sort((x, y) => y.metadata.creationTimestamp.localeCompare(x.metadata.creationTimestamp)).slice(0, mine.length - want);
    for (const p of extra) killPod(p);
  }
  const now = owned(all(POD, r.metadata.namespace), r);
  const ready = now.filter((p) => p.status.conditions?.find((c: Obj) => c.type === 'Ready')?.status === 'True').length;
  const nr = clone(r);
  nr.status = { replicas: now.length, fullyLabeledReplicas: now.length, observedGeneration: nr.metadata.generation ?? 1, ...(ready ? { readyReplicas: ready, availableReplicas: ready } : {}) };
  put(RS, nr);
}

function killPod(p: Obj) {
  event(p, 'Normal', 'Killing', `Stopping container ${p.spec.containers[0].name}`);
  remove(POD, p.metadata.namespace, p.metadata.name);
}

function syncStatefulSet(s: Obj) {
  const ns = s.metadata.namespace;
  const hash = `${s.metadata.name}-${tplHash(s.spec.template)}`;
  const mine = owned(all(POD, ns), s);
  for (const p of mine) {
    const i = Number(p.metadata.name.split('-').pop());
    if (i >= s.spec.replicas || p.metadata.labels['controller-revision-hash'] !== hash) killPod(p);
  }
  for (let i = 0; i < s.spec.replicas; i++) {
    const name = `${s.metadata.name}-${i}`;
    if (one(POD, ns, name)) continue;
    const tpl = clone(s.spec.template);
    for (const v of s.spec.volumeClaimTemplates ?? []) {
      const claim = `${v.metadata.name}-${name}`;
      ensurePvc(ns, claim, v.spec, s.metadata.labels);
      tpl.spec.volumes = [...(tpl.spec.volumes ?? []), { name: v.metadata.name, persistentVolumeClaim: { claimName: claim } }];
    }
    const a = appDef(ns, s.metadata.name);
    makePod(name, ns, tpl, s, { 'controller-revision-hash': hash, 'statefulset.kubernetes.io/pod-name': name, 'apps.kubernetes.io/pod-index': String(i) }, { node: a?.nodes?.[i] });
  }
  const now = owned(all(POD, ns), s);
  const ready = now.filter((p) => p.status.conditions?.find((c: Obj) => c.type === 'Ready')?.status === 'True').length;
  const n = clone(s);
  n.status = { observedGeneration: n.metadata.generation, replicas: now.length, readyReplicas: ready, currentReplicas: now.length, updatedReplicas: now.length, availableReplicas: ready, currentRevision: hash, updateRevision: hash, collisionCount: 0 };
  put(STS, n);
}

function syncDaemonSet(d: Obj) {
  const ns = d.metadata.namespace;
  const gen = String(d.metadata.generation ?? 1);
  const mine = owned(all(POD, ns), d);
  for (const p of mine) if (p.metadata.labels['pod-template-generation'] !== gen) killPod(p);
  for (const n of NODES) {
    if (owned(all(POD, ns), d).some((p) => p.spec.nodeName === n.name)) continue;
    makePod(`${d.metadata.name}-${safeId(hashStr(d.metadata.uid + n.name + gen), 5)}`, ns, d.spec.template, d,
      { 'controller-revision-hash': tplHash(d.spec.template), 'pod-template-generation': gen }, { node: n.name });
  }
  const now = owned(all(POD, ns), d);
  const ready = now.filter((p) => p.status.conditions?.find((c: Obj) => c.type === 'Ready')?.status === 'True').length;
  const x = clone(d);
  x.status = { currentNumberScheduled: now.length, desiredNumberScheduled: NODES.length, numberMisscheduled: 0, numberReady: ready, numberAvailable: ready, updatedNumberScheduled: now.length, observedGeneration: x.metadata.generation };
  put(DS, x);
}

function ensurePvc(ns: string, name: string, spec: Obj, labels: Obj = {}, created = BORN + 600e3) {
  if (one(PVC, ns, name)) return;
  const sc = spec.storageClassName ?? 'standard';
  const ok = !!one('storage.k8s.io/storageclasses', '', sc);
  const vol = `pvc-${uid()}`;
  const pvc = put(PVC, {
    apiVersion: 'v1', kind: 'PersistentVolumeClaim',
    metadata: meta(name, ns, created, { labels, annotations: ok ? { 'pv.kubernetes.io/bind-completed': 'yes', 'volume.kubernetes.io/storage-provisioner': 'rancher.io/local-path' } : {}, finalizers: ['kubernetes.io/pvc-protection'] }),
    spec: { ...clone(spec), storageClassName: sc, ...(ok ? { volumeName: vol } : {}) },
    status: ok ? { phase: 'Bound', accessModes: spec.accessModes, capacity: { storage: spec.resources.requests.storage } } : { phase: 'Pending' },
  });
  if (ok) {
    put('/persistentvolumes', {
      apiVersion: 'v1', kind: 'PersistentVolume',
      metadata: meta(vol, undefined, created + 2000, { annotations: { 'pv.kubernetes.io/provisioned-by': 'rancher.io/local-path' }, finalizers: ['kubernetes.io/pv-protection'] }),
      spec: { accessModes: spec.accessModes, capacity: { storage: spec.resources.requests.storage }, claimRef: { apiVersion: 'v1', kind: 'PersistentVolumeClaim', name, namespace: ns, uid: pvc.metadata.uid }, hostPath: { path: `/var/local-path-provisioner/${vol}_${ns}_${name}`, type: 'DirectoryOrCreate' }, persistentVolumeReclaimPolicy: 'Delete', storageClassName: sc, volumeMode: 'Filesystem' },
      status: { phase: 'Bound' },
    });
  } else {
    event(pvc, 'Warning', 'ProvisioningFailed', `storageclass.storage.k8s.io "${sc}" not found`, 'persistentvolume-controller', Date.now(), 1);
  }
}

const sliceName = new Map<string, string>();
function syncEndpointSlices() {
  for (const s of all(SVC)) {
    if (!s.spec.selector) continue;
    const ns = s.metadata.namespace;
    const name = sliceName.get(s.metadata.uid) ?? `${s.metadata.name}-${safeId(hashStr(s.metadata.uid), 5)}`;
    sliceName.set(s.metadata.uid, name);
    const pods = all(POD, ns).filter((p) => p.status.podIP && matchLabels(s.spec.selector, p.metadata.labels) && p.status.phase !== 'Succeeded');
    const prev = one(EPS, ns, name);
    const sl: Obj = prev ? clone(prev) : {
      apiVersion: 'discovery.k8s.io/v1', kind: 'EndpointSlice', addressType: 'IPv4',
      metadata: meta(name, ns, Date.parse(s.metadata.creationTimestamp) + 1000, {
        generateName: `${s.metadata.name}-`, labels: { 'endpointslice.kubernetes.io/managed-by': 'endpointslice-controller.k8s.io', 'kubernetes.io/service-name': s.metadata.name },
        ownerReferences: [{ apiVersion: 'v1', kind: 'Service', name: s.metadata.name, uid: s.metadata.uid, controller: true, blockOwnerDeletion: true }],
      }),
    };
    sl.endpoints = pods.sort((a, b) => a.metadata.name.localeCompare(b.metadata.name)).map((p) => {
      const ready = p.status.conditions?.find((c: Obj) => c.type === 'Ready')?.status === 'True';
      return { addresses: [p.status.podIP], conditions: { ready, serving: ready, terminating: false }, nodeName: p.spec.nodeName, targetRef: { kind: 'Pod', name: p.metadata.name, namespace: ns, uid: p.metadata.uid }, zone: NODES.find((n) => n.name === p.spec.nodeName)?.zone };
    });
    if (!sl.endpoints.length) sl.endpoints = null;
    sl.ports = s.spec.ports.map((p: Obj) => ({ name: p.name ?? '', port: typeof p.targetPort === 'number' ? p.targetPort : p.port, protocol: p.protocol ?? 'TCP' }));
    put(EPS, sl);
  }
  for (const e of all(EPS)) {
    const owner = e.metadata.ownerReferences?.[0];
    if (owner && !all(SVC, e.metadata.namespace).some((s) => s.metadata.uid === owner.uid)) remove(EPS, e.metadata.namespace, e.metadata.name);
  }
}

let lastTick = 0;
function tick() {
  const now = Date.now();
  lastTick = now;
  for (const d of all(DEP)) syncDeployment(d, []);
  for (const r of all(RS)) if (!r.metadata.ownerReferences?.length) syncReplicaSet(r, []);
  for (const s of all(STS)) syncStatefulSet(s);
  for (const d of all(DS)) syncDaemonSet(d);
  for (const sp of STATIC) if (!one(POD, 'kube-system', `${sp}-demo-control-plane`)) makeStatic(sp, now);
  for (const p of all(POD)) {
    const L = lives.get(p.metadata.uid);
    if (!L) continue;
    const n = clone(p);
    n.status = podStatus(n, L, now);
    const rc = n.status.containerStatuses?.[0]?.restartCount ?? 0;
    if (rc > L.seen && L.seen >= 0) {
      if (L.fault === 'crash') event(p, 'Warning', 'BackOff', `Back-off restarting failed container ${p.spec.containers[0].name} in pod ${p.metadata.name}_${p.metadata.namespace}(${p.metadata.uid})`);
      if (L.fault === 'oom') {
        const node = one(NODE, '', L.node);
        if (node) event(node, 'Warning', 'SystemOOM', `System OOM encountered, victim process: notifications, pid: ${20000 + (rc * 137) % 9000}`, 'kubelet');
        event(p, 'Normal', 'Pulled', `Container image "${p.spec.containers[0].image}" already present on machine`);
        event(p, 'Normal', 'Started', `Started container ${p.spec.containers[0].name}`);
      }
    }
    L.seen = rc;
    const ph = `${n.status.phase}|${n.status.containerStatuses?.[0]?.state?.waiting?.reason ?? ''}`;
    if (L.fault === 'pull' && ph !== L.phaseSeen && L.phaseSeen) {
      const img = p.spec.containers[0].image;
      if (ph.endsWith('ImagePullBackOff')) { event(p, 'Normal', 'BackOff', `Back-off pulling image "${img}"`); event(p, 'Warning', 'Failed', 'Error: ImagePullBackOff'); }
      else { event(p, 'Normal', 'Pulling', `Pulling image "${img}"`); event(p, 'Warning', 'Failed', 'Error: ErrImagePull'); }
    }
    if (L.fault === 'unbound' && Math.floor(now / 60e3) !== Math.floor((now - 2000) / 60e3)) event(p, 'Warning', 'FailedScheduling', n.status.conditions[0].message, 'default-scheduler');
    L.phaseSeen = ph;
    put(POD, n);
  }
  const w2 = one(NODE, '', 'demo-worker-2');
  if (w2 && Math.floor(now / 90e3) !== Math.floor((now - 2000) / 90e3)) event(w2, 'Warning', 'EvictionThresholdMet', 'Attempting to reclaim memory', 'kubelet');
  syncEndpointSlices();
}

const STATIC = ['etcd', 'kube-apiserver', 'kube-controller-manager', 'kube-scheduler'];
const STATIC_IMG: Record<string, string> = { etcd: 'registry.k8s.io/etcd:3.5.15-0', 'kube-apiserver': 'registry.k8s.io/kube-apiserver:v1.31.2', 'kube-controller-manager': 'registry.k8s.io/kube-controller-manager:v1.31.2', 'kube-scheduler': 'registry.k8s.io/kube-scheduler:v1.31.2' };
const STATIC_USE: Record<string, [number, number]> = { etcd: [45, 95], 'kube-apiserver': [110, 420], 'kube-controller-manager': [30, 70], 'kube-scheduler': [8, 30] };
function makeStatic(name: string, created: number) {
  const node = one(NODE, '', 'demo-control-plane');
  const port = { etcd: 2381, 'kube-apiserver': 6443, 'kube-controller-manager': 10257, 'kube-scheduler': 10259 }[name]!;
  const tpl = {
    metadata: { labels: { component: name, tier: 'control-plane' }, annotations: { 'kubernetes.io/config.source': 'file', 'kubernetes.io/config.mirror': safeId(hashStr(name), 32) } },
    spec: { containers: [{ name, image: STATIC_IMG[name], command: [name], resources: { requests: { cpu: name === 'kube-apiserver' ? '250m' : '100m' } }, ports: [{ containerPort: port, name: 'probe-port', protocol: 'TCP' }] }], hostNetwork: true, priorityClassName: 'system-node-critical', tolerations: [{ operator: 'Exists', effect: 'NoExecute' }] },
  };
  makePod(`${name}-demo-control-plane`, 'kube-system', tpl, node, {}, { created, node: 'demo-control-plane' });
}

// ── Initial state ──

function svcFor(a: App, created: number) {
  if (a.svc === false || a.kind === 'DaemonSet' && !a.svc) return;
  const name = typeof a.svc === 'string' ? a.svc : a.name;
  const tpl = podTemplate(a);
  const ip = name === 'kube-dns' ? '10.96.0.10' : `10.96.${(hashStr(name) % 200) + 20}.${(hashStr(a.ns + name) % 240) + 10}`;
  const headless = a.host || a.kind === 'StatefulSet' && a.name === 'alertmanager';
  const ports = a.port === 53
    ? [{ name: 'dns', port: 53, protocol: 'UDP', targetPort: 53 }, { name: 'dns-tcp', port: 53, protocol: 'TCP', targetPort: 53 }, { name: 'metrics', port: 9153, protocol: 'TCP', targetPort: 9153 }]
    : [{ name: a.svcPort === 443 ? 'https' : 'http', port: a.svcPort ?? a.port, protocol: 'TCP', targetPort: a.port }];
  const lb = a.name === 'frontend';
  put(SVC, {
    apiVersion: 'v1', kind: 'Service',
    metadata: meta(name, a.ns, created, { labels: { app: a.name, ...(name === 'kube-dns' ? { 'k8s-app': 'kube-dns', 'kubernetes.io/name': 'CoreDNS' } : {}) } }),
    spec: {
      type: lb ? 'LoadBalancer' : 'ClusterIP', clusterIP: headless ? 'None' : ip, clusterIPs: [headless ? 'None' : ip], ipFamilies: ['IPv4'], ipFamilyPolicy: 'SingleStack',
      ports: lb ? ports.map((p) => ({ ...p, nodePort: 31080 })) : ports, selector: selOf(tpl), sessionAffinity: 'None', internalTrafficPolicy: 'Cluster', ...(lb ? { externalTrafficPolicy: 'Cluster', allocateLoadBalancerNodePorts: true } : {}),
    },
    status: { loadBalancer: lb ? { ingress: [{ ip: '172.18.255.200', ipMode: 'VIP' }] } : {} },
  });
}

function init() {
  const nss: [string, number, Obj?][] = [['default', BORN], ['kube-node-lease', BORN], ['kube-public', BORN], ['kube-system', BORN], ['local-path-storage', BORN + 120e3], ['monitoring', BORN + 3600e3], ['shop', BORN + 2 * 3600e3, { 'app.kubernetes.io/part-of': 'demo-shop', team: 'shop' }]];
  for (const [n, t, l] of nss) put(NS, { apiVersion: 'v1', kind: 'Namespace', metadata: meta(n, undefined, t, { labels: { 'kubernetes.io/metadata.name': n, ...(l ?? {}) } }), spec: { finalizers: ['kubernetes'] }, status: { phase: 'Active' } });
  for (const n of NODES) makeNode(n);
  put('storage.k8s.io/storageclasses', { apiVersion: 'storage.k8s.io/v1', kind: 'StorageClass', metadata: meta('standard', undefined, BORN + 120e3, { annotations: { 'storageclass.kubernetes.io/is-default-class': 'true' } }), provisioner: 'rancher.io/local-path', reclaimPolicy: 'Delete', volumeBindingMode: 'WaitForFirstConsumer' });
  for (const [ns, t] of nss) {
    put('/serviceaccounts', { apiVersion: 'v1', kind: 'ServiceAccount', metadata: meta('default', ns, t) });
    put('/configmaps', { apiVersion: 'v1', kind: 'ConfigMap', metadata: meta('kube-root-ca.crt', ns, t, { annotations: { 'kubernetes.io/description': 'Contains a CA bundle that can be used to verify the kube-apiserver when using internal endpoints such as the internal service IP or kubernetes.default.svc. No other usage is guaranteed across distributions of Kubernetes clusters.' } }), data: { 'ca.crt': '-----BEGIN CERTIFICATE-----\nMIIDBTCCAe2gAwIBAgIIDEMOdemoDEMOwDQYJKoZIhvcNAQELBQAwFTETMBEGA1UE\n(demo: not a real certificate)\n-----END CERTIFICATE-----\n' } });
  }
  put(SVC, { apiVersion: 'v1', kind: 'Service', metadata: meta('kubernetes', 'default', BORN, { labels: { component: 'apiserver', provider: 'kubernetes' } }), spec: { type: 'ClusterIP', clusterIP: '10.96.0.1', clusterIPs: ['10.96.0.1'], ports: [{ name: 'https', port: 443, protocol: 'TCP', targetPort: 6443 }], sessionAffinity: 'None', ipFamilies: ['IPv4'], ipFamilyPolicy: 'SingleStack', internalTrafficPolicy: 'Cluster' }, status: { loadBalancer: {} } });
  put(EPS, { apiVersion: 'discovery.k8s.io/v1', kind: 'EndpointSlice', addressType: 'IPv4', metadata: meta('kubernetes', 'default', BORN, { labels: { 'kubernetes.io/service-name': 'kubernetes', 'endpointslice.kubernetes.io/managed-by': 'endpointslice-controller.k8s.io' } }), endpoints: [{ addresses: ['172.18.0.2'], conditions: { ready: true, serving: true, terminating: false } }], ports: [{ name: 'https', port: 6443, protocol: 'TCP' }] });

  // the claim grafana waits for: its storage class does not exist
  ensurePvc('monitoring', 'grafana-storage', { accessModes: ['ReadWriteOnce'], storageClassName: 'fast-ssd', resources: { requests: { storage: '5Gi' } }, volumeMode: 'Filesystem' }, { app: 'grafana' }, NOW0 - 2 * 3600e3);

  for (const a of APPS) {
    makeWorkload(a);
    svcFor(a, a.born ?? BORN + 5 * 60e3 + hashStr(a.name) % 3600e3);
  }
  // Pods: created in the past, so restarts and ages look lived-in
  for (const d of all(DEP)) {
    const a = appDef(d.metadata.namespace, d.metadata.name)!;
    const hash = tplHash(d.spec.template);
    const tpl = clone(d.spec.template);
    tpl.metadata.labels = { ...tpl.metadata.labels, 'pod-template-hash': hash };
    const created = Date.parse(d.metadata.creationTimestamp);
    const rs = put(RS, {
      apiVersion: 'apps/v1', kind: 'ReplicaSet',
      metadata: meta(`${d.metadata.name}-${hash}`, d.metadata.namespace, created + 1000, {
        labels: { ...tpl.metadata.labels }, annotations: { 'deployment.kubernetes.io/desired-replicas': String(d.spec.replicas), 'deployment.kubernetes.io/max-replicas': String(d.spec.replicas + 1), 'deployment.kubernetes.io/revision': '1' },
        ownerReferences: [{ apiVersion: 'apps/v1', kind: 'Deployment', name: d.metadata.name, uid: d.metadata.uid, controller: true, blockOwnerDeletion: true }], generation: 1,
      }),
      spec: { replicas: d.spec.replicas, selector: { matchLabels: { ...d.spec.selector.matchLabels, 'pod-template-hash': hash } }, template: tpl }, status: {},
    }, true);
    for (let i = 0; i < d.spec.replicas; i++) {
      const ago = a.name === 'payments-worker' ? 3 * 3600e3 + 600e3 : a.name === 'notifications' ? 21 * 3600e3 + i * 7200e3 : a.name === 'cart' ? 52 * 60e3 + i * 30e3 : a.born ? NOW0 - a.born - 60e3 : 4 * 86400e3 + (i * 7 + hashStr(a.name)) % 5 * 3600e3;
      const base = a.name === 'payments-worker' ? 41 : a.name === 'notifications' ? 6 + i * 3 : a.name === 'search' && i === 1 ? 2 : 0;
      makePod(`${rs.metadata.name}-${safeId(hashStr(a.name) + i * 101, 5)}`, d.metadata.namespace, tpl, rs, {}, { created: NOW0 - ago, node: a.nodes?.[i] ?? (i % 2 ? 'demo-worker-2' : 'demo-worker-1'), base });
    }
  }
  for (const sp of STATIC) makeStatic(sp, BORN + 30e3);
  // A cron job and its last two runs
  const cj = put('batch/cronjobs', { apiVersion: 'batch/v1', kind: 'CronJob', metadata: meta('cart-cleanup', 'shop', BORN + 3 * 3600e3, { labels: { app: 'cart-cleanup' } }), spec: { schedule: '0 * * * *', concurrencyPolicy: 'Forbid', suspend: false, successfulJobsHistoryLimit: 2, failedJobsHistoryLimit: 1, jobTemplate: { spec: { backoffLimit: 2, template: { spec: { restartPolicy: 'OnFailure', containers: [{ name: 'cleanup', image: 'ghcr.io/demo-shop/cart:2.3.1', args: ['cleanup', '--older-than=24h'] }] } } } } }, status: { lastScheduleTime: iso(Math.floor(NOW0 / 3600e3) * 3600e3), lastSuccessfulTime: iso(Math.floor(NOW0 / 3600e3) * 3600e3 + 16e3) } });
  for (const h of [1, 0]) {
    const at = Math.floor(NOW0 / 3600e3) * 3600e3 - h * 3600e3;
    const jn = `cart-cleanup-${Math.floor(at / 60e3)}`;
    const job = put('batch/jobs', { apiVersion: 'batch/v1', kind: 'Job', metadata: meta(jn, 'shop', at, { labels: { 'batch.kubernetes.io/job-name': jn, 'job-name': jn }, ownerReferences: [{ apiVersion: 'batch/v1', kind: 'CronJob', name: 'cart-cleanup', uid: cj.metadata.uid, controller: true, blockOwnerDeletion: true }] }), spec: { backoffLimit: 2, completions: 1, parallelism: 1, template: clone(cj.spec.jobTemplate.spec.template) }, status: { startTime: iso(at), completionTime: iso(at + 16e3), succeeded: 1, ready: 0, terminating: 0, conditions: [{ type: 'Complete', status: 'True', lastProbeTime: iso(at + 16e3), lastTransitionTime: iso(at + 16e3) }] } });
    const p = makePod(`${jn}-${safeId(at, 5)}`, 'shop', { metadata: { labels: { 'batch.kubernetes.io/job-name': jn, 'job-name': jn } }, spec: { ...clone(cj.spec.jobTemplate.spec.template.spec), restartPolicy: 'OnFailure' } }, job, {}, { created: at, node: 'demo-worker-1' });
    lives.get(p.metadata.uid)!.fault = 'done';
  }
  // Network: redis only accepts "cache clients"; cart lacks the label (the bug to find)
  put(NP, { apiVersion: 'networking.k8s.io/v1', kind: 'NetworkPolicy', metadata: meta('redis-allow-cache-clients', 'shop', NOW0 - 55 * 60e3, { labels: { app: 'redis' }, annotations: { 'demo.duvoux.net/note': 'only pods labelled role=cache-client may reach redis' } }), spec: { podSelector: { matchLabels: { app: 'redis' } }, policyTypes: ['Ingress'], ingress: [{ from: [{ podSelector: { matchLabels: { role: 'cache-client' } } }], ports: [{ protocol: 'TCP', port: 6379 }] }] } });
  put(NP, { apiVersion: 'networking.k8s.io/v1', kind: 'NetworkPolicy', metadata: meta('allow-prometheus-scrape', 'monitoring', BORN + 3600e3), spec: { podSelector: {}, policyTypes: ['Ingress'], ingress: [{ from: [{ namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'monitoring' } } }] }] } });
  put('networking.k8s.io/ingresses', { apiVersion: 'networking.k8s.io/v1', kind: 'Ingress', metadata: meta('frontend', 'shop', BORN + 2 * 3600e3 + 600e3, { annotations: { 'nginx.ingress.kubernetes.io/ssl-redirect': 'false' } }), spec: { ingressClassName: 'nginx', rules: [{ host: 'shop.demo.local', http: { paths: [{ path: '/', pathType: 'Prefix', backend: { service: { name: 'frontend', port: { number: 80 } } } }] } }] }, status: { loadBalancer: { ingress: [{ ip: '172.18.255.200' }] } } });
  put('/configmaps', { apiVersion: 'v1', kind: 'ConfigMap', metadata: meta('frontend-config', 'shop', BORN + 2 * 3600e3), data: { 'FEATURE_NEW_CHECKOUT': 'true', 'CACHE_TTL': '30s', 'config.yaml': 'server:\n  port: 8080\n  readTimeout: 5s\ncatalog:\n  url: http://catalog:8080\n' } });
  put('/configmaps', { apiVersion: 'v1', kind: 'ConfigMap', metadata: meta('prometheus-config', 'monitoring', BORN + 3600e3), data: { 'prometheus.yml': 'global:\n  scrape_interval: 15s\nscrape_configs:\n  - job_name: node-exporter\n    kubernetes_sd_configs:\n      - role: node\n  - job_name: shop\n    kubernetes_sd_configs:\n      - role: pod\n        namespaces:\n          names: [shop]\n' } });
  put('/serviceaccounts', { apiVersion: 'v1', kind: 'ServiceAccount', metadata: meta('prometheus', 'monitoring', BORN + 3600e3) });
  put('apiextensions.k8s.io/customresourcedefinitions', {
    apiVersion: 'apiextensions.k8s.io/v1', kind: 'CustomResourceDefinition', metadata: meta('featureflags.shop.demo.io', undefined, BORN + 2 * 3600e3),
    spec: { group: 'shop.demo.io', names: { kind: 'FeatureFlag', listKind: 'FeatureFlagList', plural: 'featureflags', singular: 'featureflag', shortNames: ['ff'] }, scope: 'Namespaced', versions: [{ name: 'v1', served: true, storage: true, schema: { openAPIV3Schema: { type: 'object', properties: { spec: { type: 'object', properties: { enabled: { type: 'boolean' }, rollout: { type: 'integer', minimum: 0, maximum: 100 }, description: { type: 'string' } } } } } }, additionalPrinterColumns: [{ name: 'Enabled', type: 'boolean', jsonPath: '.spec.enabled' }, { name: 'Rollout', type: 'integer', jsonPath: '.spec.rollout' }, { name: 'Age', type: 'date', jsonPath: '.metadata.creationTimestamp' }] }] },
    status: { acceptedNames: { kind: 'FeatureFlag', plural: 'featureflags' }, storedVersions: ['v1'], conditions: [{ type: 'Established', status: 'True', reason: 'InitialNamesAccepted', message: 'the initial names have been accepted', lastTransitionTime: iso(BORN + 2 * 3600e3) }] },
  });
  for (const [n, en, r, d] of [['new-checkout', true, 25, 'one-page checkout'], ['dark-mode', false, 0, 'dark theme on the storefront'], ['free-shipping-banner', true, 100, 'banner over 50 €']] as [string, boolean, number, string][]) {
    put('shop.demo.io/featureflags', { apiVersion: 'shop.demo.io/v1', kind: 'FeatureFlag', metadata: meta(n, 'shop', BORN + 3 * 86400e3 + hashStr(n) % 86400e3, { generation: 1 }), spec: { enabled: en, rollout: r, description: d } });
  }
  tick();
  // History of warnings that happened before the page opened
  const pw = all(POD, 'shop').find((p) => p.metadata.name.startsWith('payments-worker-'));
  if (pw) event(pw, 'Warning', 'BackOff', `Back-off restarting failed container payments-worker in pod ${pw.metadata.name}_shop(${pw.metadata.uid})`, 'kubelet', NOW0 - 40e3, 812, NOW0 - 3 * 3600e3);
  const w2 = one(NODE, '', 'demo-worker-2');
  if (w2) {
    event(w2, 'Normal', 'NodeHasInsufficientMemory', 'Node demo-worker-2 status is now: NodeHasInsufficientMemory', 'kubelet', NOW0 - 47 * 60e3);
    event(w2, 'Warning', 'EvictionThresholdMet', 'Attempting to reclaim memory', 'kubelet', NOW0 - 3 * 60e3, 19, NOW0 - 47 * 60e3);
    event(w2, 'Warning', 'SystemOOM', 'System OOM encountered, victim process: notifications, pid: 28731', 'kubelet', NOW0 - 9 * 60e3, 6, NOW0 - 20 * 3600e3);
  }
  const rec = all(POD, 'shop').find((p) => p.metadata.name.startsWith('recommendations-'));
  if (rec) {
    const img = rec.spec.containers[0].image;
    event(rec, 'Normal', 'Scheduled', `Successfully assigned shop/${rec.metadata.name} to ${rec.spec.nodeName}`, 'default-scheduler', NOW0 - 26 * 60e3);
    event(rec, 'Normal', 'Pulling', `Pulling image "${img}"`, 'kubelet', NOW0 - 60e3, 9, NOW0 - 26 * 60e3);
    event(rec, 'Warning', 'Failed', `Failed to pull image "${img}": rpc error: code = NotFound desc = failed to pull and unpack image "${img}": failed to resolve reference "${img}": ${img}: not found`, 'kubelet', NOW0 - 60e3, 9, NOW0 - 26 * 60e3);
    event(rec, 'Warning', 'Failed', 'Error: ErrImagePull', 'kubelet', NOW0 - 60e3, 9, NOW0 - 26 * 60e3);
    event(rec, 'Normal', 'BackOff', `Back-off pulling image "${img}"`, 'kubelet', NOW0 - 20e3, 104, NOW0 - 26 * 60e3);
    event(rec, 'Warning', 'Failed', 'Error: ImagePullBackOff', 'kubelet', NOW0 - 20e3, 104, NOW0 - 26 * 60e3);
  }
  for (const d of all(DEP, 'shop')) event(d, 'Normal', 'ScalingReplicaSet', `Scaled up replica set ${d.metadata.name}-${tplHash(d.spec.template)} to ${d.spec.replicas}`, 'deployment-controller', Date.parse(d.metadata.creationTimestamp) + 1000);
  changes.length = 0;
}

let started = false;
function start() {
  if (started) return;
  started = true;
  booting = true;
  try { init(); } finally { booting = false; }
  setInterval(tick, 2000);
}

// ── Selectors ──

function matchLabels(sel: Obj, labels: Obj = {}): boolean {
  for (const [k, v] of Object.entries(sel ?? {})) if (labels[k] !== v) return false;
  return true;
}
export function matchSelector(sel: Obj, labels: Obj = {}): boolean {
  if (!sel) return false;
  if (!matchLabels(sel.matchLabels, labels)) return false;
  for (const e of sel.matchExpressions ?? []) {
    const has = e.key in labels;
    if (e.operator === 'In' && !(has && e.values.includes(labels[e.key]))) return false;
    if (e.operator === 'NotIn' && has && e.values.includes(labels[e.key])) return false;
    if (e.operator === 'Exists' && !has) return false;
    if (e.operator === 'DoesNotExist' && has) return false;
  }
  return true;
}
function labelSel(q: string): (l: Obj) => boolean {
  const parts: string[] = [];
  let depth = 0, cur = '';
  for (const ch of q) {
    if (ch === '(') depth++;
    if (ch === ')') depth--;
    if (ch === ',' && !depth) { parts.push(cur); cur = ''; } else cur += ch;
  }
  if (cur) parts.push(cur);
  const tests = parts.map((p) => p.trim()).filter(Boolean).map((p): ((l: Obj) => boolean) => {
    let m;
    if ((m = /^(\S+)\s+(in|notin)\s*\((.*)\)$/.exec(p))) {
      const [, k, op, vs] = m;
      const set = vs.split(',').map((x) => x.trim());
      return op === 'in' ? (l) => k in l && set.includes(l[k]) : (l) => !(k in l) || !set.includes(l[k]);
    }
    if ((m = /^([^=!]+)!=(.*)$/.exec(p))) { const [, k, v] = m; return (l) => l[k.trim()] !== v.trim(); }
    if ((m = /^([^=!]+)==?(.*)$/.exec(p))) { const [, k, v] = m; return (l) => l[k.trim()] === v.trim(); }
    if (p.startsWith('!')) return (l) => !(p.slice(1) in l);
    return (l) => p in l;
  });
  return (l) => tests.every((t) => t(l ?? {}));
}
function fieldSel(q: string): (o: Obj) => boolean {
  const tests = q.split(',').filter(Boolean).map((p) => {
    const m = /^([^=!]+)(!=|==|=)(.*)$/.exec(p.trim());
    if (!m) return () => true;
    const [, path, op, v] = m;
    return (o: Obj) => {
      const got = String(path.split('.').reduce((x: Obj, k) => x?.[k], o) ?? '');
      return op === '!=' ? got !== v : got === v;
    };
  });
  return (o) => tests.every((t) => t(o));
}

// ── Tables (the columns kubectl get shows) ──

interface Col { name: string; type: string; format: string; priority: number; description: string }
const col = (name: string, priority = 0, type = 'string', format = ''): Col => ({ name, type, format, priority, description: '' });
const NAME = () => col('Name', 0, 'string', 'name');
const AGE = () => col('Age', 0, 'string', '');
const ago = (ts?: string) => (ts ? age(ts) : '<unknown>');
const none = (v: unknown) => (v === undefined || v === null || v === '' ? '<none>' : String(v));
const selStr = (s: Obj) => (s && Object.keys(s).length ? Object.entries(s).map(([k, v]) => `${k}=${v}`).join(',') : '<none>');
const ready = (o: Obj) => o.status?.conditions?.find((c: Obj) => c.type === 'Ready')?.status === 'True';

function podCells(p: Obj): unknown[] {
  const cs: Obj[] = p.status?.containerStatuses ?? [];
  const n = p.spec.containers.length;
  let reason = p.status?.reason || p.status?.phase || 'Unknown';
  let restarts = 0, lastRestart = '';
  for (const c of cs) {
    restarts += c.restartCount ?? 0;
    if (c.lastState?.terminated?.finishedAt) lastRestart = c.lastState.terminated.finishedAt;
    if (c.state?.waiting?.reason) reason = c.state.waiting.reason;
    else if (c.state?.terminated?.reason) reason = c.state.terminated.reason;
  }
  if (reason === 'Running' && cs.some((c) => c.state?.waiting)) reason = cs.find((c) => c.state?.waiting)!.state.waiting.reason;
  if (p.metadata.deletionTimestamp) reason = 'Terminating';
  const r = cs.filter((c) => c.ready).length;
  return [p.metadata.name, `${r}/${n}`, reason, lastRestart ? `${restarts} (${age(lastRestart)} ago)` : restarts, ago(p.metadata.creationTimestamp), none(p.status?.podIP), none(p.spec.nodeName), '<none>', '<none>'];
}

const ports = (s: Obj) => (s.spec.ports ?? []).map((p: Obj) => `${p.port}${p.nodePort ? `:${p.nodePort}` : ''}/${p.protocol ?? 'TCP'}`).join(',') || '<none>';
const images = (t: Obj) => t.spec.containers.map((c: Obj) => c.image).join(',');
const cnames = (t: Obj) => t.spec.containers.map((c: Obj) => c.name).join(',');

function tableOf(k: Kind, items: Obj[]): { cols: Col[]; cells: (o: Obj) => unknown[] } {
  switch (k.resource === 'nodes' && k.group === '' ? 'nodes' : `${k.group}/${k.resource}`) {
    case '/pods': return { cols: [NAME(), col('Ready'), col('Status'), col('Restarts', 0, 'string'), AGE(), col('IP', 1), col('Node', 1), col('Nominated Node', 1), col('Readiness Gates', 1)], cells: podCells };
    case 'apps/deployments': return {
      cols: [NAME(), col('Ready'), col('Up-to-date', 0, 'integer'), col('Available', 0, 'integer'), AGE(), col('Containers', 1), col('Images', 1), col('Selector', 1)],
      cells: (d) => [d.metadata.name, `${d.status?.readyReplicas ?? 0}/${d.spec.replicas}`, d.status?.updatedReplicas ?? 0, d.status?.availableReplicas ?? 0, ago(d.metadata.creationTimestamp), cnames(d.spec.template), images(d.spec.template), selStr(d.spec.selector.matchLabels)],
    };
    case 'apps/replicasets': return {
      cols: [NAME(), col('Desired', 0, 'integer'), col('Current', 0, 'integer'), col('Ready', 0, 'integer'), AGE(), col('Containers', 1), col('Images', 1), col('Selector', 1)],
      cells: (r) => [r.metadata.name, r.spec.replicas, r.status?.replicas ?? 0, r.status?.readyReplicas ?? 0, ago(r.metadata.creationTimestamp), cnames(r.spec.template), images(r.spec.template), selStr(r.spec.selector.matchLabels)],
    };
    case 'apps/statefulsets': return {
      cols: [NAME(), col('Ready'), AGE(), col('Containers', 1), col('Images', 1)],
      cells: (s) => [s.metadata.name, `${s.status?.readyReplicas ?? 0}/${s.spec.replicas}`, ago(s.metadata.creationTimestamp), cnames(s.spec.template), images(s.spec.template)],
    };
    case 'apps/daemonsets': return {
      cols: [NAME(), col('Desired', 0, 'integer'), col('Current', 0, 'integer'), col('Ready', 0, 'integer'), col('Up-to-date', 0, 'integer'), col('Available', 0, 'integer'), col('Node Selector'), AGE(), col('Containers', 1), col('Images', 1), col('Selector', 1)],
      cells: (d) => [d.metadata.name, d.status?.desiredNumberScheduled ?? 0, d.status?.currentNumberScheduled ?? 0, d.status?.numberReady ?? 0, d.status?.updatedNumberScheduled ?? 0, d.status?.numberAvailable ?? 0, selStr(d.spec.template.spec.nodeSelector), ago(d.metadata.creationTimestamp), cnames(d.spec.template), images(d.spec.template), selStr(d.spec.selector.matchLabels)],
    };
    case '/services': return {
      cols: [NAME(), col('Type'), col('Cluster-IP'), col('External-IP'), col('Port(s)'), AGE(), col('Selector', 1)],
      cells: (s) => [s.metadata.name, s.spec.type, s.spec.clusterIP, s.status?.loadBalancer?.ingress?.map((i: Obj) => i.ip).join(',') || (s.spec.type === 'LoadBalancer' ? '<pending>' : '<none>'), ports(s), ago(s.metadata.creationTimestamp), selStr(s.spec.selector)],
    };
    case 'nodes': return {
      cols: [NAME(), col('Status'), col('Roles'), AGE(), col('Version'), col('Internal-IP', 1), col('External-IP', 1), col('OS-Image', 1), col('Kernel-Version', 1), col('Container-Runtime', 1)],
      cells: (n) => [n.metadata.name, (ready(n) ? 'Ready' : 'NotReady') + (n.spec.unschedulable ? ',SchedulingDisabled' : ''), Object.keys(n.metadata.labels).filter((l) => l.startsWith('node-role.kubernetes.io/')).map((l) => l.split('/')[1]).join(',') || '<none>', ago(n.metadata.creationTimestamp), n.status.nodeInfo.kubeletVersion, n.status.addresses.find((a: Obj) => a.type === 'InternalIP')?.address, '<none>', n.status.nodeInfo.osImage, n.status.nodeInfo.kernelVersion, n.status.nodeInfo.containerRuntimeVersion],
    };
    case '/namespaces': return { cols: [NAME(), col('Status'), AGE()], cells: (n) => [n.metadata.name, n.status.phase, ago(n.metadata.creationTimestamp)] };
    case '/events': return {
      cols: [col('Last Seen'), col('Type'), col('Reason'), col('Object'), col('Subobject', 1), col('Source', 1), col('Message'), col('First Seen', 1), col('Count', 1, 'integer'), col('Name', 1, 'string', 'name')],
      cells: (e) => [age(e.lastTimestamp), e.type, e.reason, `${e.involvedObject.kind.toLowerCase()}/${e.involvedObject.name}`, e.involvedObject.fieldPath ?? '', `${e.source?.component ?? ''}${e.source?.host ? `, ${e.source.host}` : ''}`, e.message, age(e.firstTimestamp), e.count, e.metadata.name],
    };
    case '/configmaps': return { cols: [NAME(), col('Data', 0, 'integer'), AGE()], cells: (c) => [c.metadata.name, Object.keys(c.data ?? {}).length, ago(c.metadata.creationTimestamp)] };
    case '/serviceaccounts': return { cols: [NAME(), col('Secrets', 0, 'integer'), AGE()], cells: (c) => [c.metadata.name, 0, ago(c.metadata.creationTimestamp)] };
    case '/persistentvolumeclaims': return {
      cols: [NAME(), col('Status'), col('Volume'), col('Capacity'), col('Access Modes'), col('StorageClass'), col('VolumeAttributesClass'), AGE(), col('VolumeMode', 1)],
      cells: (c) => [c.metadata.name, c.status.phase, c.spec.volumeName ?? '', c.status.capacity?.storage ?? '', (c.status.accessModes ?? []).map((m: string) => m.replace('ReadWriteOnce', 'RWO')).join(','), c.spec.storageClassName, '<unset>', ago(c.metadata.creationTimestamp), c.spec.volumeMode],
    };
    case '/persistentvolumes': return {
      cols: [NAME(), col('Capacity'), col('Access Modes'), col('Reclaim Policy'), col('Status'), col('Claim'), col('StorageClass'), col('VolumeAttributesClass'), col('Reason'), AGE()],
      cells: (v) => [v.metadata.name, v.spec.capacity.storage, 'RWO', v.spec.persistentVolumeReclaimPolicy, v.status.phase, `${v.spec.claimRef?.namespace}/${v.spec.claimRef?.name}`, v.spec.storageClassName, '<unset>', '', ago(v.metadata.creationTimestamp)],
    };
    case 'batch/jobs': return {
      cols: [NAME(), col('Status'), col('Completions'), col('Duration'), AGE(), col('Containers', 1), col('Images', 1)],
      cells: (j) => [j.metadata.name, j.status?.succeeded ? 'Complete' : 'Running', `${j.status?.succeeded ?? 0}/${j.spec.completions}`, j.status?.completionTime ? `${Math.round((Date.parse(j.status.completionTime) - Date.parse(j.status.startTime)) / 1000)}s` : '', ago(j.metadata.creationTimestamp), cnames(j.spec.template), images(j.spec.template)],
    };
    case 'batch/cronjobs': return {
      cols: [NAME(), col('Schedule'), col('Timezone'), col('Suspend', 0, 'boolean'), col('Active', 0, 'integer'), col('Last Schedule'), AGE()],
      cells: (c) => [c.metadata.name, c.spec.schedule, '<none>', c.spec.suspend, 0, c.status?.lastScheduleTime ? age(c.status.lastScheduleTime) : '<none>', ago(c.metadata.creationTimestamp)],
    };
    case 'networking.k8s.io/networkpolicies': return { cols: [NAME(), col('Pod-Selector'), AGE()], cells: (n) => [n.metadata.name, selStr(n.spec.podSelector?.matchLabels), ago(n.metadata.creationTimestamp)] };
    case 'networking.k8s.io/ingresses': return {
      cols: [NAME(), col('Class'), col('Hosts'), col('Address'), col('Ports'), AGE()],
      cells: (i) => [i.metadata.name, i.spec.ingressClassName ?? '<none>', i.spec.rules.map((r: Obj) => r.host).join(','), i.status?.loadBalancer?.ingress?.map((x: Obj) => x.ip).join(',') ?? '', '80', ago(i.metadata.creationTimestamp)],
    };
    case 'discovery.k8s.io/endpointslices': return {
      cols: [NAME(), col('AddressType'), col('Ports'), col('Endpoints'), AGE()],
      cells: (e) => [e.metadata.name, e.addressType, (e.ports ?? []).map((p: Obj) => p.port).join(',') || '<unset>', (e.endpoints ?? []).flatMap((x: Obj) => x.addresses).slice(0, 3).join(',') + ((e.endpoints?.length ?? 0) > 3 ? ` + ${e.endpoints.length - 3} more...` : '') || '<unset>', ago(e.metadata.creationTimestamp)],
    };
    case 'storage.k8s.io/storageclasses': return {
      cols: [NAME(), col('Provisioner'), col('ReclaimPolicy'), col('VolumeBindingMode'), col('AllowVolumeExpansion', 0, 'boolean'), AGE()],
      cells: (s) => [s.metadata.name + (s.metadata.annotations?.['storageclass.kubernetes.io/is-default-class'] === 'true' ? ' (default)' : ''), s.provisioner, s.reclaimPolicy, s.volumeBindingMode, !!s.allowVolumeExpansion, ago(s.metadata.creationTimestamp)],
    };
    case 'apiextensions.k8s.io/customresourcedefinitions': return { cols: [NAME(), col('Created At', 0, 'date')], cells: (c) => [c.metadata.name, c.metadata.creationTimestamp] };
    case 'shop.demo.io/featureflags': return { cols: [NAME(), col('Enabled', 0, 'boolean'), col('Rollout', 0, 'integer'), AGE()], cells: (f) => [f.metadata.name, f.spec.enabled, f.spec.rollout, ago(f.metadata.creationTimestamp)] };
  }
  void items;
  return { cols: [NAME(), AGE()], cells: (o) => [o.metadata.name, ago(o.metadata.creationTimestamp)] };
}

const rowOf = (t: ReturnType<typeof tableOf>, o: Obj) => ({ cells: t.cells(o), object: { kind: 'PartialObjectMetadata', apiVersion: 'meta.k8s.io/v1', metadata: clean(o).metadata } });
function clean(o: Obj) {
  const c = clone(o);
  delete c._k; delete c._avail;
  return c;
}

// ── Metrics ──

function usage(p: Obj, now: number): [number, number] {
  const L = lives.get(p.metadata.uid);
  const st = p.status;
  if (!L || st.phase !== 'Running' || !st.containerStatuses?.[0]?.state?.running) return [0, 0];
  const a = appDef(p.metadata.namespace, p.metadata.ownerReferences?.[0]?.kind === 'ReplicaSet' ? p.metadata.ownerReferences[0].name.replace(/-[^-]+$/, '') : p.metadata.ownerReferences?.[0]?.name ?? '');
  const base: [number, number] = STATIC_USE[p.metadata.labels?.component] ?? a?.use ?? [10, 40];
  const ph = hashStr(p.metadata.uid) % 1000;
  const w = 1 + 0.25 * Math.sin(now / 9000 + ph) + 0.1 * Math.sin(now / 2300 + ph * 3);
  let mem = base[1];
  if (L.fault === 'oom') mem = 60 + 66 * Math.min(1, ((now - lastStart(L, now)) / OOM_T));
  if (L.fault === 'crash') mem = 18;
  return [Math.max(1, base[0] * w), mem * (1 + 0.03 * Math.sin(now / 20000 + ph))];
}
function nodeMetrics(now: number) {
  return NODES.map((n) => {
    let cpu = 120, mem = 900;
    for (const p of all(POD)) if (p.spec.nodeName === n.name) { const [c, m] = usage(p, now); cpu += c; mem += m; }
    if (n.pressure) mem = Math.max(mem, 7280 + 40 * Math.sin(now / 15000));
    if (n.cp) mem += 600;
    return { metadata: { name: n.name, creationTimestamp: iso(now), labels: one(NODE, '', n.name)?.metadata.labels }, timestamp: iso(now - 9000), window: '10.07s', usage: { cpu: `${Math.round(cpu * 1e6)}n`, memory: `${Math.round(mem * 1024)}Ki` } };
  });
}
function podMetrics(ns: string, now: number) {
  return all(POD, ns).filter((p) => p.status.phase === 'Running').map((p) => {
    const [c, m] = usage(p, now);
    return { metadata: { name: p.metadata.name, namespace: p.metadata.namespace, creationTimestamp: iso(now), labels: p.metadata.labels }, timestamp: iso(now - 9000), window: '13.21s', containers: [{ name: p.spec.containers[0].name, usage: { cpu: `${Math.round(c * 1e6)}n`, memory: `${Math.round(m * 1024)}Ki` } }] };
  });
}

// ── Network policies, for flows and the fake shell ──

function npAllows(client: Obj | null, clientNs: string, server: Obj, port: number): boolean {
  const sns = server.metadata.namespace;
  const pols = all(NP, sns).filter((n) => matchSelector(n.spec.podSelector ?? {}, server.metadata.labels) || !Object.keys(n.spec.podSelector ?? {}).length || (n.spec.podSelector && !n.spec.podSelector.matchLabels && !n.spec.podSelector.matchExpressions))
    .filter((n) => (n.spec.policyTypes ?? ['Ingress']).includes('Ingress'));
  if (!pols.length) return true;
  if (!client || client.spec?.hostNetwork) return true;
  const nsLabels = one(NS, '', clientNs)?.metadata.labels ?? {};
  return pols.some((n) => (n.spec.ingress ?? []).some((r: Obj) => {
    const portOk = !r.ports?.length || r.ports.some((p: Obj) => !p.port || p.port === port);
    const fromOk = !r.from?.length || r.from.some((f: Obj) => {
      if (f.ipBlock) return false;
      const nsOk = f.namespaceSelector ? matchSelector(f.namespaceSelector, nsLabels) || !Object.keys(f.namespaceSelector).length : clientNs === sns;
      const podOk = f.podSelector ? matchSelector(f.podSelector, client.metadata.labels) || !Object.keys(f.podSelector).length : true;
      return nsOk && podOk;
    });
    return portOk && fromOk;
  }));
}
const isUp = (p: Obj) => p.status.phase === 'Running' && !!p.status.containerStatuses?.[0]?.state?.running;
const readyPods = (s: Obj) => all(POD, s.metadata.namespace).filter((p) => s.spec.selector && matchLabels(s.spec.selector, p.metadata.labels) && ready(p));

// ── Flows (the bridge's /flows, eBPF mode: conntrack reads plus dropped packets) ──

interface FlowDef { from: [string, string]; svc?: string; pods?: [string, string]; nodes?: boolean; ext?: string; port: number; proto?: string; rate: number; size: number; all?: string[] }
const FLOWS: FlowDef[] = [
  { from: ['shop', 'loadgen'], svc: 'shop/frontend', port: 80, rate: 9, size: 7000 },
  { from: ['shop', 'frontend'], svc: 'shop/catalog', port: 8080, rate: 5, size: 3500 },
  { from: ['shop', 'frontend'], svc: 'shop/cart', port: 8080, rate: 2.2, size: 1200 },
  { from: ['shop', 'frontend'], svc: 'shop/search', port: 8080, rate: 1.4, size: 5200 },
  { from: ['shop', 'frontend'], svc: 'shop/recommendations', port: 8080, rate: 0.8, size: 900 },
  { from: ['shop', 'frontend'], svc: 'shop/payments', port: 8080, rate: 0.35, size: 1500 },
  { from: ['shop', 'frontend'], svc: 'shop/notifications', port: 8080, rate: 0.2, size: 600 },
  { from: ['shop', 'cart'], svc: 'shop/redis', port: 6379, rate: 3, size: 300 },
  { from: ['shop', 'catalog'], svc: 'shop/redis', port: 6379, rate: 4, size: 800 },
  { from: ['shop', 'payments'], ext: '198.51.100.24', port: 443, rate: 0.35, size: 4200 },
  { from: ['shop', 'notifications'], ext: '203.0.113.50', port: 587, rate: 0.2, size: 2600 },
  { from: ['monitoring', 'prometheus'], nodes: true, port: 9100, rate: 0.07, size: 40000 },
  { from: ['monitoring', 'prometheus'], svc: 'monitoring/kube-state-metrics', port: 8080, rate: 0.07, size: 90000 },
  { from: ['monitoring', 'prometheus'], pods: ['shop', 'frontend'], port: 8080, rate: 0.07, size: 12000 },
  { from: ['monitoring', 'prometheus'], svc: 'monitoring/alertmanager', port: 9093, rate: 0.03, size: 800 },
  { from: ['kube-system', 'calico-kube-controllers'], svc: 'default/kubernetes', port: 443, rate: 0.2, size: 3000 },
  { from: ['kube-system', 'coredns'], svc: 'default/kubernetes', port: 443, rate: 0.1, size: 2000 },
  { from: ['kube-system', 'metrics-server'], nodes: true, port: 10250, rate: 0.07, size: 6000 },
  { from: ['', ''], all: ['shop', 'monitoring'], svc: 'kube-system/kube-dns', port: 53, proto: 'udp', rate: 0.6, size: 90 },
];
const EXT: Record<string, string> = { '198.51.100.24': 'payments provider', '203.0.113.50': 'mail relay' };
const appPods = (ns: string, app: string) => all(POD, ns).filter((p) => (p.metadata.labels?.app ?? p.metadata.labels?.['k8s-app']) === app || (app === 'coredns' && p.metadata.labels?.['k8s-app'] === 'kube-dns'));

const flowRecs = new Map<number, Obj[]>();
const TICK = 5000, KEEP = 900;
function genTick(tk: number): Obj[] {
  const t = tk * TICK;
  const r = rng(tk * 7919);
  const per = new Map<string, Obj>();
  const rec = (node: string) => {
    let x = per.get(node);
    if (!x) { x = { v: 1, node, mode: 'ebpf', src: 'ebpf', t: t / 1000, dt: TICK / 1000, acct: true, flows: [], drops: [], retrans: [] }; per.set(node, x); }
    return x;
  };
  for (const n of NODES) rec(n.name);
  for (const f of FLOWS) {
    const clients = f.all ? f.all.flatMap((ns) => all(POD, ns)) : appPods(f.from[0], f.from[1]);
    for (const c of clients) {
      if (!isUp(c) || Date.parse(c.metadata.creationTimestamp) > t || !c.status.podIP) continue;
      const proto = f.proto ?? 'tcp';
      const nw = Math.max(0, Math.round(f.rate * 5 * (0.6 + 0.8 * r()) / (f.all ? 1 : 1)));
      if (!nw && r() > 0.3) continue;
      const out = rec(c.spec.nodeName);
      const flowRow = (odst: string, oport: number, rdst: string, rport: number, okSrv: boolean, svcName = '') => {
        const n = Math.max(1, nw);
        const pk = n * (proto === 'udp' ? 1 : 6), by = Math.round(n * f.size * (0.7 + 0.6 * r()));
        const tracked = proto === 'udp' ? n : Math.max(1, Math.round(n * 0.6) + 1);
        if (okSrv) out.flows.push([proto, c.status.podIP, odst, String(oport), rdst, String(rport), tracked, nw, pk, Math.round(pk * 90), proto === 'udp' ? n : pk, by, 0, proto === 'udp' ? 0 : tracked, svcName].slice(0, svcName ? 15 : 14));
        else out.flows.push([proto, c.status.podIP, odst, String(oport), rdst, String(rport), tracked, nw, n * 3, n * 180, 0, 0, tracked, 0, svcName].slice(0, svcName ? 15 : 14));
      };
      if (f.ext) { flowRow(f.ext, f.port, f.ext, f.port, true); continue; }
      if (f.nodes) { for (const n of NODES) flowRow(n.ip, f.port, n.ip, f.port, true); continue; }
      let targets: Obj[] = [], svc: Obj | null = null;
      if (f.svc) {
        const [ns, name] = f.svc.split('/');
        svc = one(SVC, ns, name);
        if (!svc) continue;
        if (name === 'kubernetes') { flowRow(svc.spec.clusterIP, 443, '172.18.0.2', 6443, true, 'default/kubernetes'); continue; }
        targets = readyPods(svc);
      } else if (f.pods) targets = appPods(f.pods[0], f.pods[1]).filter(ready);
      const svcIp = svc && svc.spec.clusterIP !== 'None' ? svc.spec.clusterIP : '';
      const sname = svc ? `${svc.metadata.namespace}/${svc.metadata.name}` : '';
      const tport = svc ? (svc.spec.ports.find((p: Obj) => p.port === f.port)?.targetPort ?? f.port) : f.port;
      if (!targets.length) {
        if (svcIp) flowRow(svcIp, f.port, svcIp, f.port, false, sname);
        continue;
      }
      const s = targets[(tk + hashStr(c.metadata.name)) % targets.length];
      const odst = svcIp || s.status.podIP;
      if (npAllows(c, c.metadata.namespace, s, Number(tport))) { flowRow(odst, f.port, s.status.podIP, Number(tport), true, sname); continue; }
      // refused by a network policy: SYNs leave, nothing comes back, the server's node drops them
      flowRow(odst, f.port, s.status.podIP, Number(tport), false, sname);
      const n = Math.max(1, nw);
      rec(s.spec.nodeName).drops.push(['NETFILTER_DROP', c.status.podIP, s.status.podIP, proto, Number(tport), n * 3]);
      out.retrans.push([c.status.podIP, odst, f.port, n * 2]);
    }
  }
  return [...per.values()];
}
function flowsSince(sinceRaw: number) {
  const now = Date.now();
  const since = sinceRaw > 1e11 ? sinceRaw : sinceRaw * 1000;
  const last = Math.floor(now / TICK) - 1;
  const first = Math.max(Math.floor((now - KEEP * 1000) / TICK), Math.floor(since / TICK) + 1);
  for (const k of flowRecs.keys()) if (k < Math.floor((now - KEEP * 1000) / TICK)) flowRecs.delete(k);
  const out: Obj[] = [];
  for (let tk = first; tk <= last; tk++) {
    if (!flowRecs.has(tk)) flowRecs.set(tk, genTick(tk));
    for (const x of flowRecs.get(tk)!) if (x.t * 1000 > since) out.push(x);
  }
  const agents = NODES.map((n) => ({ node: n.name, pod: `k8s-flows-${safeId(hashStr(n.name), 5)}`, ready: true, phase: 'Running', error: '', last: now - 1500, acct: true }));
  return { mode: 'ebpf', status: 'running', message: '', now, keep: KEEP, agents, records: out };
}

function whois(ip: string) {
  const base = { ip, rdns: '', handle: '', type: 'ASSIGNED PA', parent: '', registered: '2014-03-11', changed: '2025-11-02', remarks: ['Demo answer: this whole cluster and this registry entry are fictitious.'], source: '', contacts: [] as Obj[] };
  if (ip === '198.51.100.24') return { ...base, rdns: 'api.payments.example', name: 'EXAMPLE-PAYMENTS-NET', handle: 'DEMO-PAY-1', range: '198.51.100.0 – 198.51.100.255', cidrs: ['198.51.100.0/24'], country: 'FR', owner: 'Example Payments (fictitious)', address: '1 rue de l’Exemple, 75000 Paris', abuse: 'abuse@payments.example', contacts: [{ roles: ['registrant'], fn: 'Example Payments (fictitious)', email: '', handle: 'DEMO-PAY-1' }, { roles: ['abuse'], fn: 'Abuse desk', email: 'abuse@payments.example', handle: 'DEMO-ABUSE' }] };
  if (ip === '203.0.113.50') return { ...base, rdns: 'smtp.relay.example', name: 'DEMO-MAIL-RELAY', handle: 'DEMO-MAIL-1', range: '203.0.113.0 – 203.0.113.255', cidrs: ['203.0.113.0/24'], country: 'ES', owner: 'Demo Mail Relay (fictitious)', address: 'Calle Ejemplo 1, Madrid', abuse: 'abuse@relay.example', contacts: [{ roles: ['registrant'], fn: 'Demo Mail Relay (fictitious)', email: '', handle: 'DEMO-MAIL-1' }] };
  return { ...base, name: 'DEMO-NET', range: ip, cidrs: [`${ip}/32`], country: 'ZZ', owner: 'Demo network (fictitious)', address: '', abuse: '' };
}

// ── Logs ──

function containerOf(p: Obj, name: string | null) {
  const c = name ? p.spec.containers.find((x: Obj) => x.name === name) : p.spec.containers[0];
  return c;
}
function logLine(p: Obj, at: number, r: () => number, i: number, prev: boolean): string {
  const app = appOf(p) || p.metadata.labels?.component || '';
  const ip = () => `10.244.${Math.floor(r() * 3)}.${Math.floor(r() * 60) + 10}`;
  const ms = () => Math.round(2 + r() * 40);
  const d = new Date(at);
  switch (app) {
    case 'frontend': {
      const path = pick(r, ['/', '/product/' + Math.floor(r() * 900), '/cart', '/search?q=' + pick(r, ['shoes', 'lamp', 'mug', 'desk']), '/checkout', '/static/app.js']);
      const st = path === '/cart' && cartBlocked() && r() < 0.6 ? 503 : path.startsWith('/product') && r() < 0.02 ? 404 : 200;
      return `${ip()} - - [${d.toUTCString()}] "GET ${path} HTTP/1.1" ${st} ${Math.round(400 + r() * 9000)} "-" "loadgen/1.0" ${st === 503 ? '5003' : ms()}ms`;
    }
    case 'cart': {
      if (cartBlocked() && r() < 0.55) return `time=${d.toISOString()} level=error msg="redis GET cart:${Math.floor(r() * 9000)} failed" err="dial tcp ${one(SVC, 'shop', 'redis')?.spec.clusterIP}:6379: i/o timeout" latency=5.00${Math.floor(r() * 9)}s`;
      return `time=${d.toISOString()} level=info msg="${pick(r, ['cart read', 'item added', 'cart read', 'item removed'])}" user=${Math.floor(r() * 5000)} items=${Math.floor(r() * 6)} latency=${ms()}ms`;
    }
    case 'catalog': return `{"level":"info","ts":"${d.toISOString()}","msg":"${pick(r, ['product served', 'cache hit', 'cache hit', 'cache miss, loaded from store'])}","sku":"SKU-${Math.floor(r() * 9000)}","dur_ms":${ms()}}`;
    case 'search': return `[${d.toISOString()}] INFO  query="${pick(r, ['red shoes', 'desk lamp', 'mug', 'office chair', 'usb-c cable'])}" hits=${Math.floor(r() * 300)} took=${ms() * 2}ms`;
    case 'payments': return r() < 0.1 ? `{"level":"warn","ts":"${d.toISOString()}","msg":"provider slow","provider":"198.51.100.24","latency_ms":${1200 + Math.floor(r() * 900)}}` : `{"level":"info","ts":"${d.toISOString()}","msg":"charge authorized","id":"ch_${safeId(at, 12)}","amount":${(r() * 200).toFixed(2)},"currency":"EUR"}`;
    case 'payments-worker': {
      const steps = [
        `{"level":"info","ts":"${d.toISOString()}","msg":"starting payments worker","version":"3.2.0","queue":"payments"}`,
        `{"level":"info","ts":"${d.toISOString()}","msg":"connecting to database","host":"postgres","port":5432}`,
        `{"level":"warn","ts":"${d.toISOString()}","msg":"database not reachable, retrying","attempt":1,"error":"dial tcp: lookup postgres on 10.96.0.10:53: no such host"}`,
        `{"level":"warn","ts":"${d.toISOString()}","msg":"database not reachable, retrying","attempt":2,"error":"dial tcp: lookup postgres on 10.96.0.10:53: no such host"}`,
        `{"level":"warn","ts":"${d.toISOString()}","msg":"database not reachable, retrying","attempt":3,"error":"dial tcp: lookup postgres on 10.96.0.10:53: no such host"}`,
        `{"level":"fatal","ts":"${d.toISOString()}","msg":"giving up: could not connect to database","error":"dial tcp: lookup postgres on 10.96.0.10:53: no such host"}`,
      ];
      return steps[Math.min(i, steps.length - 1)];
    }
    case 'notifications': {
      if (prev && i >= 0 && r() < 0.15) return `level=warn ts=${d.toISOString()} msg="queue backlog growing" pending=${800 + Math.floor(r() * 4000)} heap=${100 + Math.floor(r() * 27)}Mi`;
      return `level=info ts=${d.toISOString()} msg="email sent" template=${pick(r, ['order-confirmation', 'shipping-update', 'password-reset'])} to=${pick(r, ['a', 'c', 'j', 'm'])}***@example.com smtp=203.0.113.50:587 dur=${ms() * 8}ms`;
    }
    case 'loadgen': return `${d.toISOString()} users=40 rps=${(8 + r() * 3).toFixed(1)} p95=${Math.round(40 + r() * 60)}ms errors=${cartBlocked() ? (2 + r() * 4).toFixed(1) : (r() * 0.3).toFixed(1)}%`;
    case 'redis': return `1:M ${d.toUTCString().slice(5, 25).replace(' GMT', '')}.${String(at % 1000).padStart(3, '0')} * ${pick(r, ['100 changes in 300 seconds. Saving...', 'Background saving started by pid ' + (2000 + Math.floor(r() * 900)), 'DB saved on disk', 'Background saving terminated with success'])}`;
    case 'prometheus': return `ts=${d.toISOString()} caller=${pick(r, ['head.go:1308', 'compact.go:523', 'manager.go:164'])} level=info component=tsdb msg="${pick(r, ['Head GC completed', 'write block', 'Creating checkpoint', 'WAL checkpoint complete'])}" duration=${ms()}ms`;
    case 'kube-dns': case 'coredns': return `[INFO] ${ip()}:${40000 + Math.floor(r() * 20000)} - ${Math.floor(r() * 65535)} "A IN ${pick(r, ['cart', 'catalog', 'redis', 'search', 'payments', 'postgres', 'kubernetes.default'])}.${pick(r, ['shop', 'shop', 'default'])}.svc.cluster.local. udp 50 false 512" ${r() < 0.1 ? 'NXDOMAIN' : 'NOERROR'} qr,aa,rd 106 0.000${Math.floor(r() * 900)}s`;
    default: return `I${String(d.getUTCMonth() + 1).padStart(2, '0')}${String(d.getUTCDate()).padStart(2, '0')} ${d.toISOString().slice(11, 23)}       1 ${pick(r, ['controller.go:211', 'reflector.go:368', 'server.go:142'])}] "${pick(r, ['Sync completed', 'Watch close', 'Caches populated', 'Handling request'])}" ${app ? `component="${app}"` : ''}`;
  }
}
function cartBlocked() {
  const redis = one(POD, 'shop', 'redis-0');
  const cart = appPods('shop', 'cart')[0];
  return !!(redis && cart && !npAllows(cart, 'shop', redis, 6379));
}

function logStream(p: Obj, q: URLSearchParams, signal?: AbortSignal | null): Response {
  const cname = q.get('container');
  const c = containerOf(p, cname);
  const bad = (msg: string) => status(400, msg, 'BadRequest');
  if (!c) return bad(`container ${cname} is not valid for pod ${p.metadata.name}`);
  const L = lives.get(p.metadata.uid);
  const cs = p.status.containerStatuses?.find((x: Obj) => x.name === c.name);
  const prev = q.get('previous') === 'true';
  if (!L || !cs) return bad(`container "${c.name}" in pod "${p.metadata.name}" is waiting to start: ContainerCreating`);
  if (prev && !cs.lastState?.terminated) return bad(`previous terminated container "${c.name}" in pod "${p.metadata.name}" not found`);
  if (!prev && cs.state?.waiting && !cs.lastState?.terminated) return bad(`container "${c.name}" in pod "${p.metadata.name}" is waiting to start: ${cs.state.waiting.reason === 'ContainerCreating' ? 'ContainerCreating' : 'trying and failing to pull image'}`);
  const now = Date.now();
  const ts = q.get('timestamps') === 'true';
  const tail = q.get('tailLines') ? Number(q.get('tailLines')) : 2000;
  const follow = q.get('follow') === 'true' && !prev && !!cs.state?.running;
  const lines: string[] = [];
  const app = appOf(p);
  const r = rng(hashStr(p.metadata.uid) + (prev ? 7 : 0));
  // one run's window
  let from = lastStart(L, now), to = now;
  if (prev || (cs.state?.waiting && cs.lastState?.terminated)) {
    to = Date.parse(cs.lastState.terminated.finishedAt);
    from = Date.parse(cs.lastState.terminated.startedAt);
  }
  if (L.fault === 'done') { from = L.created + 2000; to = L.created + 14000; }
  const add = (at: number, i: number, isPrev: boolean) => {
    const l = L.fault === 'done' ? [`cleanup: scanning carts older than 24h`, `cleanup: ${Math.floor(r() * 300)} carts removed`, 'cleanup: done'][Math.min(i, 2)] : logLine(p, at, r, i, isPrev);
    return ts ? `${isoNano(at)} ${l}` : l;
  };
  if (app === 'payments-worker' || L.fault === 'done') {
    const n = L.fault === 'done' ? 3 : Math.min(6, Math.max(2, Math.floor((Math.min(to, now) - from) / 800) + 1));
    for (let i = 0; i < n; i++) lines.push(add(from + i * 800, i, prev));
  } else {
    const gap = app === 'frontend' || app === 'loadgen' ? 700 : app === 'kube-dns' || app === 'coredns' ? 900 : app === 'cart' || app === 'catalog' ? 1300 : 4000;
    const count = Math.min(Math.floor((to - from) / gap), 3000);
    for (let i = Math.max(0, count - Math.min(tail, 3000)); i < count; i++) lines.push(add(to - (count - i) * gap, i, prev));
    if (L.fault === 'oom' && (prev || cs.state?.waiting)) lines.push(add(to - 200, 99, true), (ts ? `${isoNano(to)} ` : '') + 'fatal error: runtime: out of memory', (ts ? `${isoNano(to)} ` : '') + '', (ts ? `${isoNano(to)} ` : '') + 'goroutine 1 [running]:', (ts ? `${isoNano(to)} ` : '') + 'runtime.throw({0x8d4b2a?, 0x0?})');
  }
  const head = lines.slice(-tail);
  const enc = new TextEncoder();
  let timer = 0;
  const stream = new ReadableStream<Uint8Array>({
    start(ctl) {
      if (head.length) ctl.enqueue(enc.encode(head.join('\n') + '\n'));
      if (!follow) { ctl.close(); return; }
      let i = 0;
      const next = () => {
        const p2 = one(POD, p.metadata.namespace, p.metadata.name);
        const st = p2?.status.containerStatuses?.[0];
        if (!p2 || !st?.state?.running) { ctl.close(); return; }
        const at = Date.now();
        ctl.enqueue(enc.encode(add(at, 1000 + i++, false) + '\n'));
        timer = window.setTimeout(next, app === 'frontend' || app === 'loadgen' ? 300 + Math.random() * 900 : 900 + Math.random() * 2600);
      };
      timer = window.setTimeout(next, 600);
      signal?.addEventListener('abort', () => { clearTimeout(timer); try { ctl.error(new DOMException('aborted', 'AbortError')); } catch { /* closed */ } });
    },
    cancel() { clearTimeout(timer); },
  });
  return new Response(stream, { status: 200, headers: { 'Content-Type': 'text/plain' } });
}

// ── Minimal YAML reader (kubectl / toYaml style: block maps, sequences, quoted scalars, literal blocks) ──

class YamlError extends Error {}
export function parseYaml(src: string): Obj {
  const t = src.trim();
  if (t.startsWith('{')) return JSON.parse(t);
  const lines = src.replace(/\t/g, '  ').split('\n').map((l) => l.replace(/\r$/, ''));
  let i = 0;
  const blank = (l: string) => /^\s*(#.*)?$/.test(l) || /^---\s*$/.test(l);
  const skip = () => { while (i < lines.length && blank(lines[i])) i++; };
  const ind = (l: string) => l.length - l.trimStart().length;
  const err = (m: string) => new YamlError(`error converting YAML to JSON: yaml: line ${i + 1}: ${m}`);
  const isSeq = (s: string) => s === '-' || s.startsWith('- ');
  function splitKey(s: string): [string, string] | null {
    if (s.startsWith('"')) {
      let j = 1;
      while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1;
      if (s[j + 1] !== ':') return null;
      return [JSON.parse(s.slice(0, j + 1)), s.slice(j + 2).trim()];
    }
    if (s.startsWith("'")) {
      const j = s.indexOf("':");
      if (j < 0) return null;
      return [s.slice(1, j).replace(/''/g, "'"), s.slice(j + 2).trim()];
    }
    const m = /^([^:#{}[\],&*!|>'"%@`][^:]*?|[^:]*?):(?:\s+|$)(.*)$/.exec(s);
    if (!m || s.startsWith('-') && s.length > 1 && s[1] === ' ') return null;
    return [m[1].trim(), m[2]];
  }
  function scalar(raw: string): Obj {
    let s = raw.trim();
    if (s.startsWith('"')) { try { return JSON.parse(s); } catch { throw err('found unexpected end of stream'); } }
    if (s.startsWith("'")) { if (!s.endsWith("'") || s.length < 2) throw err('found unexpected end of stream'); return s.slice(1, -1).replace(/''/g, "'"); }
    s = s.replace(/\s+#.*$/, '');
    if (s === '{}') return {};
    if (s === '[]') return [];
    if (s.startsWith('[') && s.endsWith(']')) { try { return JSON.parse(s); } catch { return s.slice(1, -1).split(',').map((x) => scalar(x)); } }
    if (s.startsWith('{') && s.endsWith('}')) { try { return JSON.parse(s); } catch { throw err('flow mappings are not supported in the demo'); } }
    if (s === '' || s === '~' || s === 'null' || s === 'Null' || s === 'NULL') return null;
    if (/^(true|True|TRUE)$/.test(s)) return true;
    if (/^(false|False|FALSE)$/.test(s)) return false;
    if (/^[-+]?\d+$/.test(s)) return Number(s);
    if (/^[-+]?(\d+\.\d*|\.\d+|\d+)([eE][-+]?\d+)?$/.test(s)) return Number(s);
    return s;
  }
  function literal(head: string, n: number): string {
    const out: string[] = [];
    let min = -1;
    while (i < lines.length) {
      const l = lines[i];
      if (l.trim() === '') { out.push(''); i++; continue; }
      const d = ind(l);
      if (d <= n) break;
      if (min < 0) min = d;
      out.push(l.slice(Math.min(min, d)));
      i++;
    }
    while (out.length && out[out.length - 1] === '') out.pop();
    const body = head.startsWith('>') ? out.join(' ') : out.join('\n');
    return head.includes('-') ? body : body + '\n';
  }
  function value(rest: string, n: number): Obj {
    const s = rest.trim();
    if (s.startsWith('|') || s.startsWith('>')) return literal(s, n);
    return scalar(s);
  }
  function block(min: number): Obj {
    skip();
    if (i >= lines.length) return null;
    const n = ind(lines[i]);
    if (n < min) return null;
    return isSeq(lines[i].slice(n)) ? seq(n) : map(n);
  }
  function seq(n: number): Obj[] {
    const out: Obj[] = [];
    for (;;) {
      skip();
      if (i >= lines.length) break;
      const l = lines[i];
      if (ind(l) !== n || !isSeq(l.slice(n))) { if (ind(l) > n) throw err('did not find expected \'-\' indicator'); break; }
      const rest = l.slice(n) === '-' ? '' : l.slice(n + 2);
      if (!rest.trim()) { i++; out.push(block(n + 1)); continue; }
      const extra = rest.length - rest.trimStart().length;
      if (splitKey(rest.trim())) {
        lines[i] = ' '.repeat(n + 2 + extra) + rest.trimStart();
        out.push(map(n + 2 + extra));
      } else if (isSeq(rest.trim())) {
        lines[i] = ' '.repeat(n + 2) + rest.trimStart();
        out.push(seq(n + 2));
      } else { i++; out.push(value(rest, n)); }
    }
    return out;
  }
  function map(n: number): Obj {
    const out: Obj = {};
    for (;;) {
      skip();
      if (i >= lines.length) break;
      const l = lines[i];
      const d = ind(l);
      if (d < n) break;
      if (d > n) throw err('mapping values are not allowed in this context');
      const s = l.slice(n);
      if (isSeq(s)) break;
      const kv = splitKey(s);
      if (!kv) throw err(`could not find expected ':'`);
      i++;
      const [k, rest] = kv;
      if (k in out) throw err(`mapping key "${k}" already defined`);
      if (rest.replace(/^#.*/, '').trim() === '') {
        skip();
        if (i < lines.length && ind(lines[i]) === n && isSeq(lines[i].slice(n))) out[k] = seq(n);
        else out[k] = block(n + 1);
      } else out[k] = value(rest, n);
    }
    return out;
  }
  const v = block(0);
  skip();
  if (i < lines.length) throw err('did not find expected key');
  return v;
}

// ── Writes ──

function mergePatch(t: Obj, p: Obj): Obj {
  if (p === null || typeof p !== 'object' || Array.isArray(p)) return p;
  const o: Obj = t && typeof t === 'object' && !Array.isArray(t) ? { ...t } : {};
  for (const [k, v] of Object.entries(p)) {
    if (v === null) delete o[k];
    else o[k] = mergePatch(o[k], v);
  }
  return o;
}
function validate(k: Kind, o: Obj): string {
  if (['Deployment', 'StatefulSet', 'ReplicaSet'].includes(k.kind)) {
    const r = o.spec?.replicas;
    if (r !== undefined && (!Number.isInteger(r) || r < 0)) return `${k.kind}.apps "${o.metadata.name}" is invalid: spec.replicas: Invalid value: ${JSON.stringify(r)}: must be greater than or equal to 0`;
    if (!o.spec?.template?.spec?.containers?.length) return `${k.kind}.apps "${o.metadata.name}" is invalid: spec.template.spec.containers: Required value`;
    if (!matchSelector(o.spec.selector, o.spec.template.metadata?.labels)) return `${k.kind}.apps "${o.metadata.name}" is invalid: spec.template.metadata.labels: Invalid value: ${JSON.stringify(o.spec.template.metadata?.labels ?? {})}: \`selector\` does not match template \`labels\``;
    for (const c of o.spec.template.spec.containers) if (!c.name || !c.image) return `${k.kind}.apps "${o.metadata.name}" is invalid: spec.template.spec.containers[0].image: Required value`;
  }
  if (k.kind === 'Service' && o.spec?.ports?.some((p: Obj) => !Number.isInteger(p.port) || p.port < 1 || p.port > 65535)) return `Service "${o.metadata.name}" is invalid: spec.ports[0].port: Invalid value: must be between 1 and 65535, inclusive`;
  return '';
}

function applyUpdate(k: Kind, cur: Obj, next: Obj, dry: boolean): Response {
  const name = cur.metadata.name;
  if (next.metadata?.name !== name) return status(400, `the name of the object (${next.metadata?.name}) does not match the name on the URL (${name})`, 'BadRequest');
  if (next.kind && next.kind !== k.kind) return status(400, `${k.kind} in version "${k.version}" cannot be handled as a ${next.kind}`, 'BadRequest');
  const immutableSel = ['Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet'].includes(k.kind) && JSON.stringify(cur.spec.selector) !== JSON.stringify(next.spec?.selector);
  const label = `${k.group ? `${k.resource}.${k.group}` : k.resource} "${name}"`;
  if (immutableSel) return status(422, `${k.kind}.${k.group} "${name}" is invalid: spec.selector: Invalid value: ${JSON.stringify(next.spec?.selector)}: field is immutable`, 'Invalid');
  if (k.kind === 'Pod') {
    const a = clone(cur.spec), b = clone(next.spec ?? {});
    a.containers.forEach((c: Obj, j: number) => { if (b.containers?.[j]) b.containers[j].image = c.image; });
    if (JSON.stringify(a) !== JSON.stringify(b)) return status(422, `Pod "${name}" is invalid: spec: Forbidden: pod updates may not change fields other than \`spec.containers[*].image\`,\`spec.initContainers[*].image\`,\`spec.activeDeadlineSeconds\`,\`spec.tolerations\` (only additions to existing tolerations),\`spec.terminationGracePeriodSeconds\` (allow it to be set to 1 if it was previously negative)`, 'Invalid');
  }
  const o = clone(next);
  o.apiVersion = cur.apiVersion; o.kind = cur.kind;
  o.metadata = { ...o.metadata, uid: cur.metadata.uid, creationTimestamp: cur.metadata.creationTimestamp, namespace: cur.metadata.namespace };
  if (!o.metadata.namespace) delete o.metadata.namespace;
  if ('status' in cur) o.status = cur.status;
  if (cur.metadata.generation !== undefined) o.metadata.generation = JSON.stringify(cur.spec) !== JSON.stringify(o.spec) ? cur.metadata.generation + 1 : cur.metadata.generation;
  for (const f of ['_k', '_avail']) if (f in cur) o[f] = cur[f];
  const bad = validate(k, o);
  if (bad) return status(422, bad, 'Invalid');
  if (dry) { o.metadata.resourceVersion = cur.metadata.resourceVersion; return json(clean(o)); }
  void label;
  const saved = put(grOf(k), o);
  if (k.kind === 'Pod' && JSON.stringify(cur.spec.containers.map((c: Obj) => c.image)) !== JSON.stringify(o.spec.containers.map((c: Obj) => c.image))) {
    const L = lives.get(o.metadata.uid);
    if (L) { L.fault = faultOf(o.spec, o.metadata.namespace); L.created = Date.now() - 1600; L.anchor = L.created + 3000; }
  }
  queueMicrotask(tick);
  return json(clean(saved));
}

function cascade(k: Kind, o: Obj) {
  const kids = (gr: string) => all(gr, o.metadata.namespace).filter((x) => x.metadata.ownerReferences?.some((r: Obj) => r.uid === o.metadata.uid));
  if (k.kind === 'Deployment') for (const r of kids(RS)) { for (const p of owned(all(POD, r.metadata.namespace), r)) killPod(p); remove(RS, r.metadata.namespace, r.metadata.name); }
  if (['ReplicaSet', 'StatefulSet', 'DaemonSet', 'Job'].includes(k.kind)) for (const p of kids(POD)) killPod(p);
  if (k.kind === 'CronJob') for (const j of kids('batch/jobs')) { for (const p of owned(all(POD, j.metadata.namespace), j)) killPod(p); remove('batch/jobs', j.metadata.namespace, j.metadata.name); }
  if (k.kind === 'Service') for (const e of kids(EPS)) remove(EPS, e.metadata.namespace, e.metadata.name);
  if (k.kind === 'Namespace') for (const [kk, x] of [...store]) if (x.metadata.namespace === o.metadata.name) { const gr = kk.split('|')[0]; if (gr === POD) killPod(x); else remove(gr, x.metadata.namespace, x.metadata.name); }
  if (k.kind === 'CustomResourceDefinition') for (const x of all(`${o.spec.group}/${o.spec.names.plural}`)) remove(`${o.spec.group}/${o.spec.names.plural}`, x.metadata.namespace, x.metadata.name);
}

// ── HTTP-like plumbing ──

const json = (body: unknown, code = 200) => new Response(JSON.stringify(body), { status: code, headers: { 'Content-Type': 'application/json' } });
function status(code: number, message: string, reason = '') {
  return json({ kind: 'Status', apiVersion: 'v1', metadata: {}, status: 'Failure', message, reason, code }, code);
}
const notFound = (k: Kind | undefined, name: string) => status(404, k ? `${k.group ? `${k.resource}.${k.group}` : k.resource} "${name}" not found` : 'the server could not find the requested resource', 'NotFound');

function discovery(core: boolean) {
  const groups = new Map<string, Kind[]>();
  for (const k of KINDS) if ((k.group === '') === core) groups.set(k.group, [...(groups.get(k.group) ?? []), k]);
  return {
    kind: 'APIGroupDiscoveryList', apiVersion: 'apidiscovery.k8s.io/v2', metadata: {},
    items: [...groups].map(([g, ks]) => ({
      metadata: { name: g, creationTimestamp: null },
      versions: [{ version: ks[0].version, freshness: 'Current', resources: ks.map((k) => ({ resource: k.resource, responseKind: { group: k.group, version: k.version, kind: k.kind }, scope: k.namespaced ? 'Namespaced' : 'Cluster', singularResource: k.kind.toLowerCase(), shortNames: k.short, verbs: k.verbs ?? RW })) }],
    })),
  };
}

function parsePath(path: string): { k?: Kind; ns: string; name: string; sub: string } | null {
  const segs = path.split('/').filter(Boolean).map(decodeURIComponent);
  let group = '', rest: string[];
  if (segs[0] === 'api' && segs[1] === 'v1') rest = segs.slice(2);
  else if (segs[0] === 'apis' && segs.length >= 3) { group = segs[1]; rest = segs.slice(3); }
  else return null;
  let ns = '';
  if (rest[0] === 'namespaces' && rest.length >= 3) { ns = rest[1]; rest = rest.slice(2); }
  const k = kindOf(rest[0], group);
  if (!k) return { ns, name: rest[1] ?? '', sub: '' };
  return { k, ns, name: rest[1] ?? '', sub: rest[2] ?? '' };
}

function watch(k: Kind, ns: string, q: URLSearchParams, asTable: boolean, signal?: AbortSignal | null): Response {
  const gr = grOf(k);
  const from = Number(q.get('resourceVersion') || rvSeq);
  const ls = q.get('labelSelector') ? labelSel(q.get('labelSelector')!) : null;
  const fs = q.get('fieldSelector') ? fieldSel(q.get('fieldSelector')!) : null;
  const ok = (o: Obj) => (!ns || o.metadata.namespace === ns) && (!ls || ls(o.metadata.labels)) && (!fs || fs(o));
  const tbl = tableOf(k, []);
  const enc = new TextEncoder();
  let w: ((c: Change) => void) | null = null;
  let bm = 0;
  const stop = () => { if (w) watchers.delete(w); w = null; clearInterval(bm); };
  if (changes.length && from < changes[0].rv - 1) {
    return new Response(enc.encode(JSON.stringify({ type: 'ERROR', object: { kind: 'Status', apiVersion: 'v1', metadata: {}, status: 'Failure', message: `too old resource version: ${from} (${changes[0].rv})`, reason: 'Expired', code: 410 } }) + '\n'), { status: 200 });
  }
  const stream = new ReadableStream<Uint8Array>({
    start(ctl) {
      const send = (type: string, o: Obj) => {
        const object = asTable ? { kind: 'Table', apiVersion: 'meta.k8s.io/v1', metadata: { resourceVersion: o.metadata.resourceVersion }, columnDefinitions: null, rows: [rowOf(tbl, o)] } : clean(o);
        try { ctl.enqueue(enc.encode(JSON.stringify({ type, object }) + '\n')); } catch { stop(); }
      };
      const onChange = (c: Change) => {
        if (c.res !== gr || c.rv <= from) return;
        const now = ok(c.obj), was = c.prev ? ok(c.prev) : false;
        if (c.type === 'DELETED') { if (now) send('DELETED', c.obj); return; }
        if (now) send(c.type === 'MODIFIED' && !was ? 'ADDED' : c.type, c.obj);
        else if (was) send('DELETED', c.obj);
      };
      for (const c of changes) onChange(c);
      w = onChange;
      watchers.add(w);
      bm = window.setInterval(() => { try { ctl.enqueue(enc.encode(JSON.stringify({ type: 'BOOKMARK', object: { kind: k.kind, apiVersion: apiVersion(k), metadata: { resourceVersion: String(rvSeq) } } }) + '\n')); } catch { stop(); } }, 30000);
      signal?.addEventListener('abort', () => { stop(); try { ctl.error(new DOMException('aborted', 'AbortError')); } catch { /* closed */ } });
    },
    cancel() { stop(); },
  });
  return new Response(stream, { status: 200, headers: { 'Content-Type': 'application/json' } });
}

export const DEMO_INFO = {
  version: 'demo', context: 'demo', contextId: 'demo',
  contexts: [{ id: 'demo', name: 'demo', cluster: 'demo-cluster', namespace: '', file: '' }],
  secrets: false, exec: true, write: true, flows: 'ebpf',
};

/** The bridge, in the browser: same paths, same answers (status codes, Status bodies, tables, streams) */
export async function demoFetch(path: string, init: { method?: string; headers?: Record<string, string>; body?: unknown; signal?: AbortSignal | null } = {}): Promise<Response> {
  start();
  const method = (init.method ?? 'GET').toUpperCase();
  const accept = init.headers?.Accept ?? init.headers?.accept ?? '';
  await new Promise((r) => setTimeout(r, 25 + Math.random() * 60));
  if (init.signal?.aborted) throw new DOMException('aborted', 'AbortError');
  if (Date.now() - lastTick > 4000) tick();
  const [p, qs] = path.split('?');
  const q = new URLSearchParams(qs ?? '');

  if (p === '/bridge') return json(DEMO_INFO);
  if (p === '/context' || p === '/contexts') return json(method === 'POST' ? { context: 'demo', contextId: 'demo' } : DEMO_INFO.contexts);
  if (p === '/version') return json({ major: '1', minor: '31', gitVersion: 'v1.31.2', gitCommit: 'demo', gitTreeState: 'clean', buildDate: '2024-10-22T20:28:14Z', goVersion: 'go1.22.8', compiler: 'gc', platform: 'linux/amd64' });
  if (p === '/flows') return json(flowsSince(Number(q.get('since') ?? 0)));
  if (p === '/whois') {
    const ip = q.get('ip') ?? '';
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip) || /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)) return json({ error: 'not a public address' }, 400);
    return json(whois(ip));
  }
  if (p === '/api' || p === '/apis') {
    if (accept.includes('apidiscovery')) return json(discovery(p === '/api'));
    if (p === '/api') return json({ kind: 'APIVersions', versions: ['v1'] });
    const groups = [...new Set(KINDS.filter((k) => k.group).map((k) => k.group))].map((g) => {
      const gv = { groupVersion: `${g}/${KINDS.find((k) => k.group === g)!.version}`, version: KINDS.find((k) => k.group === g)!.version };
      return { name: g, versions: [gv], preferredVersion: gv };
    });
    return json({ kind: 'APIGroupList', groups });
  }
  const r = parsePath(p);
  if (!r || !r.k) return status(404, 'the server could not find the requested resource', 'NotFound');
  const { k, ns, name, sub } = r;
  const gr = grOf(k);

  // metrics.k8s.io: computed on request
  if (k.group === 'metrics.k8s.io') {
    const now = Date.now();
    const items = k.resource === 'nodes' ? nodeMetrics(now) : podMetrics(ns, now);
    if (name) { const m = items.find((x: Obj) => x.metadata.name === name); return m ? json({ kind: k.kind, apiVersion: 'metrics.k8s.io/v1beta1', ...m }) : notFound(k, name); }
    return json({ kind: `${k.kind}List`, apiVersion: 'metrics.k8s.io/v1beta1', metadata: {}, items });
  }

  if (method === 'GET') {
    if (name) {
      const o = one(gr, k.namespaced ? ns : '', name);
      if (!o) return notFound(k, name);
      if (sub === 'log' && k.kind === 'Pod') return logStream(o, q, init.signal);
      if (sub) return status(404, 'the server could not find the requested resource', 'NotFound');
      return json(clean(o));
    }
    const asTable = accept.includes('as=Table');
    if (q.get('watch') === '1' || q.get('watch') === 'true') return watch(k, k.namespaced ? ns : '', q, asTable, init.signal);
    const ls = q.get('labelSelector') ? labelSel(q.get('labelSelector')!) : null;
    const fs = q.get('fieldSelector') ? fieldSel(q.get('fieldSelector')!) : null;
    const items = all(gr, k.namespaced ? ns : '').filter((o) => (!ls || ls(o.metadata.labels)) && (!fs || fs(o)))
      .sort((a, b) => (a.metadata.namespace ?? '').localeCompare(b.metadata.namespace ?? '') || a.metadata.name.localeCompare(b.metadata.name));
    if (asTable) {
      const t = tableOf(k, items);
      return json({ kind: 'Table', apiVersion: 'meta.k8s.io/v1', metadata: { resourceVersion: String(rvSeq) }, columnDefinitions: t.cols, rows: items.map((o) => rowOf(t, o)) });
    }
    return json({ kind: `${k.kind}List`, apiVersion: apiVersion(k), metadata: { resourceVersion: String(rvSeq) }, items: items.map(clean) });
  }

  const dry = q.get('dryRun') === 'All';
  const body = typeof init.body === 'string' ? init.body : '';
  if (method === 'DELETE') {
    const o = one(gr, k.namespaced ? ns : '', name);
    if (!o) return notFound(k, name);
    if (dry) return json(clean(o));
    if (k.kind === 'Pod') killPod(o); else { cascade(k, o); remove(gr, o.metadata.namespace ?? '', name); }
    queueMicrotask(tick);
    return json({ kind: 'Status', apiVersion: 'v1', metadata: {}, status: 'Success', details: { name, group: k.group, kind: k.resource, uid: o.metadata.uid } });
  }
  if (method === 'POST') {
    let o: Obj;
    try { o = parseYaml(body); } catch (e) { return status(400, (e as Error).message, 'BadRequest'); }
    if (!o?.metadata?.name) return status(422, `${k.kind} "" is invalid: metadata.name: Required value: name or generateName is required`, 'Invalid');
    if (one(gr, k.namespaced ? ns : '', o.metadata.name)) return status(409, `${k.group ? `${k.resource}.${k.group}` : k.resource} "${o.metadata.name}" already exists`, 'AlreadyExists');
    o.apiVersion = apiVersion(k); o.kind = k.kind;
    o.metadata = { ...o.metadata, uid: uid(), creationTimestamp: iso(Date.now()), generation: 1, ...(k.namespaced ? { namespace: ns } : {}) };
    const bad = validate(k, o);
    if (bad) return status(422, bad, 'Invalid');
    if (dry) return json(o, 201);
    const saved = put(gr, o);
    queueMicrotask(tick);
    return json(clean(saved), 201);
  }
  const cur = one(gr, k.namespaced ? ns : '', name);
  if (!cur) return notFound(k, name);
  if (method === 'PATCH') {
    let patch: Obj;
    try { patch = JSON.parse(body); } catch { return status(400, 'invalid JSON patch', 'BadRequest'); }
    return applyUpdate(k, cur, mergePatch(clean(cur), patch), dry);
  }
  if (method === 'PUT') {
    let o: Obj;
    try { o = parseYaml(body); } catch (e) { return status(400, (e as Error).message, 'BadRequest'); }
    if (!o || typeof o !== 'object') return status(400, 'Object \'Kind\' is missing in \'null\'', 'BadRequest');
    if (o.metadata?.resourceVersion && o.metadata.resourceVersion !== cur.metadata.resourceVersion) {
      return status(409, `Operation cannot be fulfilled on ${k.group ? `${k.resource}.${k.group}` : k.resource} "${name}": the object has been modified; please apply your changes to the latest version and try again`, 'Conflict');
    }
    return applyUpdate(k, cur, o, dry);
  }
  return status(405, 'method not allowed', 'MethodNotAllowed');
}

// ── Fake shell over a WebSocket look-alike (channel protocol v4: first byte = channel) ──

class DemoSocket {
  static readonly CONNECTING = 0; static readonly OPEN = 1; static readonly CLOSING = 2; static readonly CLOSED = 3;
  readyState = 0;
  binaryType: BinaryType = 'arraybuffer';
  protocol = 'v4.channel.k8s.io';
  onopen: ((e: Event) => void) | null = null;
  onmessage: ((e: MessageEvent) => void) | null = null;
  onclose: ((e: CloseEvent) => void) | null = null;
  onerror: ((e: Event) => void) | null = null;
  private line = '';
  private hist: string[] = [];
  private hpos = 0;
  private busy = 0;
  private cwd: string;
  private pod: Obj;
  private enc = new TextEncoder();
  private dec = new TextDecoder();
  constructor(ns: string, name: string, private container: string) {
    start();
    this.pod = one(POD, ns, name);
    this.cwd = this.home();
    setTimeout(() => {
      const cs = this.pod?.status.containerStatuses?.find((c: Obj) => c.name === (container || this.pod.spec.containers[0].name));
      this.readyState = 1;
      this.onopen?.(new Event('open'));
      if (!this.pod) { this.status('Failure', `pods "${name}" not found`); this.close(); return; }
      if (!cs?.state?.running) { this.status('Failure', `unable to upgrade connection: container not found ("${container || this.pod.spec.containers[0].name}")`); this.close(); return; }
      this.out(`\x1b[2m(demo: simulated shell, try ls, env, ps, cat, curl, nslookup${appOf(this.pod) === 'redis' ? ', redis-cli ping' : ''}, exit)\x1b[0m\r\n`);
      this.prompt();
    }, 200);
  }
  private user() { return appOf(this.pod) === 'redis' ? 'redis' : this.pod.metadata.namespace === 'shop' ? 'app' : 'root'; }
  private home() { const a = appOf(this.pod); return a === 'redis' ? '/data' : a === 'prometheus' ? '/prometheus' : this.pod?.metadata.namespace === 'shop' ? '/app' : '/'; }
  private alpine() { return /alpine|redis|prometheus|alertmanager|node-exporter/.test(this.pod.spec.containers[0].image); }
  private out(s: string) { if (this.readyState !== 1) return; this.frame(1, this.enc.encode(s)); }
  private frame(ch: number, d: Uint8Array) { const f = new Uint8Array(d.length + 1); f[0] = ch; f.set(d, 1); this.onmessage?.(new MessageEvent('message', { data: f.buffer })); }
  private status(st: string, message = '') { this.frame(3, this.enc.encode(JSON.stringify({ metadata: {}, status: st, ...(message ? { message } : {}) }))); }
  private prompt() { const u = this.user(); this.out(this.alpine() ? `${this.cwd === '/' ? '/' : this.cwd.split('/').pop()} ${u === 'root' ? '#' : '$'} ` : `${u}@${this.pod.metadata.name}:${this.cwd}${u === 'root' ? '#' : '$'} `); }
  send(data: ArrayBufferLike | Uint8Array) {
    const d = data instanceof Uint8Array ? data : new Uint8Array(data as ArrayBuffer);
    if (d[0] !== 0) return;
    const s = this.dec.decode(d.subarray(1));
    if (this.busy) { if (s.includes('\x03')) { clearTimeout(this.busy); this.busy = 0; this.out('^C\r\n'); this.prompt(); } return; }
    for (let j = 0; j < s.length; j++) {
      const ch = s[j];
      if (ch === '\x1b') {
        const seq = s.slice(j, j + 3);
        j += 2;
        if (seq === '\x1b[A' || seq === '\x1b[B') {
          if (!this.hist.length) continue;
          this.hpos = Math.max(0, Math.min(this.hist.length, this.hpos + (seq === '\x1b[A' ? -1 : 1)));
          this.out('\b \b'.repeat(this.line.length));
          this.line = this.hist[this.hpos] ?? '';
          this.out(this.line);
        }
        continue;
      }
      if (ch === '\r' || ch === '\n') { this.out('\r\n'); const l = this.line; this.line = ''; if (l.trim()) { this.hist.push(l); } this.hpos = this.hist.length; this.run(l.trim()); if (this.busy) return; continue; }
      if (ch === '\x7f' || ch === '\b') { if (this.line) { this.line = this.line.slice(0, -1); this.out('\b \b'); } continue; }
      // ^U: erase the whole line; ^W: erase the word before the cursor (trailing spaces included)
      if (ch === '\x15' || ch === '\x17') {
        const keep = ch === '\x15' ? '' : this.line.replace(/\S*\s*$/, '');
        this.out('\b \b'.repeat(this.line.length - keep.length));
        this.line = keep;
        continue;
      }
      if (ch === '\x03') { this.out('^C\r\n'); this.line = ''; this.prompt(); continue; }
      if (ch === '\x04') { if (!this.line) { this.out('exit\r\n'); this.exit(); return; } continue; }
      if (ch === '\x0c') { this.out('\x1b[2J\x1b[H'); this.prompt(); this.out(this.line); continue; }
      if (ch === '\t') continue;
      if (ch >= ' ') { this.line += ch; this.out(ch); }
    }
  }
  private exit() { this.status('Success'); this.close(); }
  close() {
    if (this.readyState >= 2) return;
    this.readyState = 3;
    clearTimeout(this.busy);
    setTimeout(() => this.onclose?.(new CloseEvent('close', { code: 1000 })), 0);
  }
  addEventListener() { /* the explorer uses on* handlers */ }
  removeEventListener() { /* idem */ }

  private env(): [string, string][] {
    const p = this.pod, c = p.spec.containers[0];
    const e: [string, string][] = [['HOSTNAME', p.metadata.name], ['HOME', this.user() === 'root' ? '/root' : this.home()], ['PATH', '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'], ['KUBERNETES_SERVICE_HOST', '10.96.0.1'], ['KUBERNETES_SERVICE_PORT', '443'], ['KUBERNETES_PORT', 'tcp://10.96.0.1:443']];
    for (const x of c.env ?? []) e.push([x.name, x.value ?? '']);
    for (const s of all(SVC, p.metadata.namespace)) {
      if (s.spec.clusterIP === 'None') continue;
      const n = s.metadata.name.toUpperCase().replace(/-/g, '_');
      e.push([`${n}_SERVICE_HOST`, s.spec.clusterIP], [`${n}_SERVICE_PORT`, String(s.spec.ports[0].port)]);
    }
    e.push(['TERM', 'xterm-256color']);
    return e;
  }
  private files(): Record<string, string | null> {
    const p = this.pod, ns = p.metadata.namespace, a = appOf(p), alp = this.alpine();
    const f: Record<string, string | null> = {
      '/etc/hostname': `${p.metadata.name}\n`,
      '/etc/hosts': `# Kubernetes-managed hosts file.\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n${p.status.podIP}\t${p.metadata.name}\n`,
      '/etc/resolv.conf': `search ${ns}.svc.cluster.local svc.cluster.local cluster.local\nnameserver 10.96.0.10\noptions ndots:5\n`,
      '/etc/os-release': alp ? 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME="Alpine Linux v3.20"\n' : 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n',
      '/var/run/secrets/kubernetes.io/serviceaccount/namespace': ns,
      '/var/run/secrets/kubernetes.io/serviceaccount/token': 'eyJhbGciOiJSUzI1NiIsImtpZCI6ImRlbW8ifQ.(demo: not a real token)\n',
      '/var/run/secrets/kubernetes.io/serviceaccount/ca.crt': '-----BEGIN CERTIFICATE-----\n(demo: not a real certificate)\n-----END CERTIFICATE-----\n',
    };
    if (ns === 'shop') {
      f[`/app/${a}`] = null;
      f['/app/config.yaml'] = `service: ${a}\nport: ${p.spec.containers[0].ports?.[0]?.containerPort ?? 8080}\nlog:\n  level: info\n  format: ${a === 'catalog' || a === 'payments' ? 'json' : 'logfmt'}\n${(p.spec.containers[0].env ?? []).map((e: Obj) => `# ${e.name} from env\n`).join('')}`;
      f['/app/VERSION'] = `${p.spec.containers[0].image.split(':').pop()}\n`;
    }
    if (a === 'redis') { f['/data/dump.rdb'] = null; f['/data/appendonlydir'] = null; f['/usr/local/etc/redis/redis.conf'] = 'bind 0.0.0.0\nprotected-mode no\nsave 300 100\nmaxmemory 512mb\n'; }
    if (a === 'prometheus') { f['/prometheus/wal'] = null; f['/prometheus/chunks_head'] = null; f['/etc/prometheus/prometheus.yml'] = one('/configmaps', 'monitoring', 'prometheus-config')?.data['prometheus.yml'] ?? ''; }
    return f;
  }
  private abs(x: string) {
    const parts = (x.startsWith('/') ? x : `${this.cwd}/${x}`).split('/');
    const out: string[] = [];
    for (const s of parts) { if (!s || s === '.') continue; if (s === '..') out.pop(); else out.push(s); }
    return '/' + out.join('/');
  }
  private ls(dir: string): string[] | null {
    const f = this.files();
    const kids = new Set<string>();
    const pre = dir === '/' ? '/' : dir + '/';
    for (const k of Object.keys(f)) if (k.startsWith(pre)) kids.add(k.slice(pre.length).split('/')[0]);
    if (dir === '/') for (const d of ['bin', 'dev', 'etc', 'home', 'lib', 'proc', 'root', 'run', 'sys', 'tmp', 'usr', 'var']) kids.add(d);
    if (dir === '/var/run') kids.add('secrets');
    if (!kids.size && !['/tmp', '/home', '/root'].includes(dir)) return null;
    return [...kids].sort();
  }
  private resolveHost(h: string): { ip: string; svc?: Obj } | null {
    if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) {
      const s = all(SVC).find((x) => x.spec.clusterIP === h);
      return { ip: h, svc: s };
    }
    const [name, ns0] = h.replace(/\.svc(\.cluster\.local)?\.?$/, '').split('.');
    const s = one(SVC, ns0 ?? this.pod.metadata.namespace, name);
    if (s) return { ip: s.spec.clusterIP === 'None' ? readyPods(s)[0]?.status.podIP ?? '' : s.spec.clusterIP, svc: s };
    if (h === 'localhost') return { ip: '127.0.0.1' };
    if (/\.(example|test)$/.test(h)) return { ip: h.includes('payments') ? '198.51.100.24' : '203.0.113.50' };
    return null;
  }
  /** connect to host:port from this pod: 'ok' | 'refused' | 'timeout' | 'nohost' */
  private reach(h: string, port: number): ['ok' | 'refused' | 'timeout' | 'nohost', Obj?] {
    const r = this.resolveHost(h);
    if (!r) return ['nohost'];
    if (!r.svc) return [r.ip.startsWith('10.') ? 'refused' : 'ok'];
    const sp = r.svc.spec.ports.find((p: Obj) => p.port === port);
    if (!sp) return ['refused'];
    const target = readyPods(r.svc)[0];
    if (!target) return ['refused', r.svc];
    if (!npAllows(this.pod, this.pod.metadata.namespace, target, Number(sp.targetPort))) return ['timeout', r.svc];
    return ['ok', r.svc];
  }
  private later(ms: number, text: string) {
    this.busy = window.setTimeout(() => { this.busy = 0; this.out(text); this.prompt(); }, ms);
  }
  private run(cmdline: string) {
    const nl = (s: string) => s.replace(/\n/g, '\r\n');
    const shell = this.alpine() ? 'sh' : 'bash';
    if (!cmdline) { this.prompt(); return; }
    const [cmd, ...args] = cmdline.split(/\s+/);
    const p = this.pod;
    const o = (s: string) => this.out(nl(s.endsWith('\n') || !s ? s : s + '\n'));
    switch (cmd) {
      case 'exit': case 'logout': this.exit(); return;
      case 'help': o('demo shell: ls, cd, pwd, cat, env, printenv, ps, hostname, whoami, id, uname, df, free, date, echo, curl, wget, nslookup, redis-cli, clear, exit'); break;
      case 'clear': this.out('\x1b[2J\x1b[H'); break;
      case 'pwd': o(this.cwd); break;
      case 'cd': {
        const d = this.abs(args[0] ?? this.home());
        if (this.ls(d)) this.cwd = d; else o(`${shell}: cd: ${args[0]}: No such file or directory`);
        break;
      }
      case 'ls': {
        const long = args.some((a) => a.startsWith('-') && a.includes('l'));
        const tgt = this.abs(args.find((a) => !a.startsWith('-')) ?? '.');
        const f = this.files();
        if (tgt in f) { o(tgt.split('/').pop()!); break; }
        const l = this.ls(tgt);
        if (!l) { o(`ls: cannot access '${args.find((a) => !a.startsWith('-'))}': No such file or directory`); break; }
        if (!long) { o(l.join('  ')); break; }
        o(`total ${l.length * 4}\n` + l.map((n) => {
          const full = `${tgt === '/' ? '' : tgt}/${n}`;
          const isFile = full in f;
          const size = isFile ? (f[full] ?? '').length || 4096 * 3 : 4096;
          const mode = isFile ? (f[full] === null && n === appOf(p) ? '-rwxr-xr-x' : '-rw-r--r--') : 'drwxr-xr-x';
          return `${mode} 1 ${this.user()} ${this.user()} ${String(size).padStart(6)} Dec 16 09:12 ${isFile ? n : `\x1b[1;34m${n}\x1b[0m`}`;
        }).join('\n'));
        break;
      }
      case 'cat': {
        if (!args.length) { o(''); break; }
        for (const a of args) {
          const pth = this.abs(a), f = this.files();
          if (!(pth in f)) o(`cat: ${a}: ${this.ls(pth) ? 'Is a directory' : 'No such file or directory'}`);
          else if (f[pth] === null) o(`cat: ${a}: binary file (demo)`);
          else this.out(nl(f[pth]!));
        }
        break;
      }
      case 'env': case 'printenv': o(this.env().filter(([k]) => !args[0] || k === args[0]).map(([k, v]) => (args[0] ? v : `${k}=${v}`)).join('\n')); break;
      case 'hostname': o(p.metadata.name); break;
      case 'whoami': o(this.user()); break;
      case 'id': o(this.user() === 'root' ? 'uid=0(root) gid=0(root) groups=0(root)' : this.user() === 'redis' ? 'uid=999(redis) gid=999(redis) groups=999(redis)' : 'uid=1000(app) gid=1000(app) groups=1000(app)'); break;
      case 'uname': o(args.includes('-a') ? `Linux ${p.metadata.name} 6.8.0-45-generic #45-Ubuntu SMP PREEMPT_DYNAMIC x86_64 ${this.alpine() ? 'Linux' : 'GNU/Linux'}` : 'Linux'); break;
      case 'date': o(new Date().toUTCString().replace('GMT', 'UTC')); break;
      case 'echo': o(args.join(' ').replace(/\$(\w+)/g, (_, v) => this.env().find(([k]) => k === v)?.[1] ?? '')); break;
      case 'df': o('Filesystem      Size  Used Avail Use% Mounted on\noverlay          98G   41G   53G  44% /\ntmpfs            64M     0   64M   0% /dev\n/dev/sda1        98G   41G   53G  44% /etc/hosts\nshm              64M     0   64M   0% /dev/shm'); break;
      case 'free': {
        const lim = qty(p.spec.containers[0].resources?.limits?.memory) / 1024 ** 2 || 512;
        const used = Math.round(usage(p, Date.now())[1]);
        o(`               total        used        free      shared  buff/cache   available\nMem:            7741        ${appOf(p) === 'notifications' ? 7180 : 5320}         ${appOf(p) === 'notifications' ? 140 : 1460}          12         870        ${appOf(p) === 'notifications' ? 310 : 2180}\nSwap:              0           0           0\n(cgroup: ${used}Mi used of ${lim}Mi limit)`);
        break;
      }
      case 'ps': {
        const a = appOf(p), c = p.spec.containers[0];
        const main = a === 'redis' ? 'redis-server *:6379' : a === 'prometheus' ? '/bin/prometheus --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/prometheus' : (c.command ?? [`/app/${a || c.name}`]).join(' ') + (c.args ? ` ${c.args.join(' ')}` : '');
        o(`PID   USER     TIME  COMMAND\n    1 ${this.user().padEnd(8)} ${Math.floor((Date.now() - Date.parse(p.status.startTime ?? p.metadata.creationTimestamp)) / 60000) % 600}:${String(Math.floor(Math.random() * 60)).padStart(2, '0')} ${main}\n   ${30 + (hashStr(p.metadata.name) % 40)} ${this.user().padEnd(8)}  0:00 ${shell}\n   ${71 + (hashStr(p.metadata.name) % 40)} ${this.user().padEnd(8)}  0:00 ps ${args.join(' ')}`);
        break;
      }
      case 'kill': o(`${shell}: kill: (${args[args.length - 1] ?? ''}) - Operation not permitted`); break;
      case 'nslookup': case 'dig': case 'host': {
        const h = args.find((a) => !a.startsWith('-'));
        if (!h) { o('usage: nslookup <name>'); break; }
        const r = this.resolveHost(h);
        const fq = r?.svc ? `${r.svc.metadata.name}.${r.svc.metadata.namespace}.svc.cluster.local` : h;
        this.later(150, nl(r ? `Server:\t\t10.96.0.10\nAddress:\t10.96.0.10:53\n\nName:\t${fq}\nAddress: ${r.ip}\n` : `Server:\t\t10.96.0.10\nAddress:\t10.96.0.10:53\n\n** server can't find ${h}.${p.metadata.namespace}.svc.cluster.local: NXDOMAIN\n`));
        return;
      }
      case 'curl': case 'wget': {
        const url = args.find((a) => !a.startsWith('-'));
        if (!url) { o(cmd === 'curl' ? "curl: try 'curl --help' for more information" : 'wget: missing URL'); break; }
        const m = /^(?:(https?):\/\/)?([^/:]+)(?::(\d+))?(\/.*)?$/.exec(url);
        if (!m) { o(`${cmd}: (3) URL rejected: Bad hostname`); break; }
        const port = Number(m[3] ?? (m[1] === 'https' ? 443 : 80));
        const [res, svc] = this.reach(m[2], port);
        const verbose = args.includes('-v') || args.includes('-I') || args.includes('-i');
        if (res === 'nohost') { this.later(120, nl(cmd === 'curl' ? `curl: (6) Could not resolve host: ${m[2]}\n` : `wget: bad address '${m[2]}'\n`)); return; }
        if (res === 'refused') { this.later(40, nl(cmd === 'curl' ? `curl: (7) Failed to connect to ${m[2]} port ${port} after 2 ms: Couldn't connect to server\n${svc ? `(demo: service ${svc.metadata.name} has no ready endpoint)\n` : ''}` : `wget: can't connect to remote host: Connection refused\n`)); return; }
        if (res === 'timeout') { this.later(3000, nl(cmd === 'curl' ? `curl: (28) Failed to connect to ${m[2]} port ${port} after 3001 ms: Timeout was reached\n(demo: packets dropped, a NetworkPolicy does not let this pod in)\n` : `wget: download timed out\n`)); return; }
        const app = svc ? appOf(svc) : '';
        const body = svc ? JSON.stringify({ service: app || svc.metadata.name, status: 'ok', pod: readyPods(svc)[0]?.metadata.name, path: m[4] ?? '/' }) : '{"status":"ok","note":"demo answer"}';
        this.later(60 + Math.random() * 120, nl((verbose ? `HTTP/1.1 200 OK\nContent-Type: application/json\nContent-Length: ${body.length}\n\n` : '') + body + '\n'));
        return;
      }
      case 'redis-cli': {
        const hi = args.indexOf('-h');
        const host = hi >= 0 ? args[hi + 1] : appOf(p) === 'redis' ? 'localhost' : '127.0.0.1';
        const cmdArgs = args.filter((a, j) => !a.startsWith('-') && args[j - 1] !== '-h' && args[j - 1] !== '-p');
        if (host === 'localhost' || host === '127.0.0.1') {
          if (appOf(p) !== 'redis') { this.later(30, nl('Could not connect to Redis at 127.0.0.1:6379: Connection refused\n')); return; }
          o(cmdArgs[0]?.toLowerCase() === 'ping' || !cmdArgs.length ? 'PONG' : cmdArgs[0].toLowerCase() === 'dbsize' ? '(integer) 4821' : cmdArgs[0].toLowerCase() === 'info' ? '# Server\r\nredis_version:7.2.5\r\nconnected_clients:' + (appPods('shop', 'catalog').length + 1) : '(demo) OK');
          break;
        }
        const [res] = this.reach(host, 6379);
        if (res === 'ok') { this.later(40, nl('PONG\n')); return; }
        this.later(res === 'timeout' ? 3000 : 40, nl(res === 'nohost' ? `Could not connect to Redis at ${host}:6379: Name does not resolve\n` : res === 'timeout' ? `Could not connect to Redis at ${host}:6379: Connection timed out\n(demo: packets dropped, a NetworkPolicy does not let this pod in)\n` : `Could not connect to Redis at ${host}:6379: Connection refused\n`));
        return;
      }
      case 'top': o('top: (demo) not available, try ps'); break;
      case 'apt': case 'apt-get': case 'apk': case 'yum': o(`${cmd}: (demo) package installs are not simulated`); break;
      case 'sudo': o(`${shell}: sudo: command not found`); break;
      default:
        if (cmd.startsWith('./') || cmd.startsWith('/')) { o(`${shell}: ${cmd}: Permission denied`); break; }
        o(`${shell}: ${cmd}: command not found`);
    }
    this.prompt();
  }
}

export function demoSocket(ns: string, pod: string, container: string): WebSocket {
  return new DemoSocket(ns, pod, container) as unknown as WebSocket;
}
