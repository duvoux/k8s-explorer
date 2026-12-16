// /k8s flows view, the data part: flow records from the bridge (/flows, see k8s-bridge.py --flows), IP → pod /
// service / node resolution, aggregation over a time window, NetworkPolicy evaluation and the CNI's abilities.

import { getJson, type Bridge } from './k8s';

type Obj = any;

// ── Records served by the bridge ──
// flows:   [proto, client, origDst, origPort, realDst, realPort, tracked, new, pktsOut, bytesOut, pktsIn, bytesIn, unreplied, established, svc?]
// drops:   [reason, src, dst, proto, dport, count]
// retrans: [src, dst, dport, count]
export interface FlowRecord {
  node: string; mode: string; src?: string; t: number; dt?: number; acct?: boolean; err?: string;
  flows?: (string | number)[][]; drops?: (string | number)[][]; retrans?: (string | number)[][];
}
export interface FlowAgent { node: string; pod: string; ready: boolean; phase: string; error: string; last: number; acct: boolean | null }
export interface FlowSnapshot { mode: string; status: string; message: string; now: number; keep: number; agents: FlowAgent[]; records: FlowRecord[] }

export const fetchFlows = (b: Bridge, since: number, signal?: AbortSignal) =>
  getJson<FlowSnapshot>(b, `/flows?since=${Math.floor(since)}`, 'application/json', signal);

// ── Endpoints ──
export type EndKind = 'pod' | 'svc' | 'node' | 'ext';
export interface Endpoint {
  kind: EndKind; key: string; ip: string; name: string; ns?: string;
  labels?: Record<string, string>; obj?: Obj; node?: string;
}

const PRIVATE = [/^10\./, /^192\.168\./, /^172\.(1[6-9]|2\d|3[01])\./, /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, /^f[cd]/i, /^fe80/i];
export const isPrivate = (ip: string) => PRIVATE.some((r) => r.test(ip));

/** What the cluster objects say about IP addresses: pods, service cluster IPs and node ports, nodes */
export class Resolver {
  private byIp = new Map<string, Endpoint>();
  private nodePorts = new Map<number, Endpoint>();
  private nodeIps = new Set<string>();
  readonly pods = new Map<string, Endpoint>();

  constructor(pods: Obj[], svcs: Obj[], nodes: Obj[], ciliumNodes: Obj[] = []) {
    for (const n of nodes) {
      const e: Endpoint = { kind: 'node', key: `node:${n.metadata.name}`, ip: '', name: n.metadata.name, obj: n, labels: n.metadata.labels };
      for (const a of n.status?.addresses ?? []) {
        if (a.type === 'InternalIP' || a.type === 'ExternalIP') { this.byIp.set(a.address, { ...e, ip: a.address }); this.nodeIps.add(a.address); }
      }
      // Cilium's addresses of the node (router and health endpoint)
      const ann = n.metadata.annotations ?? {};
      for (const k of ['network.cilium.io/ipv4-cilium-host', 'network.cilium.io/ipv6-cilium-host', 'network.cilium.io/ipv4-health-ip', 'network.cilium.io/ipv6-health-ip', 'io.cilium.network.ipv4-cilium-host', 'io.cilium.network.ipv4-health-ip']) {
        if (ann[k]) this.byIp.set(ann[k], { ...e, ip: ann[k] });
      }
      // The node's own address on its pod network (first IP of its pod CIDR): kubelet probes, host traffic
      for (const c of n.spec?.podCIDRs ?? (n.spec?.podCIDR ? [n.spec.podCIDR] : [])) {
        const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\//.exec(c);
        if (m) { const gw = `${m[1]}.${m[2]}.${m[3]}.${Number(m[4]) + 1}`; this.byIp.set(gw, { ...e, ip: gw }); }
      }
    }
    // Cilium: the node's router (cilium_host) and health addresses, from its CiliumNode
    for (const cn of ciliumNodes) {
      const n = nodes.find((x) => x.metadata.name === cn.metadata.name);
      if (!n) continue;
      const e: Endpoint = { kind: 'node', key: `node:${n.metadata.name}`, ip: '', name: n.metadata.name, obj: n, labels: n.metadata.labels };
      const ips = [...(cn.spec?.addresses ?? []).filter((a: Obj) => a.type === 'CiliumInternalIP').map((a: Obj) => a.ip), cn.spec?.health?.ipv4, cn.spec?.health?.ipv6];
      for (const ip of ips) if (ip) this.byIp.set(ip, { ...e, ip });
    }
    // Running pods win over finished ones that kept the same IP
    const rank = (p: Obj) => (p.status?.phase === 'Running' ? 2 : p.status?.phase === 'Pending' ? 1 : 0);
    for (const p of [...pods].sort((a, b) => rank(a) - rank(b))) {
      if (p.spec?.hostNetwork) continue;
      const e: Endpoint = {
        kind: 'pod', key: `pod:${p.metadata.uid}`, ip: p.status?.podIP ?? '', name: p.metadata.name, ns: p.metadata.namespace,
        labels: p.metadata.labels ?? {}, obj: p, node: p.spec?.nodeName,
      };
      this.pods.set(p.metadata.uid, e);
      for (const a of p.status?.podIPs ?? (p.status?.podIP ? [{ ip: p.status.podIP }] : [])) this.byIp.set(a.ip, { ...e, ip: a.ip });
    }
    for (const s of svcs) {
      const e: Endpoint = { kind: 'svc', key: `svc:${s.metadata.uid}`, ip: '', name: s.metadata.name, ns: s.metadata.namespace, labels: s.metadata.labels, obj: s };
      for (const ip of s.spec?.clusterIPs ?? (s.spec?.clusterIP ? [s.spec.clusterIP] : [])) if (ip && ip !== 'None') this.byIp.set(ip, { ...e, ip });
      for (const ing of s.status?.loadBalancer?.ingress ?? []) if (ing.ip) this.byIp.set(ing.ip, { ...e, ip: ing.ip });
      for (const p of s.spec?.ports ?? []) if (p.nodePort) this.nodePorts.set(p.nodePort, e);
    }
  }

  get(ip: string): Endpoint {
    return this.byIp.get(ip) ?? { kind: 'ext', key: `ext:${ip}`, ip, name: ip };
  }

  /** A node IP on a NodePort is that service */
  service(ip: string, port: number): Endpoint | null {
    const e = this.byIp.get(ip);
    if (e?.kind === 'svc') return e;
    if (this.nodeIps.has(ip) && this.nodePorts.has(port)) return { ...this.nodePorts.get(port)!, ip };
    return null;
  }
}

// ── Aggregated flows ──
/** Packets freed while a connection ends (late data, closed socket): listed, but not a "dropped" flow */
const MINOR_DROPS = new Set(['TCP_ABORT_ON_DATA', 'TCP_OLD_DATA', 'TCP_OLD_ACK', 'TCP_TOO_OLD_ACK', 'TCP_OLD_SEQUENCE', 'TCP_CLOSE', 'SOCKET_CLOSE', 'QUEUE_PURGE', 'TCP_RFC7323_PAWS', 'TCP_INVALID_SEQUENCE']);
export type Verdict = 'ok' | 'retrans' | 'unreplied' | 'dropped' | 'denied';
export interface Flow {
  key: string; proto: string;
  client: Endpoint; svc: Endpoint | null; server: Endpoint;
  /** port the client asked for (the service's), and the server's real port */
  port: number; serverPort: number;
  tracked: number; established: number; newConns: number;
  pktsOut: number; bytesOut: number; pktsIn: number; bytesIn: number;
  unreplied: number; drops: number; retrans: number; reasons: Map<string, number>;
  first: number; last: number; nodes: Set<string>;
  /** bytes (or Hubble events) per second over the window */
  rate: number;
  policy: PolicyResult | null;
  verdict: Verdict;
}

export function aggregate(records: FlowRecord[], from: number, to: number, r: Resolver): Flow[] {
  const flows = new Map<string, Flow>();
  // Same flow seen in the conntrack table of two nodes (cross-node pod traffic): only count it on the
  // client's node, else the server's, else every node (max per read).
  const recs = records.filter((x) => x.t * 1000 >= from && x.t * 1000 <= to);
  const nodesSeen = new Set(recs.map((x) => x.node));
  const homeOf = (c: Endpoint, s: Endpoint) => (c.node && nodesSeen.has(c.node) ? c.node : s.node && nodesSeen.has(s.node) ? s.node : '');
  const make = (proto: string, client: Endpoint, svc: Endpoint | null, server: Endpoint, port: number, serverPort: number): Flow => {
    const key = `${proto}|${client.key}|${svc?.key ?? ''}|${server.key}|${serverPort}`;
    let f = flows.get(key);
    if (!f) {
      f = {
        key, proto, client, svc, server, port, serverPort, tracked: 0, established: 0, newConns: 0, pktsOut: 0, bytesOut: 0, pktsIn: 0, bytesIn: 0,
        unreplied: 0, drops: 0, retrans: 0, reasons: new Map(), first: Infinity, last: 0, nodes: new Set(), rate: 0, policy: null, verdict: 'ok',
      };
      flows.set(key, f);
    }
    return f;
  };
  // index for drops and retransmits: client ip | destination ip (service or real) | port → flow, and without the port
  const idx = new Map<string, Flow>();
  const pair = new Map<string, Flow>();
  const find = (src: string, dst: string, port: number) =>
    idx.get(`${src}|${dst}|${port}`) ?? pair.get(`${dst}|${src}`) ?? pair.get(`${src}|${dst}`);
  const latest = new Map<string, number>(); // flow key → t of the read giving tracked / established

  for (const rec of recs) {
    const t = rec.t * 1000;
    for (const row of rec.flows ?? []) {
      const [proto, cip, odst, oport, rdst, rport, tracked, nw, po, bo, pi, bi, unrep, est, svcName] = row as [string, string, string, string, string, string, number, number, number, number, number, number, number, number, string?];
      const port = Number(oport) || 0, serverPort = Number(rport) || port;
      const client = r.get(cip);
      let svc = r.service(odst, port);
      // Answer from the same address: no NAT, the destination is the server itself
      const server = r.get(rdst && rdst !== cip ? rdst : odst);
      if (svc && server.key === svc.key) svc = null;
      if (!svc && svcName) svc = { kind: 'svc', key: `svcname:${svcName}`, ip: '', name: String(svcName).split('/')[1], ns: String(svcName).split('/')[0] };
      // Answers seen from the server's side (the server's node conntrack only knows it as a destination)
      if (client.kind === 'ext' && server.kind === 'ext') continue;
      const home = homeOf(client, server);
      if (home && rec.node !== home) continue;
      const f = make(proto, client, svc, server, port, serverPort);
      f.nodes.add(rec.node);
      f.newConns += nw; f.pktsOut += po; f.bytesOut += bo; f.pktsIn += pi; f.bytesIn += bi;
      if (po || pi || nw) { f.first = Math.min(f.first, t); f.last = Math.max(f.last, t); }
      const lk = `${f.key}|${rec.node}`;
      if ((latest.get(lk) ?? 0) <= t) {
        latest.set(lk, t);
        f.tracked = Math.max(f.tracked, tracked);
        f.established = Math.max(f.established, est);
        f.unreplied = Math.max(f.unreplied, unrep);
      }
      idx.set(`${cip}|${odst}|${port}`, f);
      idx.set(`${cip}|${rdst}|${serverPort}`, f);
      if (!pair.has(`${cip}|${odst}`)) pair.set(`${cip}|${odst}`, f);
      if (rdst && !pair.has(`${cip}|${rdst}`)) pair.set(`${cip}|${rdst}`, f);
    }
  }
  for (const rec of recs) {
    const t = rec.t * 1000;
    for (const [reason, src, dst, proto, dport, n] of (rec.drops ?? []) as [string, string, string, string, number, number][]) {
      // a dropped answer belongs to the flow the other way round (find also looks there)
      let f = find(src, dst, dport);
      if (!f) {
        const client = r.get(src), server = r.get(dst);
        if (client.kind === 'ext' && server.kind === 'ext') continue;
        f = make(String(proto), client, r.service(dst, dport), server, dport, dport);
        idx.set(`${src}|${dst}|${dport}`, f);
        pair.set(`${src}|${dst}`, f);
      }
      if (!MINOR_DROPS.has(reason) && !reason.startsWith('NOT_SPECIFIED@')) f.drops += n;
      f.reasons.set(reason, (f.reasons.get(reason) ?? 0) + n);
      f.first = Math.min(f.first, t); f.last = Math.max(f.last, t);
      f.nodes.add(rec.node);
    }
    for (const [src, dst, dport, n] of (rec.retrans ?? []) as [string, string, number, number][]) {
      let f = find(src, dst, dport);
      if (!f) {
        const client = r.get(src), server = r.get(dst);
        if (client.kind === 'ext' && server.kind === 'ext') continue;
        const svc = r.service(dst, dport);
        // A connection to a service that never got through: conntrack has nothing, but its dropped SYNs (ebpf)
        // went to one of the service's pods. Attach the retransmits to that flow, else to "client → service → ?".
        const sel = svc?.obj?.spec?.selector;
        const viaDrop = svc && sel ? [...flows.values()].filter((x) => x.client.key === client.key && x.drops && x.server.kind === 'pod' &&
          x.server.ns === svc.ns && selects({ matchLabels: sel }, x.server.labels)) : [];
        for (const x of viaDrop) { x.svc ??= svc; x.port = dport; }
        if (viaDrop.length) f = viaDrop[0];
        else f = make('tcp', client, svc, svc ? { kind: 'ext', key: `unknown:${svc.key}`, ip: '', name: '?' } : server, dport, dport);
        idx.set(`${src}|${dst}|${dport}`, f);
      }
      f.retrans += n;
      f.first = Math.min(f.first, t); f.last = Math.max(f.last, t);
    }
  }
  const span = Math.max(5, (to - from) / 1000);
  for (const f of flows.values()) {
    f.rate = (f.bytesOut + f.bytesIn || f.pktsOut + f.pktsIn) / span;
    if (!isFinite(f.first)) f.first = f.last = 0;
    f.verdict = f.drops ? 'dropped' : f.unreplied && !f.pktsIn && !f.bytesIn ? 'unreplied'
      : f.server.name === '?' || (f.retrans && !f.tracked && !f.pktsIn) ? 'unreplied' : f.retrans ? 'retrans' : 'ok';
  }
  return [...flows.values()];
}

// ── NetworkPolicy evaluation (Kubernetes semantics: a pod selected by a policy of a type is isolated for that
// direction; a connection is allowed if one of those policies allows it; policies only add allowances) ──

export interface PolicyResult {
  ingress: 'open' | 'allow' | 'deny' | 'n/a'; egress: 'open' | 'allow' | 'deny' | 'n/a';
  /** policies that isolate, and those that allow (ns/name) */
  isolating: string[]; allowing: string[];
}

export function selects(sel: Obj | undefined, labels: Record<string, string> | undefined): boolean {
  if (!sel) return true;
  const l = labels ?? {};
  for (const [k, v] of Object.entries(sel.matchLabels ?? {})) if (l[k] !== v) return false;
  for (const e of sel.matchExpressions ?? []) {
    const has = Object.prototype.hasOwnProperty.call(l, e.key);
    if (e.operator === 'In' && !(has && e.values?.includes(l[e.key]))) return false;
    if (e.operator === 'NotIn' && has && e.values?.includes(l[e.key])) return false;
    if (e.operator === 'Exists' && !has) return false;
    if (e.operator === 'DoesNotExist' && has) return false;
  }
  return true;
}

function ipToBig(ip: string): bigint | null {
  if (ip.includes(':')) {
    const [h, t = ''] = ip.split('::');
    const a = h ? h.split(':') : [], b = t ? t.split(':') : [];
    const parts = ip.includes('::') ? [...a, ...Array(8 - a.length - b.length).fill('0'), ...b] : a;
    if (parts.length !== 8) return null;
    return parts.reduce((n, p) => (n << 16n) + BigInt(parseInt(p || '0', 16)), 0n);
  }
  const p = ip.split('.').map(Number);
  return p.length === 4 && p.every((x) => x >= 0 && x < 256) ? p.reduce((n, x) => (n << 8n) + BigInt(x), 0n) : null;
}
export function inCidr(ip: string, cidr: string): boolean {
  const [base, bits] = cidr.split('/');
  if (base.includes(':') !== ip.includes(':')) return false;
  const a = ipToBig(ip), b = ipToBig(base);
  if (a == null || b == null) return false;
  const width = ip.includes(':') ? 128n : 32n;
  const n = BigInt(bits ?? width);
  const shift = width - n;
  return a >> shift === b >> shift;
}

export class PolicyEngine {
  private byNs = new Map<string, Obj[]>();
  private nsLabels = new Map<string, Record<string, string>>();
  constructor(readonly policies: Obj[], namespaces: Obj[]) {
    for (const p of policies) (this.byNs.get(p.metadata.namespace) ?? this.byNs.set(p.metadata.namespace, []).get(p.metadata.namespace)!).push(p);
    for (const n of namespaces) this.nsLabels.set(n.metadata.name, { 'kubernetes.io/metadata.name': n.metadata.name, ...(n.metadata.labels ?? {}) });
  }

  private types(p: Obj): string[] {
    return p.spec?.policyTypes ?? ['Ingress', ...(p.spec?.egress ? ['Egress'] : [])];
  }

  /** Policies of that direction selecting this pod */
  selecting(pod: Endpoint, dir: 'Ingress' | 'Egress'): Obj[] {
    if (pod.kind !== 'pod') return [];
    return (this.byNs.get(pod.ns!) ?? []).filter((p) => this.types(p).includes(dir) && selects(p.spec?.podSelector, pod.labels));
  }

  private peer(peer: Obj, other: Endpoint, policyNs: string): boolean {
    if (peer.ipBlock) {
      // Pod IPs: whether ipBlock applies to them depends on the CNI; external addresses always
      if (!other.ip || !inCidr(other.ip, peer.ipBlock.cidr)) return false;
      return !(peer.ipBlock.except ?? []).some((c: string) => inCidr(other.ip, c));
    }
    if (other.kind !== 'pod') return false;
    const nsOk = peer.namespaceSelector ? selects(peer.namespaceSelector, this.nsLabels.get(other.ns!)) : other.ns === policyNs;
    return nsOk && (!peer.podSelector || selects(peer.podSelector, other.labels));
  }

  private port(ports: Obj[] | undefined, proto: string, port: number, target: Endpoint): boolean {
    if (!ports?.length) return true;
    return ports.some((p) => {
      if ((p.protocol ?? 'TCP').toLowerCase() !== proto.toLowerCase()) return false;
      if (p.port == null) return true;
      if (typeof p.port === 'number') return p.endPort ? port >= p.port && port <= p.endPort : port === p.port;
      // named port: looked up in the containers of the pod the policy is about
      const pod = target.obj;
      return (pod?.spec?.containers ?? []).some((c: Obj) => (c.ports ?? []).some((cp: Obj) => cp.name === p.port && cp.containerPort === port));
    });
  }

  evaluate(f: Flow): PolicyResult {
    const res: PolicyResult = { ingress: 'n/a', egress: 'n/a', isolating: [], allowing: [] };
    const name = (p: Obj) => `${p.metadata.namespace}/${p.metadata.name}`;
    if (f.server.kind === 'pod') {
      const pols = this.selecting(f.server, 'Ingress');
      if (!pols.length) res.ingress = 'open';
      else {
        res.isolating.push(...pols.map(name));
        const ok = pols.filter((p) => (p.spec?.ingress ?? []).some((rule: Obj) =>
          (!rule.from?.length || rule.from.some((peer: Obj) => this.peer(peer, f.client, p.metadata.namespace))) && this.port(rule.ports, f.proto, f.serverPort, f.server)));
        res.allowing.push(...ok.map(name));
        res.ingress = ok.length ? 'allow' : 'deny';
      }
    }
    if (f.client.kind === 'pod') {
      const pols = this.selecting(f.client, 'Egress');
      if (!pols.length) res.egress = 'open';
      else {
        res.isolating.push(...pols.map(name));
        const ok = pols.filter((p) => (p.spec?.egress ?? []).some((rule: Obj) =>
          (!rule.to?.length || rule.to.some((peer: Obj) => this.peer(peer, f.server, p.metadata.namespace))) && this.port(rule.ports, f.proto, f.serverPort, f.server)));
        res.allowing.push(...ok.map(name));
        res.egress = ok.length ? 'allow' : 'deny';
      }
    }
    res.isolating = [...new Set(res.isolating)];
    res.allowing = [...new Set(res.allowing)];
    return res;
  }
}

// ── CNI: who enforces what ──
export interface Cni {
  name: string;
  /** NetworkPolicy enforced: yes / no / unknown */
  netpol: 'yes' | 'no' | 'unknown';
  /** kubernetes.io/ingress-bandwidth and egress-bandwidth honoured */
  bandwidth: 'yes' | 'egress' | 'no' | 'unknown';
  /** CiliumNetworkPolicy (with deny rules) available */
  ciliumPolicy: boolean;
  note: string;
}

export function detectCni(daemonsets: Obj[], crds: string[]): Cni {
  const names = daemonsets.map((d) => `${d.metadata.name} ${(d.spec?.template?.spec?.containers ?? []).map((c: Obj) => c.image).join(' ')}`).join('\n');
  const has = (re: RegExp) => re.test(names);
  if (has(/\bcilium\b/)) return { name: 'Cilium', netpol: 'yes', bandwidth: 'egress', ciliumPolicy: crds.includes('ciliumnetworkpolicies.cilium.io'), note: 'cilium' };
  if (has(/calico-node/)) return { name: 'Calico', netpol: 'yes', bandwidth: 'yes', ciliumPolicy: false, note: 'calico' };
  if (has(/antrea/)) return { name: 'Antrea', netpol: 'yes', bandwidth: 'unknown', ciliumPolicy: false, note: 'antrea' };
  if (has(/weave/)) return { name: 'Weave Net', netpol: 'yes', bandwidth: 'unknown', ciliumPolicy: false, note: 'weave' };
  if (has(/kindnet/)) {
    // kindnetd embeds kube-network-policies since 2024 (image tags v2024…); older ones enforce nothing
    const tag = /kindnetd:v(\d{8})/.exec(names)?.[1];
    return { name: 'kindnet', netpol: tag ? (tag >= '20240813' ? 'yes' : 'no') : 'unknown', bandwidth: 'no', ciliumPolicy: false, note: 'kindnet' };
  }
  if (has(/kube-network-policies/)) return { name: '+ kube-network-policies', netpol: 'yes', bandwidth: 'unknown', ciliumPolicy: false, note: 'knp' };
  if (has(/aws-node/)) return { name: 'AWS VPC CNI', netpol: has(/aws-network-policy-agent/) ? 'yes' : 'unknown', bandwidth: 'unknown', ciliumPolicy: false, note: 'aws' };
  if (has(/flannel/)) return { name: 'Flannel', netpol: 'no', bandwidth: 'yes', ciliumPolicy: false, note: 'flannel' };
  return { name: '?', netpol: 'unknown', bandwidth: 'unknown', ciliumPolicy: false, note: '' };
}

// ── Formatting ──
export function fmtBytes(n: number): string {
  if (n < 1024) return `${Math.round(n)} B`;
  const u = ['KiB', 'MiB', 'GiB', 'TiB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n < 10 ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
}
export const endLabel = (e: Endpoint) => (e.kind === 'pod' || e.kind === 'svc' ? `${e.ns}/${e.name}` : e.kind === 'node' ? `node/${e.name}` : e.name);
