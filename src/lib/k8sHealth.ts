// /k8s health board: one snapshot of the cluster (or one namespace) read through the bridge, then
// deterministic rules that turn it into a score, a few gauges and a prioritised list of issues.
// P1 = something is down now, P2 = degraded or about to break, P3 = to watch, P4 = good practice.

import { getJson, K8sError, type Bridge } from './k8s';

export type Lang = 'fr' | 'en' | 'es';
type Obj = any;

export interface Snapshot {
  at: number;
  ns: string;
  nodes: Obj[]; pods: Obj[]; deploys: Obj[]; sts: Obj[]; ds: Obj[]; rs: Obj[]; jobs: Obj[];
  svcs: Obj[]; slices: Obj[] | null; pvcs: Obj[]; events: Obj[];
  nodeUsage: Map<string, { cpu: number; mem: number }> | null;
  /** Lists the bridge's kubeconfig may not read (RBAC) */
  denied: string[];
}

export type Prio = 1 | 2 | 3 | 4;
export type Category = 'availability' | 'stability' | 'capacity' | 'config' | 'security' | 'hygiene';

export interface Issue {
  prio: Prio;
  category: Category;
  title: string;
  /** kind/ns/name of the object to diagnose or open */
  kind: string; ns?: string; name: string;
  /** what it breaks, in one line */
  impact: string;
  evidence: string[];
  hint?: string;
  /** Full object, for the "why?" diagnosis */
  obj?: Obj;
  /** For grouped good-practice rules: the objects concerned */
  members?: string[];
}

export interface Gauge { key: string; label: string; ok: number; total: number; note?: string; level: 'ok' | 'warn' | 'bad' | 'none' }

export interface Report {
  score: number;
  verdict: 'healthy' | 'watch' | 'degraded' | 'critical';
  gauges: Gauge[];
  issues: Issue[];
  byNs: { ns: string; pods: number; podsOk: number; p: [number, number, number, number] }[];
  warnings: { reason: string; count: number }[];
  warnTotal: number;
}

// ── Snapshot ──

const QTY: Record<string, number> = { n: 1e-9, u: 1e-6, m: 1e-3, '': 1, k: 1e3, M: 1e6, G: 1e9, T: 1e12, Ki: 1024, Mi: 1024 ** 2, Gi: 1024 ** 3, Ti: 1024 ** 4 };
export const qty = (v: string | undefined) => { const m = /^(\d+(?:\.\d+)?)([a-zA-Z]*)$/.exec(v ?? ''); return m ? Number(m[1]) * (QTY[m[2]] ?? 1) : 0; };

export async function snapshot(b: Bridge, ns: string, signal?: AbortSignal): Promise<Snapshot> {
  const nsp = ns ? `/namespaces/${encodeURIComponent(ns)}` : '';
  const denied: string[] = [];
  const list = async (label: string, path: string, kind: string, optional = false): Promise<Obj[] | null> => {
    try {
      const l = await getJson<{ items: Obj[] }>(b, `${path}${path.includes('?') ? '&' : '?'}limit=3000`, 'application/json', signal);
      return (l.items ?? []).map((o) => ({ kind, ...o }));
    } catch (e) {
      if (signal?.aborted) throw e;
      // Bridge down (network error) or token refused: no report rather than an empty, "healthy" one
      if (!(e instanceof K8sError) || e.status === 401) throw e;
      if (!optional || (e instanceof K8sError && e.status === 403)) denied.push(label);
      return null;
    }
  };
  const [nodes, pods, deploys, sts, ds, rs, jobs, svcs, slices, pvcs, events, nm] = await Promise.all([
    list('nodes', '/api/v1/nodes', 'Node'),
    list('pods', `/api/v1${nsp}/pods`, 'Pod'),
    list('deployments', `/apis/apps/v1${nsp}/deployments`, 'Deployment'),
    list('statefulsets', `/apis/apps/v1${nsp}/statefulsets`, 'StatefulSet'),
    list('daemonsets', `/apis/apps/v1${nsp}/daemonsets`, 'DaemonSet'),
    list('replicasets', `/apis/apps/v1${nsp}/replicasets`, 'ReplicaSet'),
    list('jobs', `/apis/batch/v1${nsp}/jobs`, 'Job'),
    list('services', `/api/v1${nsp}/services`, 'Service'),
    list('endpointslices', `/apis/discovery.k8s.io/v1${nsp}/endpointslices`, 'EndpointSlice', true),
    list('persistentvolumeclaims', `/api/v1${nsp}/persistentvolumeclaims`, 'PersistentVolumeClaim'),
    list('events', `/api/v1${nsp}/events?fieldSelector=type%3DWarning`, 'Event'),
    list('metrics', '/apis/metrics.k8s.io/v1beta1/nodes', 'NodeMetrics', true),
  ]);
  let nodeUsage: Snapshot['nodeUsage'] = null;
  if (nm) nodeUsage = new Map(nm.map((m) => [m.metadata.name, { cpu: qty(m.usage?.cpu), mem: qty(m.usage?.memory) }]));
  return {
    at: Date.now(), ns,
    nodes: nodes ?? [], pods: pods ?? [], deploys: deploys ?? [], sts: sts ?? [], ds: ds ?? [], rs: rs ?? [], jobs: jobs ?? [],
    svcs: svcs ?? [], slices, pvcs: pvcs ?? [], events: events ?? [], nodeUsage, denied,
  };
}

// ── Strings ──

const M = {
  fr: {
    nodeDown: (n: string) => `Nœud ${n} non prêt`, nodeDownImpact: 'ses pods ne répondent plus et ne sont pas replanifiés tout de suite',
    pressure: (n: string, c: string) => `Nœud ${n} sous pression (${c})`, pressureImpact: 'le kubelet va expulser des pods',
    cordoned: (n: string) => `Nœud ${n} isolé (cordon)`, cordonedImpact: 'plus aucun pod n’y sera planifié',
    hot: (n: string, what: string, p: number) => `Nœud ${n} : ${what} à ${p} %`, hotImpact: 'risque de lenteur, d’OOM ou d’expulsion',
    down: (k: string, n: string) => `${k} ${n} indisponible`, downImpact: (r: number, d: number) => `${r}/${d} réplica prêt : le service rendu est arrêté`,
    degraded: (k: string, n: string) => `${k} ${n} dégradé`, degradedImpact: (r: number, d: number) => `${r}/${d} réplicas prêts : capacité réduite, plus de marge en cas de panne`,
    stalled: (n: string) => `Déploiement ${n} bloqué`, stalledImpact: 'la nouvelle version ne se déploie pas (ProgressDeadlineExceeded)',
    pod: (n: string) => `Pod ${n} en échec`, podImpact: 'pod isolé sans contrôleur : personne ne le recrée',
    oom: (n: string) => `${n} : mémoire insuffisante (OOMKilled)`, oomImpact: 'le conteneur est tué et redémarre, requêtes perdues',
    oomHint: 'Augmentez resources.limits.memory ou cherchez la fuite mémoire.',
    restarts: (n: string, c: number) => `${n} : ${c} redémarrages`, restartsImpact: 'instable : coupures courtes à chaque redémarrage',
    pending: (n: string) => `${n} : pods en attente`, pendingImpact: 'des réplicas ne démarrent pas',
    stuck: (n: string) => `${n} : suppression bloquée`, stuckImpact: 'l’objet reste et peut bloquer un redéploiement', stuckHint: 'Vérifiez les finalizers et l’état du nœud.',
    svc: (n: string) => `Service ${n} sans backend prêt`, svcImpact: 'tout appel vers ce service échoue',
    cause: 'cause probable :', svcHint: 'Vérifiez que le sélecteur correspond aux labels des pods et que ceux-ci sont prêts.',
    svcPods: (r: number, n: number) => `pods ciblés : ${r}/${n} prêts`, svcAlso: (n: string) => `le Service ${n} ne répond plus`,
    svcNoEp: (n: string) => `Service ${n} : pods prêts mais aucun endpoint`, svcNoEpImpact: 'le service ne route vers aucun pod malgré des pods prêts',
    svcNoEpHint: 'Le targetPort doit exister dans les conteneurs (ports[].name pour un port nommé).', svcPortMissing: (x: string) => `port nommé « ${x} » absent des conteneurs ciblés`,
    svcOrphan: (n: number) => `${n} service(s) sans aucun pod correspondant`, svcOrphanImpact: 'inutilisés, ou composant absent (ex. kube-proxy remplacé par Cilium)',
    svcOrphanHint: 'Supprimez-les ou désactivez-les dans le chart qui les crée.',
    metricsOnly: 'seule la collecte de métriques est touchée',
    lb: (n: string) => `LoadBalancer ${n} sans adresse externe`, lbImpact: 'injoignable depuis l’extérieur',
    pvcLost: (n: string) => `Volume ${n} perdu (Lost)`, pvcLostImpact: 'les données ne sont plus accessibles',
    pvcPending: (n: string) => `Volume ${n} en attente`, pvcPendingImpact: 'les pods qui l’utilisent ne démarrent pas',
    job: (n: string) => `Job ${n} en échec`, jobImpact: 'le traitement n’a pas abouti',
    evicted: (c: number) => `${c} pods expulsés ou terminés en erreur à nettoyer`, evictedImpact: 'encombrent les listes et masquent les vrais problèmes',
    evictedHint: 'kubectl delete pod --field-selector=status.phase=Failed -A',
    noLimits: 'Conteneurs sans limite mémoire', noLimitsImpact: 'un seul pod peut saturer un nœud entier',
    noRequests: 'Conteneurs sans requests CPU/mémoire', noRequestsImpact: 'le planificateur place les pods à l’aveugle',
    noProbe: 'Déploiements exposés sans readinessProbe', noProbeImpact: 'du trafic part vers des pods pas encore prêts',
    latest: 'Images en :latest ou sans tag', latestImpact: 'versions non reproductibles, retours arrière impossibles',
    single: 'Déploiements à un seul réplica', singleImpact: 'pas de redondance : coupure à chaque redémarrage ou maintenance',
    privileged: 'Conteneurs privilégiés', privilegedImpact: 'un conteneur compromis contrôle le nœud',
    defaultNs: 'Charges dans le namespace default', defaultNsImpact: 'isolation et droits plus difficiles à gérer',
    gNodes: 'Nœuds prêts', gPods: 'Pods sains', gWork: 'Charges disponibles', gSvc: 'Services joignables', gPvc: 'Volumes liés', gCpu: 'CPU utilisé', gMem: 'Mémoire utilisée',
    noMetrics: 'sans metrics-server',
  },
  en: {
    nodeDown: (n: string) => `Node ${n} not ready`, nodeDownImpact: 'its pods stop answering and are not rescheduled right away',
    pressure: (n: string, c: string) => `Node ${n} under pressure (${c})`, pressureImpact: 'the kubelet will evict pods',
    cordoned: (n: string) => `Node ${n} cordoned`, cordonedImpact: 'no new pod will be scheduled there',
    hot: (n: string, what: string, p: number) => `Node ${n}: ${what} at ${p}%`, hotImpact: 'risk of slowness, OOM or eviction',
    down: (k: string, n: string) => `${k} ${n} unavailable`, downImpact: (r: number, d: number) => `${r}/${d} replica ready: the service is down`,
    degraded: (k: string, n: string) => `${k} ${n} degraded`, degradedImpact: (r: number, d: number) => `${r}/${d} replicas ready: reduced capacity, no margin left`,
    stalled: (n: string) => `Deployment ${n} stalled`, stalledImpact: 'the new version does not roll out (ProgressDeadlineExceeded)',
    pod: (n: string) => `Pod ${n} failing`, podImpact: 'bare pod without a controller: nothing recreates it',
    oom: (n: string) => `${n}: out of memory (OOMKilled)`, oomImpact: 'the container is killed and restarts, requests are lost',
    oomHint: 'Raise resources.limits.memory or look for the memory leak.',
    restarts: (n: string, c: number) => `${n}: ${c} restarts`, restartsImpact: 'unstable: short outages on each restart',
    pending: (n: string) => `${n}: pods pending`, pendingImpact: 'some replicas do not start',
    stuck: (n: string) => `${n}: deletion stuck`, stuckImpact: 'the object stays and may block a redeploy', stuckHint: 'Check the finalizers and the node state.',
    svc: (n: string) => `Service ${n} has no ready backend`, svcImpact: 'every call to this service fails',
    cause: 'likely cause:', svcHint: 'Check that the selector matches the pod labels and that the pods are ready.',
    svcPods: (r: number, n: number) => `selected pods: ${r}/${n} ready`, svcAlso: (n: string) => `Service ${n} no longer answers`,
    svcNoEp: (n: string) => `Service ${n}: pods ready but no endpoint`, svcNoEpImpact: 'the service routes to no pod although pods are ready',
    svcNoEpHint: 'The targetPort must exist in the containers (ports[].name for a named port).', svcPortMissing: (x: string) => `named port “${x}” missing from the selected containers`,
    svcOrphan: (n: number) => `${n} service(s) matching no pod at all`, svcOrphanImpact: 'unused, or a missing component (e.g. kube-proxy replaced by Cilium)',
    svcOrphanHint: 'Delete them or turn them off in the chart that creates them.',
    metricsOnly: 'only metrics scraping is affected',
    lb: (n: string) => `LoadBalancer ${n} has no external address`, lbImpact: 'unreachable from outside',
    pvcLost: (n: string) => `Volume ${n} lost`, pvcLostImpact: 'the data is no longer reachable',
    pvcPending: (n: string) => `Volume ${n} pending`, pvcPendingImpact: 'pods using it do not start',
    job: (n: string) => `Job ${n} failed`, jobImpact: 'the batch did not complete',
    evicted: (c: number) => `${c} evicted or failed pods to clean up`, evictedImpact: 'they clutter the lists and hide real problems',
    evictedHint: 'kubectl delete pod --field-selector=status.phase=Failed -A',
    noLimits: 'Containers without a memory limit', noLimitsImpact: 'a single pod can starve a whole node',
    noRequests: 'Containers without CPU/memory requests', noRequestsImpact: 'the scheduler places pods blindly',
    noProbe: 'Exposed deployments without a readinessProbe', noProbeImpact: 'traffic reaches pods that are not ready yet',
    latest: 'Images on :latest or untagged', latestImpact: 'versions are not reproducible, no clean rollback',
    single: 'Single-replica deployments', singleImpact: 'no redundancy: an outage on every restart or maintenance',
    privileged: 'Privileged containers', privilegedImpact: 'a compromised container owns the node',
    defaultNs: 'Workloads in the default namespace', defaultNsImpact: 'isolation and permissions are harder to manage',
    gNodes: 'Nodes ready', gPods: 'Healthy pods', gWork: 'Workloads available', gSvc: 'Services reachable', gPvc: 'Volumes bound', gCpu: 'CPU used', gMem: 'Memory used',
    noMetrics: 'no metrics-server',
  },
  es: {
    nodeDown: (n: string) => `Nodo ${n} no listo`, nodeDownImpact: 'sus pods dejan de responder y no se replanifican enseguida',
    pressure: (n: string, c: string) => `Nodo ${n} bajo presión (${c})`, pressureImpact: 'el kubelet va a desalojar pods',
    cordoned: (n: string) => `Nodo ${n} acordonado`, cordonedImpact: 'ya no se planificará ningún pod en él',
    hot: (n: string, what: string, p: number) => `Nodo ${n}: ${what} al ${p} %`, hotImpact: 'riesgo de lentitud, OOM o desalojo',
    down: (k: string, n: string) => `${k} ${n} no disponible`, downImpact: (r: number, d: number) => `${r}/${d} réplica lista: el servicio está caído`,
    degraded: (k: string, n: string) => `${k} ${n} degradado`, degradedImpact: (r: number, d: number) => `${r}/${d} réplicas listas: capacidad reducida, sin margen`,
    stalled: (n: string) => `Despliegue ${n} bloqueado`, stalledImpact: 'la nueva versión no se despliega (ProgressDeadlineExceeded)',
    pod: (n: string) => `Pod ${n} en fallo`, podImpact: 'pod suelto sin controlador: nadie lo recrea',
    oom: (n: string) => `${n}: memoria insuficiente (OOMKilled)`, oomImpact: 'el contenedor muere y se reinicia, se pierden peticiones',
    oomHint: 'Aumente resources.limits.memory o busque la fuga de memoria.',
    restarts: (n: string, c: number) => `${n}: ${c} reinicios`, restartsImpact: 'inestable: cortes breves en cada reinicio',
    pending: (n: string) => `${n}: pods en espera`, pendingImpact: 'algunas réplicas no arrancan',
    stuck: (n: string) => `${n}: borrado bloqueado`, stuckImpact: 'el objeto sigue y puede bloquear un redespliegue', stuckHint: 'Revise los finalizers y el estado del nodo.',
    svc: (n: string) => `Servicio ${n} sin backend listo`, svcImpact: 'toda llamada a este servicio falla',
    cause: 'causa probable:', svcHint: 'Compruebe que el selector coincide con las etiquetas de los pods y que estos están listos.',
    svcPods: (r: number, n: number) => `pods seleccionados: ${r}/${n} listos`, svcAlso: (n: string) => `el Servicio ${n} ya no responde`,
    svcNoEp: (n: string) => `Servicio ${n}: pods listos pero ningún endpoint`, svcNoEpImpact: 'el servicio no enruta a ningún pod pese a haber pods listos',
    svcNoEpHint: 'El targetPort debe existir en los contenedores (ports[].name para un puerto con nombre).', svcPortMissing: (x: string) => `puerto con nombre «${x}» ausente de los contenedores seleccionados`,
    svcOrphan: (n: number) => `${n} servicio(s) sin ningún pod correspondiente`, svcOrphanImpact: 'sin uso, o componente ausente (p. ej. kube-proxy sustituido por Cilium)',
    svcOrphanHint: 'Bórrelos o desactívelos en el chart que los crea.',
    metricsOnly: 'solo se ve afectada la recogida de métricas',
    lb: (n: string) => `LoadBalancer ${n} sin dirección externa`, lbImpact: 'inaccesible desde fuera',
    pvcLost: (n: string) => `Volumen ${n} perdido (Lost)`, pvcLostImpact: 'los datos ya no son accesibles',
    pvcPending: (n: string) => `Volumen ${n} en espera`, pvcPendingImpact: 'los pods que lo usan no arrancan',
    job: (n: string) => `Job ${n} fallido`, jobImpact: 'el proceso no terminó',
    evicted: (c: number) => `${c} pods desalojados o fallidos por limpiar`, evictedImpact: 'llenan las listas y ocultan los problemas reales',
    evictedHint: 'kubectl delete pod --field-selector=status.phase=Failed -A',
    noLimits: 'Contenedores sin límite de memoria', noLimitsImpact: 'un solo pod puede saturar un nodo entero',
    noRequests: 'Contenedores sin requests de CPU/memoria', noRequestsImpact: 'el planificador coloca los pods a ciegas',
    noProbe: 'Despliegues expuestos sin readinessProbe', noProbeImpact: 'llega tráfico a pods que aún no están listos',
    latest: 'Imágenes en :latest o sin tag', latestImpact: 'versiones no reproducibles, sin vuelta atrás limpia',
    single: 'Despliegues con una sola réplica', singleImpact: 'sin redundancia: corte en cada reinicio o mantenimiento',
    privileged: 'Contenedores privilegiados', privilegedImpact: 'un contenedor comprometido controla el nodo',
    defaultNs: 'Cargas en el namespace default', defaultNsImpact: 'aislamiento y permisos más difíciles de gestionar',
    gNodes: 'Nodos listos', gPods: 'Pods sanos', gWork: 'Cargas disponibles', gSvc: 'Servicios accesibles', gPvc: 'Volúmenes enlazados', gCpu: 'CPU usada', gMem: 'Memoria usada',
    noMetrics: 'sin metrics-server',
  },
};

// ── Analysis ──

const SYSTEM_NS = /^(kube-|cert-manager$|ingress-nginx$|calico-|tigera-|gatekeeper-|local-path-storage$|monitoring$)/;
const podIsReady = (p: Obj) => p.status?.conditions?.some((c: Obj) => c.type === 'Ready' && c.status === 'True') ?? false;
/** A service only there for Prometheus to scrape (port or name says metrics/exporter). */
const isMetricsSvc = (v: Obj) => {
  const ports: Obj[] = v.spec?.ports ?? [];
  const re = /metrics|exporter/i;
  return re.test(v.metadata.name) || (ports.length > 0 && ports.every((x) => re.test(String(x.name ?? '')) || re.test(String(x.targetPort ?? ''))));
};
const ageMs = (ts?: string) => (ts ? Date.now() - Date.parse(ts) : 0);
const id = (o: Obj) => `${o.metadata.namespace ? o.metadata.namespace + '/' : ''}${o.metadata.name}`;

/** Why a pod is not fine, in a word (CrashLoopBackOff, ImagePullBackOff, Unschedulable, OOMKilled…) or '' */
export function podReason(p: Obj): string {
  const st = p.status ?? {};
  if (st.reason === 'Evicted') return 'Evicted';
  for (const c of [...(st.initContainerStatuses ?? []), ...(st.containerStatuses ?? [])]) {
    const w = c.state?.waiting?.reason;
    if (w && w !== 'ContainerCreating' && w !== 'PodInitializing') return w;
  }
  if (st.phase === 'Pending') {
    const sched = (st.conditions ?? []).find((c: Obj) => c.type === 'PodScheduled' && c.status === 'False');
    return sched?.reason ?? 'Pending';
  }
  if (st.phase === 'Failed') return st.reason ?? 'Failed';
  if (st.phase === 'Running' && (st.containerStatuses ?? []).some((c: Obj) => !c.ready)) return 'NotReady';
  return '';
}

const podOk = (p: Obj) => p.status?.phase === 'Succeeded' || (p.status?.phase === 'Running' && !podReason(p));

export function analyse(s: Snapshot, lang: Lang): Report {
  const t = M[lang];
  const issues: Issue[] = [];
  const add = (i: Issue) => issues.push(i);

  // Pods → top-level owner (ReplicaSet → Deployment)
  const rsOwner = new Map<string, string>();
  for (const r of s.rs) {
    const o = r.metadata.ownerReferences?.find((x: Obj) => x.controller);
    if (o) rsOwner.set(`${r.metadata.namespace}/${r.metadata.name}`, `${o.kind}/${r.metadata.namespace}/${o.name}`);
  }
  const ownerOf = (p: Obj): string | null => {
    const o = p.metadata.ownerReferences?.find((x: Obj) => x.controller);
    if (!o || o.kind === 'Node') return null; // static pods: judged one by one
    const k = `${o.kind}/${p.metadata.namespace}/${o.name}`;
    return o.kind === 'ReplicaSet' ? rsOwner.get(`${p.metadata.namespace}/${o.name}`) ?? k : k;
  };
  const podsBy = new Map<string, Obj[]>();
  for (const p of s.pods) {
    const k = ownerOf(p);
    if (k) podsBy.set(k, [...(podsBy.get(k) ?? []), p]);
  }
  const reasonsOf = (pods: Obj[]) => {
    const n = new Map<string, number>();
    for (const p of pods) { const r = podReason(p); if (r && r !== 'Evicted') n.set(r, (n.get(r) ?? 0) + 1); }
    return [...n].sort((a, b) => b[1] - a[1]).map(([r, c]) => `${r} ×${c}`);
  };
  const lastMsg = (pods: Obj[]) => {
    for (const p of pods) for (const c of p.status?.containerStatuses ?? []) {
      const m = c.state?.waiting?.message ?? c.lastState?.terminated?.message;
      if (m) return [`${p.metadata.name}: ${String(m).replace(/\s+/g, ' ').slice(0, 220)}`];
    }
    const sched = pods.flatMap((p) => p.status?.conditions ?? []).find((c: Obj) => c.type === 'PodScheduled' && c.status === 'False');
    return sched?.message ? [String(sched.message).slice(0, 220)] : [];
  };

  // ── Nodes ──
  const nodeReady = (n: Obj) => (n.status?.conditions ?? []).some((c: Obj) => c.type === 'Ready' && c.status === 'True');
  let cpuUse = 0, cpuCap = 0, memUse = 0, memCap = 0;
  for (const n of s.nodes) {
    const name = n.metadata.name;
    if (!nodeReady(n)) {
      const c = (n.status?.conditions ?? []).find((x: Obj) => x.type === 'Ready');
      add({ prio: 1, category: 'availability', title: t.nodeDown(name), kind: 'Node', name, impact: t.nodeDownImpact, evidence: c ? [`${c.reason ?? ''} ${c.message ?? ''}`.trim()] : [], obj: n });
      continue;
    }
    // Pressure, saturation and cordon of one node make a single issue, worst first
    const parts: { prio: Prio; title: string; impact: string }[] = [];
    const press = (n.status?.conditions ?? []).filter((c: Obj) => /Pressure$|NetworkUnavailable/.test(c.type) && c.status === 'True').map((c: Obj) => c.type);
    if (press.length) parts.push({ prio: 2, title: t.pressure(name, press.join(', ')), impact: t.pressureImpact });
    const u = s.nodeUsage?.get(name);
    const cap = n.status?.allocatable ?? {};
    if (u) {
      const c = qty(cap.cpu), m = qty(cap.memory);
      cpuUse += u.cpu; cpuCap += c; memUse += u.mem; memCap += m;
      for (const [what, use, of] of [['CPU', u.cpu, c], [lang === 'en' ? 'memory' : lang === 'es' ? 'memoria' : 'mémoire', u.mem, m]] as const) {
        const p = of ? Math.round((100 * use) / of) : 0;
        if (p >= 80) parts.push({ prio: p >= 90 ? 2 : 3, title: t.hot(name, what, p), impact: t.hotImpact });
      }
    }
    if (n.spec?.unschedulable) parts.push({ prio: 3, title: t.cordoned(name), impact: t.cordonedImpact });
    if (parts.length) {
      parts.sort((a, b) => a.prio - b.prio);
      add({ prio: parts[0].prio, category: 'capacity', title: parts[0].title, kind: 'Node', name, impact: parts[0].impact, evidence: parts.slice(1).map((x) => x.title), obj: n });
    }
  }

  // ── Workloads ──
  const workloads = [...s.deploys, ...s.sts, ...s.ds];
  let wOk = 0, wTotal = 0;
  const flagged = new Set<string>();
  for (const w of workloads) {
    const st = w.status ?? {};
    const desired = w.kind === 'DaemonSet' ? st.desiredNumberScheduled ?? 0 : w.spec?.replicas ?? 1;
    const ready = w.kind === 'DaemonSet' ? st.numberReady ?? 0 : st.readyReplicas ?? 0;
    if (desired === 0) continue;
    wTotal++;
    const key = `${w.kind}/${w.metadata.namespace}/${w.metadata.name}`;
    const pods = podsBy.get(key) ?? [];
    const ev = [...reasonsOf(pods), ...lastMsg(pods.filter((p) => !podOk(p)))];
    if (ready >= desired) wOk++;
    if (ready === 0) {
      add({ prio: 1, category: 'availability', title: t.down(w.kind, id(w)), kind: w.kind, ns: w.metadata.namespace, name: w.metadata.name, impact: t.downImpact(ready, desired), evidence: ev, obj: w });
      flagged.add(key);
    } else if (ready < desired) {
      add({ prio: 2, category: 'availability', title: t.degraded(w.kind, id(w)), kind: w.kind, ns: w.metadata.namespace, name: w.metadata.name, impact: t.degradedImpact(ready, desired), evidence: ev, obj: w });
      flagged.add(key);
    }
    if (w.kind === 'Deployment' && !flagged.has(key) && (st.conditions ?? []).some((c: Obj) => c.reason === 'ProgressDeadlineExceeded')) {
      add({ prio: 2, category: 'availability', title: t.stalled(id(w)), kind: w.kind, ns: w.metadata.namespace, name: w.metadata.name, impact: t.stalledImpact, evidence: ev, obj: w });
      flagged.add(key);
    }
  }

  // ── Pods: OOM, restarts, pending, stuck — grouped by owner; bare pods on their own ──
  const groups = new Map<string, Obj[]>();
  for (const p of s.pods) {
    const k = ownerOf(p) ?? `Pod/${p.metadata.namespace}/${p.metadata.name}`;
    groups.set(k, [...(groups.get(k) ?? []), p]);
  }
  let leftovers = 0;
  for (const [key, pods] of groups) {
    const [kind, ns, name] = key.split('/');
    const label = `${kind} ${ns}/${name}`;
    const target = kind === 'Pod' ? pods[0] : workloads.find((w) => w.kind === kind && w.metadata.namespace === ns && w.metadata.name === name) ?? pods[0];
    const okind = target.kind, oname = target.metadata.name;
    const live = pods.filter((p) => p.status?.reason !== 'Evicted' && p.status?.phase !== 'Succeeded' && !(p.status?.phase === 'Failed' && kind !== 'Pod'));
    leftovers += pods.length - live.length - pods.filter((p) => p.status?.phase === 'Succeeded').length;
    if (kind === 'Job') continue; // judged through the Job itself
    if (kind === 'Pod') {
      const p = pods[0];
      const r = podReason(p);
      if (r && r !== 'Evicted' && p.status?.phase !== 'Succeeded') {
        add({ prio: r === 'NotReady' ? 3 : 2, category: 'availability', title: t.pod(`${ns}/${name}`), kind: 'Pod', ns, name, impact: t.podImpact, evidence: [r, ...lastMsg([p])], obj: p });
        continue;
      }
    }
    const oom = live.filter((p) => (p.status?.containerStatuses ?? []).some((c: Obj) => c.lastState?.terminated?.reason === 'OOMKilled' || c.state?.terminated?.reason === 'OOMKilled'));
    if (oom.length) add({ prio: 2, category: 'stability', title: t.oom(label), kind: okind, ns, name: oname, impact: t.oomImpact, evidence: oom.slice(0, 3).map((p) => p.metadata.name), hint: t.oomHint, obj: target });
    // restartCount is a lifetime counter: only containers that restarted in the last 24 h count
    const recent = (c: Obj) => ageMs(c.lastState?.terminated?.finishedAt) > 0 && ageMs(c.lastState?.terminated?.finishedAt) < 24 * 3600e3;
    const restarts = live.reduce((n, p) => n + (p.status?.containerStatuses ?? []).filter(recent).reduce((m: number, c: Obj) => m + (c.restartCount ?? 0), 0), 0);
    if (restarts >= 5 && !oom.length && !flagged.has(key)) add({ prio: 3, category: 'stability', title: t.restarts(label, restarts), kind: okind, ns, name: oname, impact: t.restartsImpact, evidence: reasonsOf(live), obj: target });
    const pend = live.filter((p) => p.status?.phase === 'Pending' && ageMs(p.metadata.creationTimestamp) > 5 * 60e3);
    if (pend.length && !flagged.has(key) && kind !== 'Pod') add({ prio: 2, category: 'capacity', title: t.pending(label), kind: okind, ns, name: oname, impact: t.pendingImpact, evidence: [...reasonsOf(pend), ...lastMsg(pend)], obj: target });
    const stuck = pods.filter((p) => ageMs(p.metadata.deletionTimestamp) > 10 * 60e3);
    if (stuck.length) add({ prio: 2, category: 'stability', title: t.stuck(label), kind: 'Pod', ns, name: stuck[0].metadata.name, impact: t.stuckImpact, evidence: stuck.slice(0, 3).map((p) => p.metadata.name), hint: t.stuckHint, obj: stuck[0] });
  }
  if (leftovers >= 3) add({ prio: 4, category: 'hygiene', title: t.evicted(leftovers), kind: 'Pod', name: '', impact: t.evictedImpact, evidence: [], hint: t.evictedHint });

  // ── Services ──
  let sOk = 0, sTotal = 0;
  const readyEp = new Map<string, number>();
  const readyNoPort = new Map<string, number>();
  for (const sl of s.slices ?? []) {
    const svc = sl.metadata.labels?.['kubernetes.io/service-name'];
    if (!svc) continue;
    const k = `${sl.metadata.namespace}/${svc}`;
    // A slice without ports means no service port resolved on the pods (named targetPort they do not declare): not routable.
    const n = (sl.endpoints ?? []).filter((e: Obj) => e.conditions?.ready !== false).length;
    if (sl.ports?.length) readyEp.set(k, (readyEp.get(k) ?? 0) + n);
    else readyNoPort.set(k, (readyNoPort.get(k) ?? 0) + n);
  }
  const exposed = new Set<string>();
  const orphans: string[] = [];
  const livePods = s.pods.filter((p) => !p.metadata.deletionTimestamp && p.status?.phase !== 'Succeeded' && p.status?.phase !== 'Failed');
  const flaggedIssue = new Map(issues.filter((i) => i.prio <= 2 && i.ns).map((i) => [`${i.kind}/${i.ns}/${i.name}`, i]));
  for (const v of s.svcs) {
    const sel = v.spec?.selector;
    if (v.spec?.type === 'ExternalName' || !sel || !Object.keys(sel).length) continue;
    const causes: string[] = [];
    const causeIssues: Issue[] = [];
    for (const w of workloads) {
      const labels = w.spec?.template?.metadata?.labels ?? {};
      if (w.metadata.namespace !== v.metadata.namespace || !Object.entries(sel).every(([k, x]) => labels[k] === x)) continue;
      if (w.kind === 'Deployment') exposed.add(`${w.metadata.namespace}/${w.metadata.name}`);
      const f = flaggedIssue.get(`${w.kind}/${w.metadata.namespace}/${w.metadata.name}`);
      if (f) { causes.push(`${t.cause} ${f.title}`); causeIssues.push(f); }
    }
    if (!s.slices) continue;
    const k = `${v.metadata.namespace}/${v.metadata.name}`;
    const selTxt = `selector: ${Object.entries(sel).map(([a, b]) => `${a}=${b}`).join(',')}`;
    if (readyEp.get(k) || (!v.spec?.ports?.length && readyNoPort.get(k))) { sOk++; sTotal++; }
    else {
      const matched = livePods.filter((p) => p.metadata.namespace === v.metadata.namespace && Object.entries(sel).every(([a, b]) => p.metadata.labels?.[a] === b));
      const metrics = isMetricsSvc(v);
      if (!matched.length) {
        // Nothing to route to: unused service or a component that is not installed (kube-proxy on Cilium…).
        if (ageMs(v.metadata.creationTimestamp) > 5 * 60e3) orphans.push(`${k} (${selTxt.slice(10)})`);
      } else {
        sTotal++;
        const nReady = matched.filter(podIsReady).length;
        const ev = [...causes, t.svcPods(nReady, matched.length), selTxt];
        if (metrics) ev.unshift(t.metricsOnly);
        if (!nReady && causeIssues.length) {
          // Same outage as the workload already listed: one problem, one issue. The service goes in its impact.
          for (const ci of causeIssues) {
            ci.impact += ` · ${t.svcAlso(k)}`;
            if (!metrics) ci.prio = Math.min(ci.prio, 1) as Prio;
          }
        } else if (!nReady) add({ prio: metrics ? 3 : 1, category: 'availability', title: t.svc(k), kind: 'Service', ns: v.metadata.namespace, name: v.metadata.name, impact: metrics ? t.metricsOnly : t.svcImpact, evidence: ev, hint: causes.length ? undefined : t.svcHint, obj: v });
        else if (ageMs(v.metadata.creationTimestamp) > 2 * 60e3) {
          // Pods are ready yet no endpoint: almost always a targetPort that the pods do not declare.
          const names = new Set(matched.flatMap((p) => (p.spec?.containers ?? []).flatMap((c: Obj) => (c.ports ?? []).map((x: Obj) => x.name))));
          const missing = (v.spec?.ports ?? []).map((x: Obj) => x.targetPort).filter((x: unknown) => typeof x === 'string' && !names.has(x));
          add({ prio: metrics ? 4 : 2, category: 'config', title: t.svcNoEp(k), kind: 'Service', ns: v.metadata.namespace, name: v.metadata.name, impact: metrics ? t.metricsOnly : t.svcNoEpImpact, evidence: [...missing.map((x: string) => t.svcPortMissing(x)), ...ev.filter((x) => x !== t.metricsOnly)], hint: t.svcNoEpHint, obj: v });
        }
      }
    }
    if (v.spec?.type === 'LoadBalancer' && !v.status?.loadBalancer?.ingress?.length && ageMs(v.metadata.creationTimestamp) > 5 * 60e3) {
      add({ prio: 3, category: 'availability', title: t.lb(k), kind: 'Service', ns: v.metadata.namespace, name: v.metadata.name, impact: t.lbImpact, evidence: [], obj: v });
    }
  }

  if (orphans.length) add({ prio: 4, category: 'hygiene', title: t.svcOrphan(orphans.length), kind: '', name: '', impact: t.svcOrphanImpact, evidence: [], members: orphans, hint: t.svcOrphanHint });

  // ── Volumes, jobs ──
  let pOk = 0;
  for (const c of s.pvcs) {
    const ph = c.status?.phase, k = id(c);
    if (ph === 'Bound') pOk++;
    else if (ph === 'Lost') add({ prio: 1, category: 'availability', title: t.pvcLost(k), kind: 'PersistentVolumeClaim', ns: c.metadata.namespace, name: c.metadata.name, impact: t.pvcLostImpact, evidence: [], obj: c });
    else if (ph === 'Pending' && ageMs(c.metadata.creationTimestamp) > 2 * 60e3) {
      const used = s.pods.some((p) => p.metadata.namespace === c.metadata.namespace && (p.spec?.volumes ?? []).some((v: Obj) => v.persistentVolumeClaim?.claimName === c.metadata.name));
      if (used) add({ prio: 2, category: 'availability', title: t.pvcPending(k), kind: 'PersistentVolumeClaim', ns: c.metadata.namespace, name: c.metadata.name, impact: t.pvcPendingImpact, evidence: [], obj: c });
    }
  }
  // Only the latest run of each CronJob counts
  const latestJob = new Map<string, Obj>();
  for (const j of s.jobs) {
    const cj = j.metadata.ownerReferences?.find((x: Obj) => x.kind === 'CronJob')?.name;
    const k = cj ? `${j.metadata.namespace}/${cj}` : id(j);
    const prev = latestJob.get(k);
    if (!prev || Date.parse(j.metadata.creationTimestamp) > Date.parse(prev.metadata.creationTimestamp)) latestJob.set(k, j);
  }
  for (const j of latestJob.values()) {
    const f = (j.status?.conditions ?? []).find((c: Obj) => c.type === 'Failed' && c.status === 'True');
    if (f) add({ prio: 3, category: 'stability', title: t.job(id(j)), kind: 'Job', ns: j.metadata.namespace, name: j.metadata.name, impact: t.jobImpact, evidence: [`${f.reason ?? ''} ${f.message ?? ''}`.trim()], obj: j });
  }

  // ── Good practice (P4, one line per rule, objects listed) ──
  const rule = (title: string, impact: string, category: Category, members: string[], prio: Prio = 4) => {
    if (members.length) add({ prio, category, title: `${title} (${members.length})`, kind: '', name: '', impact, evidence: [], members: [...new Set(members)].sort() });
  };
  const userW = workloads.filter((w) => !SYSTEM_NS.test(w.metadata.namespace ?? ''));
  const containers = (w: Obj) => (w.spec?.template?.spec?.containers ?? []) as Obj[];
  rule(t.privileged, t.privilegedImpact, 'security', userW.flatMap((w) => containers(w).filter((c) => c.securityContext?.privileged).map((c) => `${id(w)} [${c.name}]`)), 3);
  rule(t.noLimits, t.noLimitsImpact, 'config', userW.flatMap((w) => containers(w).filter((c) => !c.resources?.limits?.memory).map(() => id(w))));
  rule(t.noRequests, t.noRequestsImpact, 'config', userW.flatMap((w) => containers(w).filter((c) => !c.resources?.requests?.cpu && !c.resources?.requests?.memory).map(() => id(w))));
  rule(t.noProbe, t.noProbeImpact, 'config', s.deploys.filter((w) => exposed.has(id(w)) && !SYSTEM_NS.test(w.metadata.namespace) && containers(w).some((c) => !c.readinessProbe)).map(id));
  rule(t.latest, t.latestImpact, 'config', userW.flatMap((w) => containers(w).filter((c) => { const img = String(c.image ?? ''); const last = img.split('/').pop() ?? ''; return !img.includes('@') && (!last.includes(':') || last.endsWith(':latest')); }).map((c) => `${id(w)} (${c.image})`)));
  rule(t.single, t.singleImpact, 'availability', s.deploys.filter((w) => !SYSTEM_NS.test(w.metadata.namespace) && (w.spec?.replicas ?? 1) === 1).map(id));
  rule(t.defaultNs, t.defaultNsImpact, 'hygiene', workloads.filter((w) => w.metadata.namespace === 'default').map(id));

  issues.sort((a, b) => a.prio - b.prio || (a.category === 'availability' ? -1 : 0) - (b.category === 'availability' ? -1 : 0) || a.title.localeCompare(b.title));

  // ── Gauges ──
  const level = (ok: number, total: number): Gauge['level'] => (!total ? 'none' : ok === total ? 'ok' : ok / total >= 0.8 ? 'warn' : 'bad');
  const podsLive = s.pods.filter((p) => p.status?.phase !== 'Succeeded' && p.status?.reason !== 'Evicted' && !(p.status?.phase === 'Failed' && ownerOf(p)));
  const podsOk = podsLive.filter(podOk).length;
  const readyNodes = s.nodes.filter(nodeReady).length;
  const pct = (a: number, b: number) => (b ? Math.round((100 * a) / b) : 0);
  const usage = (use: number, cap: number, label: string, key: string): Gauge => s.nodeUsage && cap
    ? { key, label, ok: pct(use, cap), total: 100, level: pct(use, cap) >= 90 ? 'bad' : pct(use, cap) >= 75 ? 'warn' : 'ok' }
    : { key, label, ok: 0, total: 0, note: t.noMetrics, level: 'none' };
  const gauges: Gauge[] = [
    { key: 'nodes', label: t.gNodes, ok: readyNodes, total: s.nodes.length, level: level(readyNodes, s.nodes.length) },
    { key: 'pods', label: t.gPods, ok: podsOk, total: podsLive.length, level: level(podsOk, podsLive.length) },
    { key: 'work', label: t.gWork, ok: wOk, total: wTotal, level: level(wOk, wTotal) },
    { key: 'svc', label: t.gSvc, ok: sOk, total: sTotal, level: level(sOk, sTotal) },
    { key: 'pvc', label: t.gPvc, ok: pOk, total: s.pvcs.length, level: level(pOk, s.pvcs.length) },
    usage(cpuUse, cpuCap, t.gCpu, 'cpu'),
    usage(memUse, memCap, t.gMem, 'mem'),
  ];

  // ── Score: P1 weigh most; any P1 caps at "degraded" ──
  const n = [1, 2, 3, 4].map((p) => issues.filter((i) => i.prio === p).length);
  let score = 100 - (n[0] ? 18 + 6 * (n[0] - 1) : 0) - Math.min(24, 6 * n[1]) - Math.min(10, 2 * n[2]) - Math.min(6, n[3]);
  if (podsLive.length) score -= Math.round(15 * (1 - podsOk / podsLive.length));
  if (n[0]) score = Math.min(score, 59);
  score = Math.max(0, Math.min(100, Math.round(score)));
  const verdict: Report['verdict'] = score >= 90 ? 'healthy' : score >= 70 ? 'watch' : score >= 40 ? 'degraded' : 'critical';

  // ── Namespaces ──
  const nsMap = new Map<string, Report['byNs'][number]>();
  const nsOf = (k: string) => { let e = nsMap.get(k); if (!e) nsMap.set(k, (e = { ns: k, pods: 0, podsOk: 0, p: [0, 0, 0, 0] })); return e; };
  for (const p of podsLive) { const e = nsOf(p.metadata.namespace); e.pods++; if (podOk(p)) e.podsOk++; }
  for (const i of issues) if (i.ns) nsOf(i.ns).p[i.prio - 1]++;
  const byNs = [...nsMap.values()].sort((a, b) => b.p[0] - a.p[0] || b.p[1] - a.p[1] || (a.podsOk / (a.pods || 1)) - (b.podsOk / (b.pods || 1)) || b.pods - a.pods);

  // ── Warning events of the last hour, by reason ──
  const since = Date.now() - 3600e3;
  const wr = new Map<string, number>();
  let warnTotal = 0;
  for (const e of s.events) {
    const ts = Date.parse(e.lastTimestamp ?? e.series?.lastObservedTime ?? e.eventTime ?? e.metadata?.creationTimestamp ?? '');
    if (!(ts >= since)) continue;
    // count is a lifetime total: only trust it when the event started within the hour, else count 1
    const first = Date.parse(e.firstTimestamp ?? e.eventTime ?? e.metadata?.creationTimestamp ?? '');
    const c = first >= since ? e.series?.count ?? e.count ?? 1 : 1;
    warnTotal += c;
    wr.set(e.reason ?? '?', (wr.get(e.reason ?? '?') ?? 0) + c);
  }
  const warnings = [...wr].map(([reason, count]) => ({ reason, count })).sort((a, b) => b.count - a.count).slice(0, 8);

  return { score, verdict, gauges, issues, byNs, warnings, warnTotal };
}
