// "Why is it broken?" (key X on /k8s): deterministic, evidence-based diagnosis of a pod, a
// workload, a service, a PVC or a node. Rules only: object status, events, previous logs.
// No AI, no external service; everything is read through the local bridge.

import { age, getJson, get, type Bridge } from './k8s';

export type Lang = 'fr' | 'en' | 'es';
export type Level = 'bad' | 'warn' | 'ok' | 'info';
export interface Finding { level: Level; title: string; evidence: string[]; hint?: string; subject?: string }

type Obj = any;

const M = {
  fr: {
    unschedulable: 'Pod non planifiable', imagePull: (img: string) => `Image impossible à récupérer : ${img}`,
    imagePullHint: 'Vérifiez le nom et le tag de l’image, l’accès au registre et les imagePullSecrets.',
    crashLoop: (c: string) => `Le conteneur ${c} redémarre en boucle (CrashLoopBackOff)`,
    exit: (code: number, why: string) => `dernier arrêt : code ${code}${why ? ` (${why})` : ''}`,
    oom: (c: string, lim: string) => `Le conteneur ${c} a été tué faute de mémoire (OOMKilled), limite ${lim}`,
    oomHint: 'Augmentez resources.limits.memory ou réduisez la consommation de l’application.',
    config: (c: string) => `Configuration du conteneur ${c} invalide`, configHint: 'Une ConfigMap, un Secret ou une clé référencés n’existent pas.',
    cannotRun: (c: string) => `Le conteneur ${c} ne peut pas démarrer`,
    notReady: (c: string) => `Le conteneur ${c} tourne mais n’est pas prêt`, readinessHint: 'La sonde de readiness échoue : vérifiez son chemin, son port et son délai.',
    liveness: 'La sonde de liveness échoue : Kubernetes redémarre le conteneur', restarted: (c: string, n: number) => `Le conteneur ${c} a redémarré ${n} fois`,
    init: (c: string) => `Le conteneur d’initialisation ${c} échoue`, evicted: 'Pod expulsé (Evicted)',
    stuck: (d: string) => `Suppression bloquée depuis ${d}`, stuckHint: 'Vérifiez les finalizers et l’état du nœud.',
    mount: 'Volume impossible à monter', nodeDown: (n: string) => `Le nœud ${n} n’est pas prêt`,
    pending: 'Pod en attente', healthy: 'Aucun problème détecté', lastLogs: 'dernières lignes du log précédent :',
    replicas: (r: number, d: number) => `${r} réplica(s) prêt(s) sur ${d} demandé(s)`, deadline: 'Le déploiement ne progresse plus (ProgressDeadlineExceeded)',
    replicaFail: 'Création de pods refusée (quota, admission, droits)', noPods: 'Aucun pod ne correspond au sélecteur',
    podsBroken: (n: number) => `${n} pod(s) en échec — analyse des premiers :`, more: (n: number) => `… et ${n} autre(s) pod(s) en échec`,
    svcNoSelector: 'Service sans sélecteur : endpoints gérés à la main', svcNoEndpoint: 'Aucun endpoint prêt derrière ce service',
    svcPort: (p: string) => `targetPort « ${p} » ne correspond à aucun port nommé des pods`, svcOk: (n: number) => `${n} endpoint(s) prêt(s)`,
    pvcPending: 'Volume persistant en attente', pvcWait: 'Attend un pod consommateur (WaitForFirstConsumer) : normal tant qu’aucun pod ne l’utilise',
    noSc: (sc: string) => `La StorageClass ${sc} n’existe pas`,
    nodeCond: (c: string) => `Condition ${c}`, cordoned: 'Nœud marqué non planifiable (cordon)',
    condFalse: (c: string) => `Condition ${c} = False`, warnings: 'Événements Warning récents',
  },
  en: {
    unschedulable: 'Pod cannot be scheduled', imagePull: (img: string) => `Image cannot be pulled: ${img}`,
    imagePullHint: 'Check the image name and tag, registry access and imagePullSecrets.',
    crashLoop: (c: string) => `Container ${c} keeps crashing (CrashLoopBackOff)`,
    exit: (code: number, why: string) => `last exit: code ${code}${why ? ` (${why})` : ''}`,
    oom: (c: string, lim: string) => `Container ${c} was killed for lack of memory (OOMKilled), limit ${lim}`,
    oomHint: 'Raise resources.limits.memory or reduce the application’s memory use.',
    config: (c: string) => `Container ${c} has an invalid configuration`, configHint: 'A referenced ConfigMap, Secret or key does not exist.',
    cannotRun: (c: string) => `Container ${c} cannot start`,
    notReady: (c: string) => `Container ${c} is running but not ready`, readinessHint: 'The readiness probe fails: check its path, port and timing.',
    liveness: 'The liveness probe fails: Kubernetes restarts the container', restarted: (c: string, n: number) => `Container ${c} restarted ${n} times`,
    init: (c: string) => `Init container ${c} fails`, evicted: 'Pod evicted',
    stuck: (d: string) => `Deletion stuck for ${d}`, stuckHint: 'Check the finalizers and the node’s health.',
    mount: 'Volume cannot be mounted', nodeDown: (n: string) => `Node ${n} is not ready`,
    pending: 'Pod pending', healthy: 'No problem found', lastLogs: 'last lines of the previous log:',
    replicas: (r: number, d: number) => `${r} of ${d} replica(s) ready`, deadline: 'The rollout stopped progressing (ProgressDeadlineExceeded)',
    replicaFail: 'Pod creation refused (quota, admission, permissions)', noPods: 'No pod matches the selector',
    podsBroken: (n: number) => `${n} failing pod(s) — first ones analysed:`, more: (n: number) => `… and ${n} more failing pod(s)`,
    svcNoSelector: 'Service without selector: endpoints managed by hand', svcNoEndpoint: 'No ready endpoint behind this service',
    svcPort: (p: string) => `targetPort "${p}" matches no named port of the pods`, svcOk: (n: number) => `${n} ready endpoint(s)`,
    pvcPending: 'Persistent volume claim pending', pvcWait: 'Waiting for a consumer pod (WaitForFirstConsumer): expected while no pod uses it',
    noSc: (sc: string) => `StorageClass ${sc} does not exist`,
    nodeCond: (c: string) => `Condition ${c}`, cordoned: 'Node marked unschedulable (cordoned)',
    condFalse: (c: string) => `Condition ${c} = False`, warnings: 'Recent Warning events',
  },
  es: {
    unschedulable: 'Pod no planificable', imagePull: (img: string) => `No se puede descargar la imagen: ${img}`,
    imagePullHint: 'Compruebe el nombre y el tag de la imagen, el acceso al registro y los imagePullSecrets.',
    crashLoop: (c: string) => `El contenedor ${c} se reinicia en bucle (CrashLoopBackOff)`,
    exit: (code: number, why: string) => `última salida: código ${code}${why ? ` (${why})` : ''}`,
    oom: (c: string, lim: string) => `El contenedor ${c} fue terminado por falta de memoria (OOMKilled), límite ${lim}`,
    oomHint: 'Aumente resources.limits.memory o reduzca el consumo de la aplicación.',
    config: (c: string) => `Configuración del contenedor ${c} inválida`, configHint: 'Un ConfigMap, Secret o clave referenciados no existen.',
    cannotRun: (c: string) => `El contenedor ${c} no puede arrancar`,
    notReady: (c: string) => `El contenedor ${c} funciona pero no está listo`, readinessHint: 'La sonda de readiness falla: compruebe su ruta, puerto y tiempos.',
    liveness: 'La sonda de liveness falla: Kubernetes reinicia el contenedor', restarted: (c: string, n: number) => `El contenedor ${c} se reinició ${n} veces`,
    init: (c: string) => `El contenedor de inicialización ${c} falla`, evicted: 'Pod desalojado (Evicted)',
    stuck: (d: string) => `Eliminación bloqueada desde hace ${d}`, stuckHint: 'Compruebe los finalizers y el estado del nodo.',
    mount: 'No se puede montar el volumen', nodeDown: (n: string) => `El nodo ${n} no está listo`,
    pending: 'Pod pendiente', healthy: 'Ningún problema detectado', lastLogs: 'últimas líneas del log anterior:',
    replicas: (r: number, d: number) => `${r} de ${d} réplica(s) listas`, deadline: 'El despliegue dejó de progresar (ProgressDeadlineExceeded)',
    replicaFail: 'Creación de pods rechazada (cuota, admisión, permisos)', noPods: 'Ningún pod coincide con el selector',
    podsBroken: (n: number) => `${n} pod(s) con fallos — se analizan los primeros:`, more: (n: number) => `… y ${n} pod(s) más con fallos`,
    svcNoSelector: 'Service sin selector: endpoints gestionados a mano', svcNoEndpoint: 'Ningún endpoint listo detrás de este service',
    svcPort: (p: string) => `targetPort «${p}» no corresponde a ningún puerto con nombre de los pods`, svcOk: (n: number) => `${n} endpoint(s) listos`,
    pvcPending: 'Volumen persistente pendiente', pvcWait: 'Espera un pod consumidor (WaitForFirstConsumer): normal mientras ningún pod lo use',
    noSc: (sc: string) => `La StorageClass ${sc} no existe`,
    nodeCond: (c: string) => `Condición ${c}`, cordoned: 'Nodo marcado no planificable (cordon)',
    condFalse: (c: string) => `Condición ${c} = False`, warnings: 'Eventos Warning recientes',
  },
};

const EXIT: Record<number, string> = {
  1: 'application error', 2: 'misuse of shell builtin', 126: 'command not executable', 127: 'command not found',
  128: 'invalid exit', 130: 'SIGINT', 134: 'SIGABRT', 137: 'SIGKILL: OOM or liveness probe', 139: 'SIGSEGV: segmentation fault', 143: 'SIGTERM',
};

const when = (e: Obj) => e.lastTimestamp || e.eventTime || e.metadata?.creationTimestamp;

export class Diagnoser {
  private t: (typeof M)['en'];
  constructor(private b: Bridge, lang: Lang, private signal?: AbortSignal) { this.t = M[lang]; }

  private json<T = Obj>(path: string) { return getJson<T>(this.b, path, 'application/json', this.signal); }

  async events(o: Obj): Promise<Obj[]> {
    const m = o.metadata;
    const base = m.namespace ? `/api/v1/namespaces/${encodeURIComponent(m.namespace)}/events` : '/api/v1/events';
    try {
      const l = await this.json(`${base}?fieldSelector=${encodeURIComponent(`involvedObject.uid=${m.uid}`)}`);
      return (l.items ?? []).sort((a: Obj, b: Obj) => Date.parse(when(b)) - Date.parse(when(a)));
    } catch { return []; }
  }

  private async previousLogs(o: Obj, container: string): Promise<string[]> {
    try {
      const r = await get(this.b, `/api/v1/namespaces/${encodeURIComponent(o.metadata.namespace)}/pods/${encodeURIComponent(o.metadata.name)}/log?container=${encodeURIComponent(container)}&previous=true&tailLines=12`, '*/*', this.signal);
      return (await r.text()).trimEnd().split('\n').filter(Boolean).slice(-12).map((l) => `  │ ${l.slice(0, 220)}`);
    } catch { return []; }
  }

  private evidenceFromEvents(evs: Obj[], re: RegExp, max = 3) {
    return evs.filter((e) => re.test(`${e.reason} ${e.message}`)).slice(0, max)
      .map((e) => `${age(when(e))} ${e.reason}: ${(e.message ?? '').replace(/\s+/g, ' ').slice(0, 300)}${e.count > 1 ? ` (×${e.count})` : ''}`);
  }

  /** Pod: scheduling, image, crash, OOM, config, probes, volumes, eviction, node, stuck deletion */
  async pod(o: Obj, withLogs = true): Promise<Finding[]> {
    const t = this.t, out: Finding[] = [];
    const st = o.status ?? {}, spec = o.spec ?? {};
    const subject = `${o.metadata.namespace}/${o.metadata.name}`;
    const evs = await this.events(o);
    const limits = new Map<string, string>((spec.containers ?? []).map((c: Obj) => [c.name, c.resources?.limits?.memory ?? '—']));

    if (st.reason === 'Evicted') out.push({ level: 'bad', title: t.evicted, evidence: [st.message ?? ''] });
    const sched = st.conditions?.find((c: Obj) => c.type === 'PodScheduled' && c.status === 'False');
    if (sched) out.push({ level: 'bad', title: t.unschedulable, evidence: [sched.message ?? sched.reason ?? '', ...this.evidenceFromEvents(evs, /FailedScheduling/, 1)].filter(Boolean) });

    const check = async (cs: Obj, init: boolean) => {
      const w = cs.state?.waiting, last = cs.lastState?.terminated, cur = cs.state?.terminated;
      const c = cs.name;
      if (w && /ImagePull|ErrImage|InvalidImageName/.test(w.reason)) {
        out.push({ level: 'bad', title: t.imagePull(cs.image), evidence: [w.message ?? w.reason, ...this.evidenceFromEvents(evs, /Failed.*pull|ErrImagePull|not found|unauthorized|manifest unknown/i, 2)], hint: t.imagePullHint });
      } else if (w && /CreateContainerConfigError|CreateContainerError/.test(w.reason)) {
        out.push({ level: 'bad', title: t.config(c), evidence: [w.message ?? w.reason], hint: t.configHint });
      } else if (w && /RunContainerError|ContainerCannotRun|StartError/.test(w.reason)) {
        out.push({ level: 'bad', title: t.cannotRun(c), evidence: [w.message ?? w.reason, last?.message].filter(Boolean) });
      } else if (w?.reason === 'CrashLoopBackOff' || (init && (cur?.exitCode ?? 0) !== 0)) {
        const term = last ?? cur;
        const ev = term ? [t.exit(term.exitCode, term.reason === 'Error' ? EXIT[term.exitCode] ?? '' : term.reason ?? EXIT[term.exitCode] ?? ''), term.message].filter(Boolean) : [];
        if (term?.reason === 'OOMKilled') out.push({ level: 'bad', title: t.oom(c, limits.get(c) ?? '—'), evidence: ev, hint: t.oomHint });
        else {
          const logs = withLogs ? await this.previousLogs(o, c) : [];
          out.push({ level: 'bad', title: init ? t.init(c) : t.crashLoop(c), evidence: [...ev, `restarts: ${cs.restartCount}`, ...(logs.length ? [t.lastLogs, ...logs] : [])] });
        }
      } else if (last?.reason === 'OOMKilled' || cur?.reason === 'OOMKilled') {
        out.push({ level: 'warn', title: t.oom(c, limits.get(c) ?? '—'), evidence: [`restarts: ${cs.restartCount}`], hint: t.oomHint });
      } else if (!init && cs.state?.running && !cs.ready) {
        out.push({ level: 'warn', title: t.notReady(c), evidence: this.evidenceFromEvents(evs, /Readiness probe|Unhealthy/), hint: t.readinessHint });
      } else if (!init && cs.restartCount > 0 && last) {
        out.push({ level: 'warn', title: t.restarted(c, cs.restartCount), evidence: [t.exit(last.exitCode, last.reason === 'Error' ? EXIT[last.exitCode] ?? '' : last.reason ?? ''), `${age(last.finishedAt)} ago`] });
      }
    };
    for (const cs of st.initContainerStatuses ?? []) await check(cs, true);
    for (const cs of st.containerStatuses ?? []) await check(cs, false);

    const live = this.evidenceFromEvents(evs, /Liveness probe failed/);
    if (live.length) out.push({ level: 'warn', title: t.liveness, evidence: live });
    const mount = this.evidenceFromEvents(evs, /FailedMount|FailedAttachVolume|FailedMapVolume/);
    if (mount.length) out.push({ level: 'bad', title: t.mount, evidence: mount });

    if (o.metadata.deletionTimestamp && Date.now() - Date.parse(o.metadata.deletionTimestamp) > 5 * 60e3) {
      out.push({ level: 'bad', title: t.stuck(age(o.metadata.deletionTimestamp)), evidence: [`finalizers: ${(o.metadata.finalizers ?? []).join(', ') || '—'}`], hint: t.stuckHint });
    }
    if (spec.nodeName) {
      try {
        const node = await this.json(`/api/v1/nodes/${encodeURIComponent(spec.nodeName)}`);
        const ready = node.status?.conditions?.find((c: Obj) => c.type === 'Ready');
        if (ready && ready.status !== 'True') out.push({ level: 'bad', title: t.nodeDown(spec.nodeName), evidence: [`${ready.reason ?? ''} ${ready.message ?? ''}`.trim()] });
      } catch { /* RBAC on nodes */ }
    }
    if (!out.length && st.phase === 'Pending') out.push({ level: 'warn', title: t.pending, evidence: this.evidenceFromEvents(evs, /./, 4) });
    if (!out.length) {
      const warn = evs.filter((e) => e.type === 'Warning' && Date.now() - Date.parse(when(e)) < 3600e3);
      if (warn.length) out.push({ level: 'warn', title: t.warnings, evidence: this.evidenceFromEvents(warn, /./, 4) });
    }
    return out.map((f) => ({ ...f, subject }));
  }

  private static podBroken(p: Obj) {
    const st = p.status ?? {};
    if (st.phase === 'Succeeded') return false;
    if (st.phase === 'Failed' || st.phase === 'Pending') return true;
    return (st.containerStatuses ?? []).some((c: Obj) => !c.ready || c.state?.waiting);
  }

  private async podsOf(ns: string, selector: Record<string, string> | undefined) {
    if (!selector || !Object.keys(selector).length) return null;
    const sel = Object.entries(selector).map(([k, v]) => `${k}=${v}`).join(',');
    return (await this.json(`/api/v1/namespaces/${encodeURIComponent(ns)}/pods?labelSelector=${encodeURIComponent(sel)}`)).items as Obj[];
  }

  private async brokenPods(pods: Obj[], out: Finding[]) {
    const broken = pods.filter(Diagnoser.podBroken);
    if (!broken.length) return;
    out.push({ level: 'bad', title: this.t.podsBroken(broken.length), evidence: broken.slice(0, 8).map((p) => p.metadata.name) });
    for (const p of broken.slice(0, 3)) out.push(...await this.pod(p, p === broken[0]));
    if (broken.length > 3) out.push({ level: 'info', title: this.t.more(broken.length - 3), evidence: [] });
  }

  /** Deployment / StatefulSet / DaemonSet / ReplicaSet / Job: replicas, conditions, then their pods */
  async workload(o: Obj): Promise<Finding[]> {
    const t = this.t, out: Finding[] = [];
    const st = o.status ?? {}, spec = o.spec ?? {};
    const desired = o.kind === 'DaemonSet' ? st.desiredNumberScheduled ?? 0 : o.kind === 'Job' ? spec.completions ?? 1 : spec.replicas ?? 1;
    const ready = o.kind === 'DaemonSet' ? st.numberReady ?? 0 : o.kind === 'Job' ? st.succeeded ?? 0 : st.readyReplicas ?? 0;
    out.push({ level: ready < desired ? 'bad' : 'ok', title: t.replicas(ready, desired), evidence: [] });
    for (const c of st.conditions ?? []) {
      if (c.reason === 'ProgressDeadlineExceeded') out.push({ level: 'bad', title: t.deadline, evidence: [c.message ?? ''] });
      else if (c.type === 'ReplicaFailure' && c.status === 'True') out.push({ level: 'bad', title: t.replicaFail, evidence: [c.message ?? ''] });
      else if (c.type === 'Failed' && c.status === 'True') out.push({ level: 'bad', title: `${c.reason ?? 'Failed'}`, evidence: [c.message ?? ''] });
      else if (c.status === 'False' && c.type !== 'Progressing') out.push({ level: 'warn', title: t.condFalse(c.type), evidence: [`${c.reason ?? ''} ${c.message ?? ''}`.trim()] });
    }
    const pods = await this.podsOf(o.metadata.namespace, spec.selector?.matchLabels);
    if (pods && !pods.length && desired > 0) out.push({ level: 'bad', title: t.noPods, evidence: [] });
    if (pods) await this.brokenPods(pods, out);
    const evs = (await this.events(o)).filter((e) => e.type === 'Warning');
    if (evs.length) out.push({ level: 'warn', title: t.warnings, evidence: this.evidenceFromEvents(evs, /./, 4) });
    return out;
  }

  async service(o: Obj): Promise<Finding[]> {
    const t = this.t, out: Finding[] = [];
    const spec = o.spec ?? {};
    if (spec.type === 'ExternalName') return [{ level: 'info', title: `ExternalName → ${spec.externalName}`, evidence: [] }];
    if (!spec.selector || !Object.keys(spec.selector).length) out.push({ level: 'info', title: t.svcNoSelector, evidence: [] });
    let readyEp = 0;
    try {
      const sl = await this.json(`/apis/discovery.k8s.io/v1/namespaces/${encodeURIComponent(o.metadata.namespace)}/endpointslices?labelSelector=${encodeURIComponent(`kubernetes.io/service-name=${o.metadata.name}`)}`);
      for (const s of sl.items ?? []) for (const e of s.endpoints ?? []) if (e.conditions?.ready !== false) readyEp++;
    } catch { /* old cluster or RBAC */ }
    const pods = await this.podsOf(o.metadata.namespace, spec.selector);
    if (readyEp) out.push({ level: 'ok', title: t.svcOk(readyEp), evidence: [] });
    else out.push({ level: 'bad', title: t.svcNoEndpoint, evidence: spec.selector ? [`selector: ${Object.entries(spec.selector).map(([k, v]) => `${k}=${v}`).join(',')}`] : [] });
    if (pods && !pods.length) out.push({ level: 'bad', title: t.noPods, evidence: [] });
    if (pods?.length) {
      const named = new Set(pods.flatMap((p) => (p.spec?.containers ?? []).flatMap((c: Obj) => (c.ports ?? []).map((pt: Obj) => pt.name)).filter(Boolean)));
      for (const p of spec.ports ?? []) if (typeof p.targetPort === 'string' && !named.has(p.targetPort)) out.push({ level: 'bad', title: t.svcPort(p.targetPort), evidence: [] });
      if (!readyEp) await this.brokenPods(pods, out);
    }
    return out;
  }

  async pvc(o: Obj): Promise<Finding[]> {
    const t = this.t, out: Finding[] = [];
    if (o.status?.phase !== 'Pending') return [{ level: 'ok', title: `${o.status?.phase ?? '?'} → ${o.spec?.volumeName ?? ''}`, evidence: [] }];
    const evs = await this.events(o);
    const waiting = evs.some((e) => e.reason === 'WaitForFirstConsumer');
    out.push({ level: waiting ? 'info' : 'bad', title: waiting ? t.pvcWait : t.pvcPending, evidence: this.evidenceFromEvents(evs, /./, 3) });
    const sc = o.spec?.storageClassName;
    if (sc) { try { await this.json(`/apis/storage.k8s.io/v1/storageclasses/${encodeURIComponent(sc)}`); } catch { out.push({ level: 'bad', title: t.noSc(sc), evidence: [] }); } }
    return out;
  }

  async node(o: Obj): Promise<Finding[]> {
    const t = this.t, out: Finding[] = [];
    for (const c of o.status?.conditions ?? []) {
      const bad = c.type === 'Ready' ? c.status !== 'True' : c.status === 'True';
      if (bad) out.push({ level: 'bad', title: t.nodeCond(`${c.type}=${c.status}`), evidence: [`${c.reason ?? ''} ${c.message ?? ''}`.trim()] });
    }
    if (o.spec?.unschedulable) out.push({ level: 'warn', title: t.cordoned, evidence: [] });
    return out;
  }

  async generic(o: Obj): Promise<Finding[]> {
    const out: Finding[] = [];
    for (const c of o.status?.conditions ?? []) {
      if (['Ready', 'Available', 'Established', 'Synced', 'Healthy'].includes(c.type) && c.status === 'False') {
        out.push({ level: 'bad', title: this.t.condFalse(c.type), evidence: [`${c.reason ?? ''} ${c.message ?? ''}`.trim()] });
      }
    }
    const evs = (await this.events(o)).filter((e) => e.type === 'Warning');
    if (evs.length) out.push({ level: 'warn', title: this.t.warnings, evidence: this.evidenceFromEvents(evs, /./, 5) });
    return out;
  }

  async run(o: Obj): Promise<Finding[]> {
    const k = o.kind;
    const f = k === 'Pod' ? await this.pod(o)
      : ['Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet', 'Job'].includes(k) ? await this.workload(o)
      : k === 'Service' ? await this.service(o)
      : k === 'PersistentVolumeClaim' ? await this.pvc(o)
      : k === 'Node' ? await this.node(o)
      : await this.generic(o);
    return f.some((x) => x.level === 'bad' || x.level === 'warn') ? f : [...f, { level: 'ok', title: this.t.healthy, evidence: [] }];
  }
}
