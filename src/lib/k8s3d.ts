// /k8s 3D view: reads nodes, pods, services and endpoint slices through the bridge every few seconds and hands
// them to the Babylon.js scene (k8s3dScene.ts), which is only downloaded the first time this view opens.

import { legendHint, legendItem, LegendFilter, shownText } from './legendFilter';
import { controlRoom, glow, PAL3D, isLite, whenSized, QUALITIES, savedQuality, saveQuality, type Quality } from './render3d';
import { escapeHtml, getJson, K8sError, type Bridge } from './k8s';
import { podReason, qty, type Lang } from './k8sHealth';
import type { Cluster3DScene, Node3D, Pick3D, Pod3D, PodState, Svc3D, World } from './k8s3dScene';

type Obj = any;

const L = {
  fr: {
    engine: 'Moteur graphique', keys: 'Souris et clavier', render: 'Rendu', qualities: { auto: 'auto', high: 'complet', low: 'léger' }, why: { auto: 'auto', forced: 'choisi', touch: 'appareil tactile', narrow: 'fenêtre étroite' }, liteOn: 'rendu léger', liteOff: 'rendu complet',
    gOk: 'jauges cpu/mém : ok', gNone: (c: string) => `jauges cpu/mém : métriques absentes (${c}) → installer metrics-server sur ce cluster`,
    loading: 'chargement du moteur 3D…', noGl: 'WebGL indisponible dans ce navigateur : utilisez la sphère ou le tableau.', down: 'pont injoignable : est-il toujours lancé ?',
    services: 'services et trafic', home: 'recentrer', full: 'plein écran', open: 'ouvrir dans la liste →', waiting: 'non planifiés',
    help: 'glisser : tourner · ctrl/clic droit : déplacer · molette ou +/- : zoom · flèches : déplacer · maj+flèches : tourner · clic : détails · double-clic : s’approcher',
    states: { ok: 'prêt', warn: 'pas prêt / instable', bad: 'en échec', pending: 'en attente', done: 'terminé', term: 'en suppression' } as Record<PodState, string>,
    pods: 'pods', node: 'nœud', ready: 'prêt', notReady: 'NON PRÊT', restarts: 'redémarrages', owner: 'contrôleur', age: 'âge', ip: 'IP',
    endpoints: 'endpoints prêts', type: 'type', noEndpoint: 'aucun pod prêt derrière ce service', cordoned: 'isolé (cordon)', usage: 'utilisation', version: 'kubelet',
    denied: 'non lisible avec vos droits :', metrics: 'barres cpu / mémoire : metrics-server requis', counts: (n: number, p: number, s: number) => `${n} nœud(s) · ${p} pod(s) · ${s} service(s)`,
    groupBy: 'Regrouper par', groups: { node: 'nœud', namespace: 'namespace', owner: 'contrôleur', app: 'application', status: 'état' },
    sortBy: 'Trier par', sorts: { app: 'application', health: 'erreurs d’abord', measure: 'mesure ↓', name: 'nom', age: 'plus récents' },
    measure: 'Hauteur des pods', measures: { none: 'uniforme', cpu: 'cpu', mem: 'mémoire', restarts: 'redémarrages' },
    podMetrics: 'cpu / mémoire des pods : metrics-server requis', bare: '(sans contrôleur)', cpuUse: 'cpu', memUse: 'mémoire',
    legendCpu: 'cpu', legendMem: 'mémoire', pick: 'Cliquez un pod, un nœud ou un service.',
  },
  en: {
    engine: 'Graphics engine', keys: 'Mouse and keyboard', render: 'Rendering', qualities: { auto: 'auto', high: 'full', low: 'light' }, why: { auto: 'auto', forced: 'chosen', touch: 'touch device', narrow: 'narrow window' }, liteOn: 'light rendering', liteOff: 'full rendering',
    gOk: 'cpu/mem gauges: ok', gNone: (c: string) => `cpu/mem gauges: no metrics (${c}) → install metrics-server on this cluster`,
    loading: 'loading the 3D engine…', noGl: 'WebGL is not available in this browser: use the sphere or the table.', down: 'bridge unreachable: is it still running?',
    services: 'services and traffic', home: 'recenter', full: 'full screen', open: 'open in the list →', waiting: 'unscheduled',
    help: 'drag: rotate · ctrl/right drag: pan · wheel or +/-: zoom · arrows: pan · shift+arrows: rotate · click: details · double-click: fly to',
    states: { ok: 'ready', warn: 'not ready / unstable', bad: 'failing', pending: 'pending', done: 'completed', term: 'terminating' } as Record<PodState, string>,
    pods: 'pods', node: 'node', ready: 'ready', notReady: 'NOT READY', restarts: 'restarts', owner: 'controller', age: 'age', ip: 'IP',
    endpoints: 'ready endpoints', type: 'type', noEndpoint: 'no ready pod behind this service', cordoned: 'cordoned', usage: 'usage', version: 'kubelet',
    denied: 'not readable with your rights:', metrics: 'cpu / memory bars need metrics-server', counts: (n: number, p: number, s: number) => `${n} node(s) · ${p} pod(s) · ${s} service(s)`,
    groupBy: 'Group by', groups: { node: 'node', namespace: 'namespace', owner: 'controller', app: 'app', status: 'status' },
    sortBy: 'Sort by', sorts: { app: 'app', health: 'errors first', measure: 'measure ↓', name: 'name', age: 'newest' },
    measure: 'Pod height', measures: { none: 'uniform', cpu: 'cpu', mem: 'memory', restarts: 'restarts' },
    podMetrics: 'pod cpu / memory need metrics-server', bare: '(no controller)', cpuUse: 'cpu', memUse: 'memory',
    legendCpu: 'cpu', legendMem: 'memory', pick: 'Click a pod, a node or a service.',
  },
  es: {
    engine: 'Motor gráfico', keys: 'Ratón y teclado', render: 'Renderizado', qualities: { auto: 'auto', high: 'completo', low: 'ligero' }, why: { auto: 'auto', forced: 'elegido', touch: 'dispositivo táctil', narrow: 'ventana estrecha' }, liteOn: 'renderizado ligero', liteOff: 'renderizado completo',
    gOk: 'medidores cpu/mem: ok', gNone: (c: string) => `medidores cpu/mem: sin métricas (${c}) → instalar metrics-server en este clúster`,
    loading: 'cargando el motor 3D…', noGl: 'WebGL no está disponible en este navegador: use la esfera o la tabla.', down: 'puente inaccesible: ¿sigue en marcha?',
    services: 'servicios y tráfico', home: 'recentrar', full: 'pantalla completa', open: 'abrir en la lista →', waiting: 'sin planificar',
    help: 'arrastrar: girar · ctrl/clic derecho: desplazar · rueda o +/-: zoom · flechas: desplazar · mayús+flechas: girar · clic: detalles · doble clic: acercarse',
    states: { ok: 'listo', warn: 'no listo / inestable', bad: 'en fallo', pending: 'pendiente', done: 'terminado', term: 'eliminándose' } as Record<PodState, string>,
    pods: 'pods', node: 'nodo', ready: 'listo', notReady: 'NO LISTO', restarts: 'reinicios', owner: 'controlador', age: 'edad', ip: 'IP',
    endpoints: 'endpoints listos', type: 'tipo', noEndpoint: 'ningún pod listo detrás de este servicio', cordoned: 'aislado (cordon)', usage: 'uso', version: 'kubelet',
    denied: 'no legible con sus permisos:', metrics: 'barras cpu / memoria: requiere metrics-server', counts: (n: number, p: number, s: number) => `${n} nodo(s) · ${p} pod(s) · ${s} servicio(s)`,
    groupBy: 'Agrupar por', groups: { node: 'nodo', namespace: 'namespace', owner: 'controlador', app: 'aplicación', status: 'estado' },
    sortBy: 'Ordenar por', sorts: { app: 'aplicación', health: 'errores primero', measure: 'medida ↓', name: 'nombre', age: 'más recientes' },
    measure: 'Altura de los pods', measures: { none: 'uniforme', cpu: 'cpu', mem: 'memoria', restarts: 'reinicios' },
    podMetrics: 'cpu / memoria de los pods: requiere metrics-server', bare: '(sin controlador)', cpuUse: 'cpu', memUse: 'memoria',
    legendCpu: 'cpu', legendMem: 'memoria', pick: 'Haga clic en un pod, un nodo o un servicio.',
  },
};

export const POD_COLORS: Record<PodState, string> = { ok: PAL3D.ok, warn: PAL3D.warn, bad: PAL3D.bad, pending: PAL3D.pending, done: PAL3D.done, term: PAL3D.term };
const BAD = new Set(['CrashLoopBackOff', 'ImagePullBackOff', 'ErrImagePull', 'OOMKilled', 'Error', 'CreateContainerConfigError', 'CreateContainerError', 'InvalidImageName', 'RunContainerError', 'Evicted', 'Failed', 'ContainerStatusUnknown']);
const field = 'bg-black/40 border border-terminal-green/40 rounded px-1 py-0.5 text-terminal-white text-xs';
const btn = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0.5 text-xs';

type Group = 'node' | 'namespace' | 'owner' | 'app' | 'status';
type Sort = 'app' | 'health' | 'measure' | 'name' | 'age';
type Measure = 'none' | 'cpu' | 'mem' | 'restarts';
const GROUPS: Group[] = ['node', 'namespace', 'owner', 'app', 'status'];
const SORTS: Sort[] = ['app', 'health', 'measure', 'name', 'age'];
const MEASURES: Measure[] = ['none', 'cpu', 'mem', 'restarts'];
const RANK: Record<PodState, number> = { bad: 0, pending: 1, warn: 2, ok: 3, done: 4, term: 5 };
const OWNER_KIND: Record<string, string> = { deploy: 'Deployment', statefulset: 'StatefulSet', daemonset: 'DaemonSet', job: 'Job', replicaset: 'ReplicaSet', node: 'Node' };
const PREFS = 'k8s-3d';
interface PodData { p: Obj; reason: string; owner: string; app: string; restarts: number; cpu: number | null; mem: number | null; created: number }
interface Raw { nodes: Obj[]; pods: Obj[]; svcs: Obj[]; slices: Obj[] | null; mErr: string | null; nm: Obj[] | null; pm: Obj[] | null; denied: string[] }

const restartsOf = (p: Obj) => (p.status?.containerStatuses ?? []).reduce((a: number, c: Obj) => a + (c.restartCount ?? 0), 0);

export function podState(p: Obj): { state: PodState; reason: string } {
  if (p.metadata.deletionTimestamp) return { state: 'term', reason: 'Terminating' };
  const phase = p.status?.phase;
  if (phase === 'Succeeded') return { state: 'done', reason: 'Completed' };
  const r = podReason(p);
  if (BAD.has(r) || phase === 'Failed') return { state: 'bad', reason: r || 'Failed' };
  if (phase === 'Pending') return { state: 'pending', reason: r || 'Pending' };
  if (r) return { state: 'warn', reason: r };
  if (restartsOf(p) >= 5) return { state: 'warn', reason: `${restartsOf(p)} restarts` };
  return { state: 'ok', reason: 'Running' };
}

function ownerName(p: Obj): string {
  const o = p.metadata.ownerReferences?.find((x: Obj) => x.controller) ?? p.metadata.ownerReferences?.[0];
  if (!o) return '';
  const hash = p.metadata.labels?.['pod-template-hash'];
  if (o.kind === 'ReplicaSet' && hash && o.name.endsWith(`-${hash}`)) return `deploy/${o.name.slice(0, -hash.length - 1)}`;
  return `${String(o.kind).toLowerCase()}/${o.name}`;
}

const age = (ts?: string) => {
  if (!ts) return '';
  const s = Math.max(0, (Date.now() - Date.parse(ts)) / 1000);
  return s < 120 ? `${Math.round(s)}s` : s < 7200 ? `${Math.round(s / 60)}m` : s < 172800 ? `${Math.round(s / 3600)}h` : `${Math.round(s / 86400)}d`;
};

export interface View3DOptions {
  lang: Lang;
  bridge: () => Bridge | null;
  onOpen: (kind: string, ns: string | undefined, name: string) => void;
}

export class Cluster3DView {
  private T: (typeof L)['fr'];
  private ns = '';
  private scene: Cluster3DScene | null = null;
  private loading: Promise<void> | null = null;
  private timer = 0;
  private ctl: AbortController | null = null;
  private busy = false;
  private visible = false;
  private world: World | null = null;
  private selected: Pick3D = null;
  private infoHtml = '';
  private canvas: HTMLCanvasElement;
  private tip: HTMLElement;
  private info: HTMLElement;
  private status: HTMLElement;
  private stage: HTMLElement;
  private quality: Quality = savedQuality();
  private lite = isLite(this.quality);
  private raw: Raw | null = null;
  private filter: LegendFilter<PodState>;
  private totalPods = 0;
  private prefs: { group: Group; sort: Sort; measure: Measure } = { group: 'node', sort: 'app', measure: 'none' };

  constructor(private el: HTMLElement, private o: View3DOptions) {
    const T = (this.T = L[o.lang]);
    el.innerHTML = `
      <div class="grid gap-3 items-start lg:grid-cols-[1fr_18rem]">
        <div data-stage class="relative border border-terminal-green/30 rounded overflow-hidden bg-black">
          <canvas data-canvas tabindex="0" aria-label="3D cluster" class="block w-full outline-none touch-none" style="height: 68vh"></canvas>
          <div data-tip class="pointer-events-none absolute z-10 max-w-xs bg-gray-900/95 border border-terminal-green/30 rounded px-2 py-1 text-xs text-terminal-white whitespace-pre-line" hidden></div>
          <p data-status class="absolute left-2 bottom-2 right-2 text-xs text-terminal-dim"></p>
          <div class="absolute right-2 top-2 flex gap-1">
            <button data-act="home" type="button" class="${btn} bg-black/60"><span class="lk-skip">⌂ </span><span class="lk-cap">${T.home}</span></button>
            <button data-act="full" type="button" class="${btn} bg-black/60"><span class="lk-skip">⛶ </span><span class="lk-cap">${T.full}</span></button>
          </div>
        </div>
        <aside class="space-y-3 text-xs">
          <label class="flex items-center justify-between gap-2 text-terminal-dim">${T.groupBy}<select data-pref="group" class="${field}">${GROUPS.map((g) => `<option value="${g}">${T.groups[g]}</option>`).join('')}</select></label>
          <label class="flex items-center justify-between gap-2 text-terminal-dim">${T.sortBy}<select data-pref="sort" class="${field}">${SORTS.map((g) => `<option value="${g}">${T.sorts[g]}</option>`).join('')}</select></label>
          <label class="flex items-center justify-between gap-2 text-terminal-dim">${T.measure}<select data-pref="measure" class="${field}">${MEASURES.map((g) => `<option value="${g}">${T.measures[g]}</option>`).join('')}</select></label>
          <label class="flex items-center gap-2 text-terminal-white"><input data-svc type="checkbox" checked /> ${T.services}</label>
          <ul class="space-y-0.5 text-terminal-white">
            ${(Object.keys(POD_COLORS) as PodState[]).map((s) => legendItem(s, `<span class="inline-block w-2.5 h-3.5 rounded-full" style="background:${POD_COLORS[s]}${glow(POD_COLORS[s])}"></span>`, T.states[s])).join('')}
            ${legendHint(o.lang)}
            <li class="flex items-center gap-2"><span class="inline-block w-1.5 h-3.5" style="background:${PAL3D.cpu}"></span>${T.legendCpu}
              <span class="inline-block w-1.5 h-3.5 ml-2" style="background:${PAL3D.mem}"></span>${T.legendMem}</li>
          </ul>
          <p class="lk-skip text-terminal-dim">${T.help}</p>
          <label class="flex items-center justify-between gap-2 text-terminal-dim">${T.render}<select data-quality class="${field}">${QUALITIES.map((q) => `<option value="${q}">${T.qualities[q]}</option>`).join('')}</select></label>
          ${controlRoom() ? `<details class="lk-help"><summary>${T.engine}</summary>` : ''}<p data-diag class="text-terminal-dim break-words"></p>${controlRoom() ? '</details>' : ''}
          <div data-info class="lk-info border border-terminal-green/20 rounded p-2 text-terminal-white whitespace-pre-wrap">${T.pick}</div>
          <details class="lk-only lk-help"><summary>${T.keys}</summary><p>${T.help}</p></details>
        </aside>
      </div>`;
    const q = <E extends HTMLElement>(s: string) => el.querySelector(s) as E;
    this.canvas = q('[data-canvas]');
    this.tip = q('[data-tip]');
    this.info = q('[data-info]');
    this.status = q('[data-status]');
    this.stage = q('[data-stage]');
    this.filter = new LegendFilter<PodState>(el, 'k8s-3d-states', Object.keys(POD_COLORS) as PodState[], () => {
      this.rebuild();
      setTimeout(() => this.scene?.home(), 300);
    });
    try { Object.assign(this.prefs, JSON.parse(localStorage.getItem(PREFS) || '{}')); } catch { /* defaults */ }
    if (!GROUPS.includes(this.prefs.group)) this.prefs.group = 'node';
    if (!SORTS.includes(this.prefs.sort)) this.prefs.sort = 'app';
    if (!MEASURES.includes(this.prefs.measure)) this.prefs.measure = 'none';
    for (const sel of el.querySelectorAll<HTMLSelectElement>('select[data-pref]')) {
      const k = sel.dataset.pref as keyof typeof this.prefs;
      sel.value = this.prefs[k];
      sel.addEventListener('change', () => {
        (this.prefs as Record<string, string>)[k] = sel.value;
        localStorage.setItem(PREFS, JSON.stringify(this.prefs));
        // pod cpu / memory come from another list: fetch it, otherwise re-arrange what we have
        if (k === 'measure' && (sel.value === 'cpu' || sel.value === 'mem') && !this.raw?.pm) this.refresh(true);
        else this.rebuild();
        // New platforms: frame them once they have settled
        if (k === 'group') setTimeout(() => this.scene?.home(), 300);
      });
    }
    const qs = q<HTMLSelectElement>('[data-quality]');
    qs.value = this.quality;
    qs.addEventListener('change', () => {
      this.quality = qs.value as Quality;
      saveQuality(this.quality);
      this.restartScene();
    });
    q<HTMLInputElement>('[data-svc]').addEventListener('change', (e) => this.scene?.showServices((e.target as HTMLInputElement).checked));
    el.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest('button[data-act]') as HTMLElement | null;
      if (!b) return;
      const act = b.dataset.act;
      if (act === 'home') this.scene?.home();
      else if (act === 'full') {
        if (document.fullscreenElement === this.stage) document.exitFullscreen();
        else this.stage.requestFullscreen?.().catch(() => {});
      } else if (act === 'open' && this.selected) {
        const s = this.selected;
        if (s.kind === 'pod') o.onOpen('Pod', s.pod.ns, s.pod.name);
        else if (s.kind === 'svc') o.onOpen('Service', s.svc.ns, s.svc.name);
        else {
          const d = s.node.data as { group?: Group; key?: string; ns?: string; owner?: string };
          if (!d.group) o.onOpen('Node', undefined, s.node.name);
          else if (d.group === 'namespace') o.onOpen('Namespace', undefined, d.key!);
          else if (d.group === 'owner' && d.owner) {
            const [k, ...rest] = d.owner.split('/');
            if (OWNER_KIND[k]) o.onOpen(OWNER_KIND[k], d.ns, rest.join('/'));
          }
        }
      }
    });
    document.addEventListener('fullscreenchange', () => {
      this.canvas.style.height = document.fullscreenElement === this.stage ? '100vh' : '68vh';
    });
  }

  show(ns: string) {
    const changed = ns !== this.ns;
    this.ns = ns;
    this.visible = true;
    this.ensureScene().then(() => {
      if (!this.visible || !this.scene) return;
      this.scene.start();
      if (changed || !this.world) this.refresh(); else this.scene.update(this.world);
    });
    clearInterval(this.timer);
    this.timer = window.setInterval(() => { if (this.visible && !document.hidden) this.refresh(); }, 5000);
  }

  hide() {
    this.visible = false;
    clearInterval(this.timer);
    this.ctl?.abort();
    this.scene?.stop();
    this.tip.hidden = true;
  }

  /** Bridge moved to another cluster: the next show() rebuilds the world */
  reset() {
    this.world = null;
    this.selected = null;
    this.infoHtml = '';
  }

  private showDiag() {
    const d = this.el.querySelector('[data-diag]');
    if (!d || !this.scene) return;
    const r = this.raw, T = this.T;
    const g = !r ? '' : !r.nm || (this.prefs.group !== 'node' && !r.pm) ? T.gNone(r.mErr ?? '—') : T.gOk;
    d.textContent = [`${this.scene.info()} · ${this.lite.lite ? T.liteOn : T.liteOff} (${T.why[this.lite.why as keyof typeof T.why]})`, g].filter(Boolean).join(' · ');
  }

  /** New quality: drop the Babylon scene and build it again on the same canvas */
  private restartScene() {
    this.lite = isLite(this.quality);
    this.scene?.dispose();
    this.scene = null;
    this.loading = null;
    if (this.visible) this.show(this.ns);
  }

  private ensureScene(): Promise<void> {
    if (this.scene) return Promise.resolve();
    if (this.loading) return this.loading;
    const gl = document.createElement('canvas').getContext('webgl2') ?? document.createElement('canvas').getContext('webgl');
    if (!gl) { this.status.textContent = this.T.noGl; this.status.className = 'absolute left-2 bottom-2 right-2 text-xs text-terminal-red'; return Promise.resolve(); }
    this.status.textContent = this.T.loading;
    this.loading = whenSized(this.canvas).then(() => import('./k8s3dScene')).then(({ createClusterScene }) => {
      this.lite = isLite(this.quality);
      this.scene = createClusterScene(this.canvas, {
        lite: this.lite.lite,
        reducedMotion: matchMedia('(prefers-reduced-motion: reduce)').matches,
        envUrl: '/k8s/3d/studio.env',
        onHover: (p, x, y) => this.hover(p, x, y),
        onSelect: (p) => this.select(p),
      });
      this.showDiag();
      this.status.textContent = '';
    }).catch((e) => {
      this.status.textContent = `${this.T.noGl} (${(e as Error).message})`;
      this.status.className = 'absolute left-2 bottom-2 right-2 text-xs text-terminal-red';
    });
    return this.loading;
  }

  private async refresh(force = false) {
    const b = this.o.bridge();
    if (!b || (this.busy && !force) || !this.scene) return;
    this.busy = true;
    this.ctl?.abort();
    const ctl = (this.ctl = new AbortController());
    const nsp = this.ns ? `/namespaces/${encodeURIComponent(this.ns)}` : '';
    const denied: string[] = [];
    let mErr: string | null = null;
    const list = async (label: string, path: string, optional = false): Promise<Obj[] | null> => {
      try {
        return (await getJson<{ items: Obj[] }>(b, `${path}?limit=5000`, 'application/json', ctl.signal)).items ?? [];
      } catch (e) {
        if (ctl.signal.aborted || !(e instanceof K8sError) || e.status === 401) throw e;
        if (!optional || e.status === 403) denied.push(label);
        if (path.endsWith('/v1beta1/nodes')) mErr = `HTTP ${e.status}`;
        return null;
      }
    };
    try {
      const wantPm = this.prefs.measure === 'cpu' || this.prefs.measure === 'mem' || this.prefs.group !== 'node';
      const [nodes, pods, svcs, slices, nm, pm] = await Promise.all([
        list('nodes', '/api/v1/nodes'),
        list('pods', `/api/v1${nsp}/pods`),
        list('services', `/api/v1${nsp}/services`),
        list('endpointslices', `/apis/discovery.k8s.io/v1${nsp}/endpointslices`, true),
        list('metrics', '/apis/metrics.k8s.io/v1beta1/nodes', true),
        wantPm ? list('metrics', `/apis/metrics.k8s.io/v1beta1${nsp}/pods`, true) : Promise.resolve(null),
      ]);
      if (ctl.signal.aborted) return;
      this.raw = { nodes: nodes ?? [], pods: pods ?? [], svcs: svcs ?? [], slices, nm, pm, denied, mErr };
      this.rebuild();
    } catch (e) {
      if (!ctl.signal.aborted) {
        this.status.className = 'absolute left-2 bottom-2 right-2 text-xs text-terminal-red';
        this.status.textContent = e instanceof K8sError ? e.message : this.T.down;
      }
    } finally {
      if (this.ctl === ctl) this.busy = false;
    }
  }

  /** Builds the world from the last lists with the current group / sort / measure and hands it to the scene */
  private rebuild() {
    const r = this.raw;
    if (!r || !this.scene) return;
    const { nm, denied } = r;
    const wantPm = this.prefs.measure === 'cpu' || this.prefs.measure === 'mem';
    const full = this.build(r.nodes, r.pods, r.svcs, r.slices, nm, r.pm);
    const c = { ok: 0, warn: 0, bad: 0, pending: 0, done: 0, term: 0 } as Record<PodState, number>;
    for (const p of full.pods) c[p.state]++;
    this.filter.paint(c);
    // Legend filter: only the chosen states, services keep only the shown pods (and go when none is left)
    if (this.filter.active) {
      const pods = full.pods.filter((p) => this.filter.shows(p.state));
      const keep = new Set(pods.map((p) => p.id));
      full.svcs = full.svcs.map((sv) => ({ ...sv, pods: sv.pods.filter((x) => keep.has(x.id)) })).filter((sv) => sv.pods.length);
      this.totalPods = full.pods.length;
      full.pods = pods;
    }
    this.world = this.arrange(full);
    this.scene.update(this.world);
    this.status.className = 'absolute left-2 bottom-2 right-2 text-xs text-terminal-dim';
    this.status.textContent = [
      this.T.counts(r.nodes.length, this.world.pods.length, this.world.svcs.length),
      this.filter.active ? shownText(this.o.lang, this.world.pods.length, this.totalPods) : '',
      nm ? '' : this.T.metrics,
      wantPm && !r.pm ? this.T.podMetrics : '',
      denied.length ? `${this.T.denied} ${[...new Set(denied)].join(', ')}` : '',
    ].filter(Boolean).join(' · ');
    this.showDiag();
    if (this.selected) this.reselect();
  }

  /** Measure → pod height, sort key, and (unless grouped by node) one platform per group */
  private arrange(w: World): World {
    const T = this.T;
    const { group, sort, measure } = this.prefs;
    const pd = (p: Pod3D) => p.data as PodData;
    const val = (p: Pod3D) => (measure === 'cpu' ? pd(p).cpu ?? 0 : measure === 'mem' ? pd(p).mem ?? 0 : measure === 'restarts' ? pd(p).restarts : 0);
    const max = Math.max(0, ...w.pods.map(val));
    // Log-like scale, as on the sphere: small values stay visible next to a big one
    const bar = (v: number) => (max > 0 && v > 0 ? Math.log1p((9 * v) / max) / Math.log1p(9) : 0);
    const pad = (n: number) => String(Math.max(0, Math.round(n))).padStart(16, '0');
    for (const p of w.pods) {
      p.h = measure === 'none' ? 1 : 0.45 + 1.55 * bar(val(p));
      const app = `${p.ns}|${pd(p).owner}|${p.name}`;
      p.sort = sort === 'health' ? `${RANK[p.state]}|${app}`
        : sort === 'measure' && measure !== 'none' ? `${pad(1e15 - val(p) * 1e6)}|${app}`
        : sort === 'name' ? `${p.name}|${p.ns}`
        : sort === 'age' ? `${pad(9e15 - pd(p).created)}|${app}`
        : app;
    }
    if (group === 'node') return w;
    // Group gauges: what its pods use, as a share of the whole cluster's allocatable
    const cap = { cpu: 0, mem: 0 };
    for (const n of w.nodes) { const a = (n.data as { n: Obj }).n?.status?.allocatable; cap.cpu += qty(a?.cpu); cap.mem += qty(a?.memory); }
    const share = (list: Pod3D[], k: 'cpu' | 'mem') => !this.raw?.pm || !cap[k] ? null : list.reduce((a, p) => a + (pd(p)[k] ?? 0), 0) / cap[k];

    const keyOf = (p: Pod3D) => group === 'namespace' ? p.ns
      : group === 'owner' ? (this.ns ? '' : `${p.ns}/`) + (pd(p).owner || T.bare)
      : group === 'app' ? pd(p).app || '—'
      : T.states[p.state];
    const groups = new Map<string, Pod3D[]>();
    for (const p of w.pods) {
      const k = keyOf(p);
      p.node = k;
      (groups.get(k) ?? groups.set(k, []).get(k)!).push(p);
    }
    const nodes: Node3D[] = [...groups].map(([key, list]) => {
      const counts = { ok: 0, warn: 0, bad: 0, pending: 0, done: 0, term: 0 } as Record<PodState, number>;
      for (const p of list) counts[p.state]++;
      const state: Node3D['state'] = counts.bad ? 'bad' : counts.warn || counts.pending ? 'warn' : 'ok';
      const sub = [`${list.length} ${T.pods}`, counts.bad ? `${counts.bad} ✖` : '', counts.warn + counts.pending ? `${counts.warn + counts.pending} ▲` : ''].filter(Boolean).join(' · ');
      const first = pd(list[0]);
      return {
        name: key, state, cpu: share(list, 'cpu'), mem: share(list, 'mem'), sub,
        data: { group, key, counts, n: list.length, ns: list[0].ns, owner: group === 'owner' ? first.owner : undefined, worst: Math.min(...list.map((p) => RANK[p.state])), total: list.reduce((a, p) => a + val(p), 0) },
      };
    });
    const nd = (n: Node3D) => n.data as { worst: number; total: number };
    nodes.sort((a, b) => sort === 'health' || group === 'status' ? nd(a).worst - nd(b).worst || a.name.localeCompare(b.name)
      : sort === 'measure' && measure !== 'none' ? nd(b).total - nd(a).total || a.name.localeCompare(b.name)
      : a.name.localeCompare(b.name));
    return { ...w, nodes };
  }

  private build(nodes: Obj[], pods: Obj[], svcs: Obj[], slices: Obj[] | null, nm: Obj[] | null, pm: Obj[] | null): World {
    const T = this.T;
    const usage = new Map<string, { cpu: number; mem: number }>((nm ?? []).map((m) => [m.metadata.name, { cpu: qty(m.usage?.cpu), mem: qty(m.usage?.memory) }]));
    const perNode = new Map<string, number>();
    for (const p of pods) if (p.spec?.nodeName) perNode.set(p.spec.nodeName, (perNode.get(p.spec.nodeName) ?? 0) + 1);

    const n3: Node3D[] = nodes
      .map((n) => {
        const cond = (t: string) => (n.status?.conditions ?? []).find((c: Obj) => c.type === t);
        const ready = cond('Ready')?.status === 'True';
        const pressure = ['MemoryPressure', 'DiskPressure', 'PIDPressure'].filter((t) => cond(t)?.status === 'True');
        const u = usage.get(n.metadata.name);
        const cpu = u ? u.cpu / Math.max(1e-9, qty(n.status?.allocatable?.cpu)) : null;
        const mem = u ? u.mem / Math.max(1, qty(n.status?.allocatable?.memory)) : null;
        const nb = perNode.get(n.metadata.name) ?? 0;
        return {
          name: n.metadata.name,
          state: (!ready ? 'bad' : pressure.length || n.spec?.unschedulable ? 'warn' : 'ok') as Node3D['state'],
          cpu, mem,
          sub: `${nb} ${T.pods}`,
          data: { n, ready, pressure, nb },
          _cp: n.metadata.labels?.['node-role.kubernetes.io/control-plane'] != null ? 0 : 1,
        };
      })
      .sort((a, b) => a._cp - b._cp || a.name.localeCompare(b.name))
      .map(({ _cp, ...n }) => n);

    const podUse = new Map<string, { cpu: number; mem: number }>();
    for (const m of pm ?? []) {
      const u = { cpu: 0, mem: 0 };
      for (const c of m.containers ?? []) { u.cpu += qty(c.usage?.cpu); u.mem += qty(c.usage?.memory); }
      podUse.set(`${m.metadata.namespace}/${m.metadata.name}`, u);
    }
    const byName = new Map<string, Obj>();
    const p3: Pod3D[] = pods.map((p) => {
      const key = `${p.metadata.namespace}/${p.metadata.name}`;
      byName.set(key, p);
      const st = podState(p);
      const owner = ownerName(p);
      const l = p.metadata.labels ?? {};
      const u = podUse.get(key);
      const data: PodData = {
        p, reason: st.reason, owner, app: l['app.kubernetes.io/name'] ?? l.app ?? l['k8s-app'] ?? '',
        restarts: restartsOf(p), cpu: u?.cpu ?? null, mem: u?.mem ?? null, created: Date.parse(p.metadata.creationTimestamp ?? '') || 0,
      };
      return {
        id: p.metadata.uid, ns: p.metadata.namespace, name: p.metadata.name, node: p.spec?.nodeName ?? null,
        state: st.state, sort: `${p.metadata.namespace}|${owner}|${p.metadata.name}`, h: 1, data,
      };
    });

    // Service → pods: endpoint slices (ready flag) or, if they cannot be read, the selector
    const sliceBy = new Map<string, Obj[]>();
    for (const s of slices ?? []) {
      const k = `${s.metadata.namespace}/${s.metadata.labels?.['kubernetes.io/service-name']}`;
      (sliceBy.get(k) ?? sliceBy.set(k, []).get(k)!).push(s);
    }
    const s3: Svc3D[] = [];
    for (const s of svcs) {
      const sel = s.spec?.selector;
      if (!sel || !Object.keys(sel).length || s.spec?.type === 'ExternalName') continue;
      const key = `${s.metadata.namespace}/${s.metadata.name}`;
      const eps = new Map<string, boolean>();
      if (slices) {
        for (const sl of sliceBy.get(key) ?? []) for (const e of sl.endpoints ?? []) {
          const r = e.targetRef;
          if (r?.kind !== 'Pod') continue;
          const p = byName.get(`${r.namespace ?? s.metadata.namespace}/${r.name}`);
          if (p) eps.set(p.metadata.uid, eps.get(p.metadata.uid) || e.conditions?.ready !== false);
        }
      } else {
        for (const p of pods) {
          if (p.metadata.namespace !== s.metadata.namespace) continue;
          if (Object.entries(sel).every(([k, v]) => p.metadata.labels?.[k] === v)) eps.set(p.metadata.uid, podState(p).state === 'ok');
        }
      }
      s3.push({ id: s.metadata.uid, ns: s.metadata.namespace, name: s.metadata.name, pods: [...eps].map(([id, ready]) => ({ id, ready })), data: s });
    }
    return { nodes: n3, pods: p3, svcs: s3, waiting: T.waiting };
  }

  private describe(p: NonNullable<Pick3D>): string {
    const T = this.T;
    if (p.kind === 'pod') {
      const { p: o, reason, cpu, mem } = p.pod.data as PodData;
      return [
        `${p.pod.ns}/${p.pod.name}`,
        `${T.states[p.pod.state]} · ${reason}`,
        `${T.node}: ${o.spec?.nodeName ?? '—'}`,
        cpu != null ? `${T.cpuUse}: ${cpu < 1 ? `${Math.round(cpu * 1000)}m` : cpu.toFixed(2)} · ${T.memUse}: ${Math.round((mem ?? 0) / 1048576)} Mi` : '',
        `${T.restarts}: ${restartsOf(o)}`,
        ownerName(o) ? `${T.owner}: ${ownerName(o)}` : '',
        o.status?.podIP ? `${T.ip}: ${o.status.podIP}` : '',
        `${T.age}: ${age(o.metadata.creationTimestamp)}`,
      ].filter(Boolean).join('\n');
    }
    if (p.kind === 'node' && (p.node.data as { group?: Group }).group) {
      const d = p.node.data as { group: Group; n: number; counts: Record<PodState, number> };
      return [
        `${T.groups[d.group]} ${p.node.name}`,
        `${d.n} ${T.pods}`,
        ...(Object.keys(d.counts) as PodState[]).filter((s) => d.counts[s]).map((s) => `  ${T.states[s]}: ${d.counts[s]}`),
      ].join('\n');
    }
    if (p.kind === 'node') {
      const d = p.node.data as { n: Obj; ready: boolean; pressure: string[]; nb: number };
      return [
        `${T.node} ${p.node.name}`,
        d.ready ? T.ready : T.notReady,
        ...d.pressure,
        d.n.spec?.unschedulable ? T.cordoned : '',
        `${d.nb} ${T.pods}`,
        p.node.cpu != null ? `${T.usage}: cpu ${Math.round(p.node.cpu * 100)}% · mem ${Math.round((p.node.mem ?? 0) * 100)}%` : '',
        `${T.version}: ${d.n.status?.nodeInfo?.kubeletVersion ?? '?'}`,
      ].filter(Boolean).join('\n');
    }
    const s = p.svc.data as Obj;
    const ready = p.svc.pods.filter((e) => e.ready).length;
    return [
      `svc ${p.svc.ns}/${p.svc.name}`,
      `${T.type}: ${s.spec?.type ?? 'ClusterIP'} ${s.spec?.clusterIP ?? ''}`,
      (s.spec?.ports ?? []).map((x: Obj) => `${x.port}${x.targetPort != null ? `→${x.targetPort}` : ''}/${x.protocol ?? 'TCP'}`).join(' '),
      `${T.endpoints}: ${ready}/${p.svc.pods.length}`,
      ready ? '' : `⚠ ${T.noEndpoint}`,
    ].filter(Boolean).join('\n');
  }

  private hover(p: Pick3D, x: number, y: number) {
    if (!p) { this.tip.hidden = true; return; }
    this.tip.textContent = this.describe(p);
    const w = this.canvas.clientWidth;
    this.tip.style.left = `${Math.max(0, Math.min(x + 14, w - 280))}px`;
    this.tip.style.top = `${y + 14}px`;
    this.tip.hidden = false;
  }

  private select(p: Pick3D) {
    this.selected = p;
    if (!p) { this.info.textContent = this.T.pick; this.infoHtml = ''; return; }
    const g = p.kind === 'node' ? (p.node.data as { group?: Group }).group : undefined;
    const owner = p.kind === 'node' ? String((p.node.data as { owner?: string }).owner ?? '') : '';
    const canOpen = !g || g === 'namespace' || (g === 'owner' && !!OWNER_KIND[owner.split('/')[0]]);
    const html = escapeHtml(this.describe(p)) + (canOpen ? `\n\n<button type="button" data-act="open" class="${btn}">${this.T.open}</button>` : '');
    // Refreshes every 5 s: leave the panel (and its button) alone when nothing changed
    if (html !== this.infoHtml) { this.info.innerHTML = html; this.infoHtml = html; }
  }

  /** After a refresh, keeps the panel in step with the selected object (or clears it once gone) */
  private reselect() {
    const s = this.selected!;
    const w = this.world!;
    const p: Pick3D = s.kind === 'pod' ? ((x) => (x ? { kind: 'pod' as const, pod: x } : null))(w.pods.find((x) => x.id === s.pod.id))
      : s.kind === 'svc' ? ((x) => (x ? { kind: 'svc' as const, svc: x } : null))(w.svcs.find((x) => x.id === s.svc.id))
      : ((x) => (x ? { kind: 'node' as const, node: x } : null))(w.nodes.find((x) => x.name === s.node.name));
    this.select(p);
  }
}
