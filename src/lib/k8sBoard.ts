// /k8s health board view: renders lib/k8sHealth's report (score, gauges, prioritised issues,
// namespaces, warning events) and refreshes it every 30 s while visible.

import { escapeHtml, type Bridge } from './k8s';
import { Diagnoser, type Finding } from './k8sDiagnose';
import { analyse, snapshot, type Issue, type Lang, type Report } from './k8sHealth';

const L = {
  fr: {
    title: 'Santé du cluster', scope: 'portée', allNs: 'tous les namespaces', updated: 'mis à jour à', refresh: 'actualiser', loading: 'analyse du cluster…',
    verdict: { healthy: 'SAIN', watch: 'À SURVEILLER', degraded: 'DÉGRADÉ', critical: 'CRITIQUE' },
    counts: (a: number, b: number, c: number, d: number) => `${a} critique(s) · ${b} importante(s) · ${c} à surveiller · ${d} à considérer`,
    fixNow: 'À corriger, par priorité', consider: 'À considérer (bonnes pratiques)', nothing: 'Rien à corriger : tout ce qui tourne est prêt.',
    why: 'pourquoi ?', open: 'ouvrir →', hide: 'masquer', ns: 'Namespaces', nsHelp: 'clic : limiter le tableau à ce namespace', warnings: 'Alertes (1 h)', noWarnings: 'aucune alerte',
    denied: 'Non lisible avec vos droits :', prio: ['critique', 'importante', 'à surveiller', 'à considérer'], score: 'score de santé',
    cat: { availability: 'disponibilité', stability: 'stabilité', capacity: 'capacité', config: 'configuration', security: 'sécurité', hygiene: 'hygiène' },
    impact: 'impact', more: (n: number) => `… et ${n} de plus`, error: 'analyse impossible :', down: 'pont injoignable : est-il toujours lancé ?', allBtn: 'tous', objects: (n: number) => `${n} objet(s) concerné(s)`,
  },
  en: {
    title: 'Cluster health', scope: 'scope', allNs: 'all namespaces', updated: 'updated at', refresh: 'refresh', loading: 'analysing the cluster…',
    verdict: { healthy: 'HEALTHY', watch: 'WATCH', degraded: 'DEGRADED', critical: 'CRITICAL' },
    counts: (a: number, b: number, c: number, d: number) => `${a} critical · ${b} high · ${c} to watch · ${d} to consider`,
    fixNow: 'To fix, by priority', consider: 'To consider (good practice)', nothing: 'Nothing to fix: everything running is ready.',
    why: 'why?', open: 'open →', hide: 'hide', ns: 'Namespaces', nsHelp: 'click: scope the board to this namespace', warnings: 'Warnings (1 h)', noWarnings: 'no warning',
    denied: 'Not readable with your rights:', prio: ['critical', 'high', 'to watch', 'to consider'], score: 'health score',
    cat: { availability: 'availability', stability: 'stability', capacity: 'capacity', config: 'configuration', security: 'security', hygiene: 'hygiene' },
    impact: 'impact', more: (n: number) => `… and ${n} more`, error: 'analysis failed:', down: 'bridge unreachable: is it still running?', allBtn: 'all', objects: (n: number) => `${n} object(s) concerned`,
  },
  es: {
    title: 'Salud del clúster', scope: 'alcance', allNs: 'todos los namespaces', updated: 'actualizado a las', refresh: 'actualizar', loading: 'analizando el clúster…',
    verdict: { healthy: 'SANO', watch: 'A VIGILAR', degraded: 'DEGRADADO', critical: 'CRÍTICO' },
    counts: (a: number, b: number, c: number, d: number) => `${a} crítico(s) · ${b} importante(s) · ${c} a vigilar · ${d} a considerar`,
    fixNow: 'Por corregir, por prioridad', consider: 'A considerar (buenas prácticas)', nothing: 'Nada que corregir: todo lo que corre está listo.',
    why: '¿por qué?', open: 'abrir →', hide: 'ocultar', ns: 'Namespaces', nsHelp: 'clic: limitar el panel a este namespace', warnings: 'Alertas (1 h)', noWarnings: 'ninguna alerta',
    denied: 'No legible con sus permisos:', prio: ['crítico', 'importante', 'a vigilar', 'a considerar'], score: 'puntuación de salud',
    cat: { availability: 'disponibilidad', stability: 'estabilidad', capacity: 'capacidad', config: 'configuración', security: 'seguridad', hygiene: 'higiene' },
    impact: 'impacto', more: (n: number) => `… y ${n} más`, error: 'análisis imposible:', down: 'puente inaccesible: ¿sigue en marcha?', allBtn: 'todos', objects: (n: number) => `${n} objeto(s) afectado(s)`,
  },
};

const PRIO_CLS = ['bg-terminal-red/20 text-terminal-red border-terminal-red/50', 'bg-terminal-yellow/15 text-terminal-yellow border-terminal-yellow/50', 'bg-terminal-cyan/10 text-terminal-cyan border-terminal-cyan/40', 'text-terminal-dim border-terminal-dim/40'];
const LEVEL_VAR = { ok: '--lk-main, var(--t-green)', warn: '--t-yellow', bad: '--t-red', none: '--t-dim' } as const;
const VERDICT_VAR = { healthy: '--lk-main, var(--t-green)', watch: '--t-yellow', degraded: '--t-yellow', critical: '--t-red' } as const;
const ICON: Record<Finding['level'], string> = { bad: '<span class="h-bad">✖</span>', warn: '<span class="h-warn">▲</span>', ok: '<span class="text-terminal-green">✔</span>', info: '<span class="text-terminal-cyan">•</span>' };
const btn = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0.5 text-xs';
const keyOf = (i: Issue) => `${i.prio}|${i.kind}|${i.ns ?? ''}|${i.name}|${i.title}`;

export interface BoardOptions {
  lang: Lang;
  bridge: () => Bridge | null;
  /** Opens the object in the explorer's list */
  onOpen: (kind: string, ns: string | undefined, name: string) => void;
  /** Scopes the explorer (and the board) to a namespace; '' = all */
  onScope: (ns: string) => void;
}

export class HealthBoard {
  private T: (typeof L)['fr'];
  private ns = '';
  private ctl: AbortController | null = null;
  private timer = 0;
  private report: Report | null = null;
  private at = 0;
  private open = new Set<string>();
  private diag = new Map<string, string>();
  private busy = false;

  constructor(private el: HTMLElement, private o: BoardOptions) {
    this.T = L[o.lang];
    el.addEventListener('click', (e) => this.click(e));
  }

  /** Shown with this namespace scope: (re)loads unless a fresh report for the same scope exists */
  show(ns: string) {
    const same = ns === this.ns && Date.now() - this.at < 25e3 && this.report;
    this.ns = ns;
    if (!same) this.refresh();
    else this.render();
    clearInterval(this.timer);
    this.timer = window.setInterval(() => { if (!this.el.hidden && !document.hidden) this.refresh(); }, 30e3);
  }

  hide() {
    clearInterval(this.timer);
    this.ctl?.abort();
    this.busy = false;
  }

  /** Bridge moved to another cluster: forget the report */
  reset() {
    this.report = null;
    this.at = 0;
  }

  async refresh() {
    const b = this.o.bridge();
    if (!b) return;
    this.ctl?.abort();
    const ctl = new AbortController();
    this.ctl = ctl;
    this.busy = true;
    if (!this.report) this.el.innerHTML = `<p class="text-terminal-dim p-3">${this.T.loading}</p>`;
    else this.el.querySelector('[data-b="refresh"]')?.classList.add('animate-pulse');
    try {
      const s = await snapshot(b, this.ns, ctl.signal);
      if (ctl.signal.aborted) return;
      this.report = analyse(s, this.o.lang);
      this.denied = s.denied;
      this.at = s.at;
      this.busy = false;
      this.render();
    } catch (e) {
      if (ctl.signal.aborted) return;
      this.busy = false;
      const msg = e instanceof TypeError ? this.T.down : (e as Error).message;
      this.el.innerHTML = `<p class="text-terminal-red p-3">${this.T.error} ${escapeHtml(msg)} <button type="button" class="${btn}" data-b="refresh">↻ ${this.T.refresh}</button></p>`;
      this.report = null;
    }
  }

  private denied: string[] = [];

  private render() {
    const r = this.report;
    if (!r) return;
    const T = this.T;
    const n = [1, 2, 3, 4].map((p) => r.issues.filter((i) => i.prio === p).length);
    const vColor = `var(${VERDICT_VAR[r.verdict]})`;
    const C = 2 * Math.PI * 34;
    const ring = `<svg viewBox="0 0 80 80" class="w-20 h-20 shrink-0" role="img" aria-label="${T.score} ${r.score}/100">
      <circle cx="40" cy="40" r="34" fill="none" stroke="currentColor" stroke-opacity=".15" stroke-width="7" class="text-terminal-green"/>
      <circle cx="40" cy="40" r="34" fill="none" stroke="${vColor}" stroke-width="7" stroke-linecap="round" stroke-dasharray="${(C * r.score) / 100} ${C}" transform="rotate(-90 40 40)"/>
      <text x="40" y="46" text-anchor="middle" font-size="20" font-weight="bold" fill="${vColor}">${r.score}</text></svg>`;
    const time = new Intl.DateTimeFormat(this.o.lang, { timeStyle: 'medium' }).format(this.at);

    const gauges = r.gauges.map((g) => {
      const c = `var(${LEVEL_VAR[g.level]})`;
      const pct = g.key === 'cpu' || g.key === 'mem';
      const big = g.level === 'none' ? '—' : pct ? `${g.ok} %` : `${g.ok}<span class="text-terminal-dim text-sm">/${g.total}</span>`;
      const w = g.total ? Math.round((100 * g.ok) / g.total) : 0;
      return `<div class="hb-gauge border border-terminal-green/20 rounded p-2 min-w-0">
        <p class="text-terminal-dim text-xs truncate">${escapeHtml(g.label)}</p>
        <p class="text-xl font-bold" style="color:${c}">${big}</p>
        <div class="h-1.5 rounded bg-terminal-green/10 overflow-hidden"><div class="h-full rounded" style="width:${g.level === 'none' ? 0 : w}%;background:${c}"></div></div>
        ${g.note ? `<p class="text-terminal-dim text-[10px] mt-1">${escapeHtml(g.note)}</p>` : ''}</div>`;
    }).join('');

    const urgent = r.issues.filter((i) => i.prio < 4);
    const later = r.issues.filter((i) => i.prio === 4);
    const issueHtml = (i: Issue) => {
      const k = keyOf(i);
      const isOpen = this.open.has(k);
      const ev = i.evidence.filter(Boolean).slice(0, 4).map((e) => `<div class="text-terminal-dim truncate" title="${escapeHtml(e)}">${escapeHtml(e)}</div>`).join('');
      const members = i.members ? `<details class="mt-1"><summary class="cursor-pointer text-terminal-dim">${T.objects(i.members.length)}</summary><div class="pl-3 text-terminal-dim">${i.members.slice(0, 40).map(escapeHtml).join('<br>')}${i.members.length > 40 ? `<br>${T.more(i.members.length - 40)}` : ''}</div></details>` : '';
      const actions = i.obj ? `<div class="flex gap-2 shrink-0">
          <button type="button" class="${btn}" data-b="why" data-k="${escapeHtml(k)}">${isOpen ? T.hide : T.why}</button>
          ${i.name ? `<button type="button" class="${btn}" data-b="open" data-k="${escapeHtml(k)}">${T.open}</button>` : ''}</div>` : '';
      return `<li class="hb-issue border border-terminal-green/15 rounded p-2">
        <div class="flex items-start gap-2">
          <span class="hb-prio shrink-0 border rounded px-1.5 text-xs font-bold ${PRIO_CLS[i.prio - 1]}" title="${T.prio[i.prio - 1]}"><span class="lk-skip">P${i.prio}</span><span class="lk-only lk-cap">${T.prio[i.prio - 1]}</span></span>
          <div class="flex-1 min-w-0">
            <p class="text-terminal-white font-bold break-words">${escapeHtml(i.title)} <span class="hb-cat font-normal text-[10px] text-terminal-dim border border-terminal-dim/30 rounded px-1 align-middle">${T.cat[i.category]}</span></p>
            <p class="hb-impact text-terminal-yellow/90 text-xs"><span class="lk-skip">→ </span>${escapeHtml(i.impact)}</p>
            <div class="text-xs mt-0.5">${ev}</div>
            ${i.hint ? `<p class="text-terminal-cyan text-xs mt-0.5"><span class="lk-skip">✎ </span>${escapeHtml(i.hint)}</p>` : ''}
            ${members}
          </div>
          ${actions}
        </div>
        ${isOpen ? `<div class="mt-2 border-t border-terminal-green/15 pt-2 text-xs whitespace-pre-wrap" data-diag="${escapeHtml(k)}">${this.diag.get(k) ?? T.loading}</div>` : ''}
      </li>`;
    };

    const nsMax = Math.max(1, ...r.byNs.map((x) => x.pods));
    const nsRows = r.byNs.slice(0, 25).map((x) => {
      const okW = (100 * x.podsOk) / nsMax, badW = (100 * (x.pods - x.podsOk)) / nsMax;
      const p = x.p.slice(0, 3).map((c, i) => (c ? `<span class="border rounded px-1 ${PRIO_CLS[i]}">${c}</span>` : '')).join('');
      return `<li><button type="button" data-b="ns" data-ns="${escapeHtml(x.ns)}" class="w-full text-left px-1 py-0.5 rounded hover:bg-terminal-green/10 ${x.ns === this.ns ? 'bg-terminal-cyan/15' : ''}">
        <div class="flex items-center gap-2"><span class="flex-1 truncate text-terminal-white">${escapeHtml(x.ns)}</span><span class="flex gap-1 text-[10px]">${p}</span><span class="text-terminal-dim">${x.podsOk}/${x.pods}</span></div>
        <div class="flex h-1 mt-0.5 rounded overflow-hidden bg-terminal-green/5"><div style="width:${okW}%;background:var(--lk-main, var(--t-green))"></div><div style="width:${badW}%;background:var(--t-red)"></div></div>
      </button></li>`;
    }).join('');

    const wMax = Math.max(1, ...r.warnings.map((w) => w.count));
    const warn = r.warnings.length ? r.warnings.map((w) => `<li class="flex items-center gap-2"><span class="w-32 truncate text-terminal-white">${escapeHtml(w.reason)}</span><span class="flex-1 h-1.5 rounded bg-terminal-yellow/10"><span class="block h-full rounded" style="width:${(100 * w.count) / wMax}%;background:var(--t-yellow)"></span></span><span class="text-terminal-dim w-10 text-right">${w.count}</span></li>`).join('') : `<li class="text-terminal-dim">${T.noWarnings}</li>`;

    this.el.innerHTML = `
      <div class="hb border border-terminal-green/30 rounded p-3 space-y-3">
        <div class="hb-head flex flex-wrap items-center gap-4">
          ${ring}
          <div class="flex-1 min-w-[14rem]">
            <p class="text-terminal-dim text-xs">${T.title} · ${T.scope} : <span class="text-terminal-cyan">${escapeHtml(this.ns || T.allNs)}</span>${this.ns ? ` <button type="button" data-b="ns" data-ns="" class="underline text-terminal-dim">(${T.allBtn})</button>` : ''}</p>
            <p class="hb-verdict text-2xl font-bold" style="color:${vColor}">${T.verdict[r.verdict]}</p>
            <p class="text-xs text-terminal-white">${T.counts(n[0], n[1], n[2], n[3])}</p>
          </div>
          <div class="text-xs text-terminal-dim flex items-center gap-2">${T.updated} ${time}
            <button type="button" class="${btn}" data-b="refresh">↻ ${T.refresh}</button></div>
        </div>
        <div class="grid gap-2 grid-cols-2 sm:grid-cols-4 lg:grid-cols-7">${gauges}</div>
        <div class="grid gap-3 lg:grid-cols-[1fr_20rem] items-start">
          <section class="space-y-2 min-w-0">
            <h3 class="text-terminal-green font-bold">${T.fixNow} <span class="text-terminal-dim font-normal">(${urgent.length})</span></h3>
            ${urgent.length ? `<ol class="space-y-2">${urgent.map(issueHtml).join('')}</ol>` : `<p class="text-terminal-green">✔ ${T.nothing}</p>`}
            ${later.length ? `<h3 class="text-terminal-green font-bold pt-2">${T.consider} <span class="text-terminal-dim font-normal">(${later.length})</span></h3><ol class="space-y-2">${later.map(issueHtml).join('')}</ol>` : ''}
          </section>
          <aside class="hb-aside space-y-3 text-xs">
            <section><h3 class="text-terminal-green font-bold text-sm">${T.ns}</h3><p class="text-terminal-dim mb-1">${T.nsHelp}</p><ul class="space-y-0.5 max-h-[40vh] overflow-y-auto">${nsRows}</ul></section>
            <section><h3 class="text-terminal-green font-bold text-sm mb-1">${T.warnings} <span class="text-terminal-dim font-normal">${r.warnTotal}</span></h3><ul class="space-y-1">${warn}</ul></section>
            ${this.denied.length ? `<p class="text-terminal-yellow">${T.denied} ${this.denied.map(escapeHtml).join(', ')}</p>` : ''}
          </aside>
        </div>
      </div>`;
    if (this.busy) this.el.querySelector('[data-b="refresh"]')?.classList.add('animate-pulse');
  }

  private issue(k: string) { return this.report?.issues.find((i) => keyOf(i) === k); }

  private click(e: Event) {
    const b = (e.target as HTMLElement).closest('[data-b]') as HTMLElement | null;
    if (!b) return;
    const what = b.dataset.b;
    if (what === 'refresh') { this.refresh(); return; }
    if (what === 'ns') { this.o.onScope(b.dataset.ns ?? ''); return; }
    const k = b.dataset.k ?? '';
    const i = this.issue(k);
    if (!i) return;
    if (what === 'open') { this.o.onOpen(i.kind, i.ns, i.name); return; }
    if (what === 'why') {
      if (this.open.has(k)) { this.open.delete(k); this.diag.delete(k); this.render(); return; }
      this.open.add(k);
      this.render();
      if (!this.diag.has(k)) this.diagnose(k, i);
    }
  }

  private async diagnose(k: string, i: Issue) {
    const b = this.o.bridge();
    if (!b || !i.obj) return;
    let html: string;
    try {
      const own = `${i.obj.metadata.namespace}/${i.obj.metadata.name}`;
      const f = await new Diagnoser(b, this.o.lang).run(i.obj);
      html = f.map((x) => {
        const subj = x.subject && x.subject !== own ? ` <span class="text-terminal-dim">[${escapeHtml(x.subject)}]</span>` : '';
        const ev = x.evidence.filter(Boolean).map((e) => `\n    <span class="text-terminal-dim">${escapeHtml(e)}</span>`).join('');
        const hint = x.hint ? `\n    <span class="text-terminal-cyan">→ ${escapeHtml(x.hint)}</span>` : '';
        return `${ICON[x.level]} <b>${escapeHtml(x.title)}</b>${subj}${ev}${hint}`;
      }).join('\n\n');
    } catch (e) { html = `<span class="text-terminal-red">${escapeHtml((e as Error).message)}</span>`; }
    this.diag.set(k, html);
    const box = [...this.el.querySelectorAll<HTMLElement>('[data-diag]')].find((d) => d.dataset.diag === k);
    if (box) box.innerHTML = html;
  }
}
