// Legend that filters: each state of a 3D view's legend is a button; clicking one shows only that state,
// several add up, "show all" clears. Used by the k8s and Ceph 3D views and the k8s flows view.

type Lang = 'fr' | 'en' | 'es';
const TXT = {
  fr: { all: 'tout afficher', hint: 'cliquez un état pour n’afficher que lui ; plusieurs se cumulent', shown: (n: number, t: number) => `${n}/${t} affiché(s)` },
  en: { all: 'show all', hint: 'click a state to show only it; several add up', shown: (n: number, t: number) => `${n}/${t} shown` },
  es: { all: 'mostrar todo', hint: 'haga clic en un estado para ver solo ese; varios se suman', shown: (n: number, t: number) => `${n}/${t} mostrado(s)` },
};
const btnAll = 'border border-terminal-green/40 text-terminal-green hover:bg-terminal-green/10 rounded px-2 py-0.5 text-xs';

/** One legend line: a button carrying the state, its swatch, its label and a count slot */
export const legendItem = (state: string, swatch: string, label: string, count = true) =>
  `<li><button type="button" data-lstate="${state}" aria-pressed="false" class="w-full flex items-center gap-2 rounded px-1 border border-transparent hover:border-terminal-green/40 text-left">${swatch}${label}${count ? ` <span data-count="${state}" class="text-terminal-dim ml-auto"></span>` : ''}</button></li>`;

/** The hint line with the "show all" button, to put after the items */
export const legendHint = (lang: Lang) =>
  `<li class="flex items-center justify-between gap-2 text-terminal-dim"><span>${TXT[lang].hint}</span><button type="button" data-lstate="" class="${btnAll}" hidden>${TXT[lang].all}</button></li>`;

export const shownText = (lang: Lang, n: number, total: number) => TXT[lang].shown(n, total);

export class LegendFilter<S extends string> {
  readonly on = new Set<S>();

  constructor(private root: HTMLElement, private key: string, private order: S[], onChange: () => void) {
    try {
      for (const s of JSON.parse(localStorage.getItem(key) || '[]')) if (order.includes(s)) this.on.add(s);
    } catch { /* none */ }
    root.addEventListener('click', (e) => {
      const b = (e.target as HTMLElement).closest('button[data-lstate]') as HTMLElement | null;
      if (!b || !root.contains(b)) return;
      const s = b.dataset.lstate as S | '';
      if (!s) this.on.clear(); else if (this.on.has(s)) this.on.delete(s); else this.on.add(s);
      localStorage.setItem(this.key, JSON.stringify(this.order.filter((x) => this.on.has(x))));
      this.paint();
      onChange();
    });
    this.paint();
  }

  get active() { return this.on.size > 0; }
  /** true when this state is shown */
  shows(s: S) { return !this.on.size || this.on.has(s); }

  paint(counts?: Partial<Record<S, number>>) {
    for (const b of this.root.querySelectorAll<HTMLElement>('button[data-lstate]')) {
      const s = b.dataset.lstate as S | '';
      if (!s) { b.hidden = !this.on.size; continue; }
      const on = this.on.has(s);
      b.setAttribute('aria-pressed', String(on));
      b.style.opacity = this.on.size && !on ? '0.45' : '';
      b.style.borderColor = on ? 'rgba(0,255,65,.7)' : '';
      b.style.background = on ? 'rgba(0,255,65,.12)' : '';
      if (counts) {
        const c = b.querySelector(`[data-count="${s}"]`);
        if (c) c.textContent = counts[s] ? String(counts[s]) : '';
      }
    }
  }
}
