import { h } from '../dom.ts';
import { formatNumber } from '../format.ts';
import type { Store } from '../store.ts';

type Tab = 'dossier' | 'events';

/**
 * Navegação em abas. Modo eventos: duas abas. Modo resumo por IP ou sem dados:
 * sem abas, e os dois painéis seguem a regra de cada componente.
 */
export function mountTabs(
  root: HTMLElement,
  store: Store,
  panels: { dossier: HTMLElement; events: HTMLElement },
): void {
  const defs: Array<{ id: Tab; label: string }> = [
    { id: 'dossier', label: 'Dossiê & Diagnóstico Visual' },
    { id: 'events', label: 'Timeline & Eventos' },
  ];
  const buttons = new Map<Tab, HTMLButtonElement>();
  const list = h('div', { class: 'tablist', role: 'tablist', 'aria-label': 'Seções do relatório' });
  for (const d of defs) {
    const b = h('button', {
      type: 'button', role: 'tab', id: `tab-${d.id}`, 'aria-controls': `panel-${d.id}`, class: 'tab',
    }, d.label);
    b.addEventListener('click', () => store.setState({ tab: d.id }));
    b.addEventListener('keydown', (ev) => {
      if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
      const next: Tab = d.id === 'dossier' ? 'events' : 'dossier';
      store.setState({ tab: next });
      buttons.get(next)?.focus();
    });
    buttons.set(d.id, b);
    list.append(b);
  }
  const counter = h('span', { class: 'tab-counter muted' });
  const bar = h('nav', { class: 'tabs' }, list, counter);
  root.append(bar);

  panels.dossier.setAttribute('role', 'tabpanel');
  panels.dossier.id = 'panel-dossier';
  panels.dossier.setAttribute('aria-labelledby', 'tab-dossier');
  panels.events.setAttribute('role', 'tabpanel');
  panels.events.id = 'panel-events';
  panels.events.setAttribute('aria-labelledby', 'tab-events');

  let prevTab: Tab = store.getState().tab;
  const render = (): void => {
    const s = store.getState();
    const eventsMode = s.analyzed && s.events.length > 0 && !store.isSummaryMode();
    bar.hidden = !eventsMode;
    if (eventsMode) {
      panels.dossier.hidden = s.tab !== 'dossier';
      panels.events.hidden = s.tab !== 'events';
      for (const [id, b] of buttons) {
        b.setAttribute('aria-selected', String(s.tab === id));
        b.tabIndex = s.tab === id ? 0 : -1;
        b.classList.toggle('active', s.tab === id);
      }
      counter.textContent = `${formatNumber(store.filtered().length)} de ${formatNumber(store.scopedEvents().length)} eventos na tabela`;
    } else {
      // Sem abas: o painel de métricas sempre aparece. A tabela de eventos/resumo aparece só com dados.
      panels.dossier.hidden = false;
      panels.events.hidden = !s.analyzed;
    }
    if (s.tab !== prevTab) {
      prevTab = s.tab;
      if (eventsMode) bar.scrollIntoView({ block: 'nearest' });
    }
  };
  store.subscribe(render);
  render();
}
