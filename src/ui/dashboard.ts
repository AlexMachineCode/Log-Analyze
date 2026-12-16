import { h, replaceChildren, sectionHead } from '../dom.ts';
import { formatNumber } from '../format.ts';
import type { Store } from '../store.ts';

export function mountDashboard(root: HTMLElement, store: Store): void {
  const box = h('section', { class: 'dashboard', 'aria-label': 'Métricas' });
  root.append(box);

  const card = (label: string, value: string, cls = '', sub = ''): HTMLElement =>
    h('div', { class: `card ${cls}`.trim() },
      h('span', { class: 'card-label' }, label),
      h('strong', { class: 'card-value' }, value),
      sub && h('span', { class: 'card-sub' }, sub),
    );

  const renderHunting = (): void => {
    const all = store.getState().summaries.length;
    const m = store.summaryMetrics();
    replaceChildren(
      box,
      h('div', { class: 'panel hunting-head' },
        sectionHead('target', 'Painel de Hunting — IPs Suspeitos',
          'Resultado agregado da Query 1. Para ver os logs de um IP, use "Copiar Query do IP" na tabela e importe o resultado.', undefined, 'hunting-title', 'h2')),
      h('div', { class: 'cards' },
        card('Total de IPs na lista', formatNumber(m.ips), '', m.ips !== all ? `de ${formatNumber(all)} (filtro ativo)` : ''),
        card('Soma de bloqueios (BLOCK)', formatNumber(m.blocked), 'is-block'),
        card('Soma de permitidas (ALLOW)', formatNumber(m.allowed), 'is-allow'),
        card('Países envolvidos', formatNumber(m.countries), 'is-count'),
      ),
    );
  };

  const render = (): void => {
    const s = store.getState();
    box.hidden = false;
    if (!s.analyzed) {
      replaceChildren(box, h('p', { class: 'empty big' }, 'Nenhum log analisado ainda. Cole logs, carregue um arquivo ou gere um exemplo.'));
      return;
    }
    if (store.isSummaryMode()) {
      renderHunting();
      return;
    }
    // Modo eventos: as métricas ficam no Dossiê e na tabela. Aqui só há mensagem se não houver eventos.
    box.hidden = s.events.length > 0;
    if (box.hidden) return;
    replaceChildren(box, h('p', { class: 'empty big' }, 'Nenhum evento válido encontrado nos logs informados.'));
  };
  store.subscribe(render);
  render();
}
