import { copyText } from '../clipboard.ts';
import { h, icon, replaceChildren, sectionHead } from '../dom.ts';
import { formatNumber, formatPercent } from '../format.ts';
import { investigateQuery, resolveRange } from '../athena.ts';
import type { Store } from '../store.ts';
import type { IpSummary, SummarySortKey } from '../types.ts';

const PAGE_SIZE = 100;
/** Fração de ALLOW a partir da qual o IP é destacado: está sofrendo bloqueios, mas muita coisa passa. */
const HIGH_ALLOW = 0.3;
const TOP_FOR_TRIAGE = 10;

const allowRate = (s: IpSummary): number => (s.blocked + s.allowed ? s.allowed / (s.blocked + s.allowed) : 0);

/** Troca o rótulo do botão por um retorno rápido de sucesso/falha. */
function flash(btn: HTMLButtonElement, ok: boolean, label: string, fail = 'Falha ao copiar'): void {
  btn.replaceChildren(icon(ok ? 'check' : 'copy', 13), ok ? 'Copiado' : fail);
  window.setTimeout(() => btn.replaceChildren(icon('copy', 13), label), 1800);
}

const value = (s: IpSummary, k: SummarySortKey): number | string => {
  switch (k) {
    case 'blocked': return s.blocked;
    case 'allowed': return s.allowed;
    case 'total': return s.blocked + s.allowed;
    case 'rate': return allowRate(s);
    case 'routes': return s.distinctRoutes;
    case 'ip': return s.ip;
    case 'country': return s.country;
  }
};

export function mountSummaryTable(root: HTMLElement, store: Store): void {
  const tbody = h('tbody');
  const info = h('span', { class: 'page-info', 'aria-live': 'polite' });
  const prev = h('button', { type: 'button', class: 'btn' }, '‹ Anterior');
  const next = h('button', { type: 'button', class: 'btn' }, 'Próxima ›');
  const empty = h('p', { class: 'empty big' }, 'Nenhum IP corresponde aos filtros');
  const pager = h('div', { class: 'pager' }, prev, info, next);

  const headBtns = new Map<SummarySortKey, HTMLButtonElement>();
  const th = (label: string, key: SummarySortKey): HTMLElement => {
    const b = h('button', { type: 'button', class: 'th-btn' }, label);
    b.addEventListener('click', () => {
      const cur = store.getState().summarySort;
      const dir = cur.key === key && cur.dir === 'desc' ? 'asc' : 'desc';
      store.setState({ summarySort: { key, dir }, page: 0 });
    });
    headBtns.set(key, b);
    return h('th', { scope: 'col' }, b);
  };
  const table = h('table', { class: 'events summary-table', 'aria-label': 'IPs suspeitos (Hunting)' },
    h('thead', null, h('tr', null,
      h('th', { scope: 'col' }, '#'),
      th('IP', 'ip'), th('País', 'country'), th('Bloqueios', 'blocked'), th('Allow', 'allowed'),
      th('Total de eventos', 'total'), th('ALLOW vs BLOCK', 'rate'), th('Rotas distintas', 'routes'),
      h('th', { scope: 'col' }, 'Motivos do bloqueio'),
      h('th', { scope: 'col' }, 'Ação'),
    )),
    tbody,
  );
  const labels: Record<SummarySortKey, string> = {
    ip: 'IP', country: 'País', blocked: 'Bloqueios', allowed: 'Allow', total: 'Total de eventos',
    rate: 'ALLOW vs BLOCK', routes: 'Rotas distintas',
  };

  const triageBtn = h('button', { type: 'button', class: 'btn small' }, icon('copy', 13), 'Copiar resumo para triagem');
  triageBtn.addEventListener('click', () => {
    const list = sortedList().slice(0, TOP_FOR_TRIAGE);
    const text = [
      `Triagem WAF: top ${list.length} IP(s) suspeito(s)`,
      ...list.map((r, i) => {
        const total = r.blocked + r.allowed;
        const hot = allowRate(r) >= HIGH_ALLOW ? ' [ALTA TAXA DE ALLOW]' : '';
        return `${i + 1}. ${r.ip} (${r.country || 'sem país'}): ${r.blocked} BLOCK, ${r.allowed} ALLOW (${formatPercent(allowRate(r) * 100)} permitido) de ${total} eventos, ${r.distinctRoutes} rota(s)${hot}\n   Regras: ${r.reasons.join(', ') || '—'}`;
      }),
    ].join('\n');
    void copyText(text).then((ok) => flash(triageBtn, ok, 'Copiar resumo para triagem'));
  });

  const section = h('section', { class: 'panel', 'aria-labelledby': 'sum-title' },
    sectionHead('users', 'IPs suspeitos', 'Clique nos cabeçalhos para ordenar. Barras em âmbar: alta taxa de ALLOW apesar dos bloqueios.', triageBtn, 'sum-title', 'h2'),
    empty,
    h('div', { class: 'table-wrap' }, table),
    pager,
  );
  root.append(section);

  prev.addEventListener('click', () => store.setState({ page: Math.max(0, store.getState().page - 1) }));
  next.addEventListener('click', () => store.setState({ page: store.getState().page + 1 }));

  function sortedList(): IpSummary[] {
    const { key, dir } = store.getState().summarySort;
    const mul = dir === 'desc' ? -1 : 1;
    return [...store.filteredSummaries()].sort((a, b) => {
      const va = value(a, key), vb = value(b, key);
      const c = typeof va === 'string' || typeof vb === 'string' ? String(va).localeCompare(String(vb)) : va - (vb as number);
      return (c || a.id - b.id) * mul;
    });
  }

  const render = (): void => {
    section.hidden = !store.isSummaryMode();
    if (section.hidden) return;
    const s = store.getState();
    const { key, dir } = s.summarySort;
    for (const [k, b] of headBtns) b.textContent = k === key ? `${labels[k]} ${dir === 'desc' ? '▼' : '▲'}` : labels[k];

    const list = sortedList();
    const pages = Math.max(1, Math.ceil(list.length / PAGE_SIZE));
    const page = Math.min(s.page, pages - 1);
    if (page !== s.page) { store.setState({ page }); return; }

    table.hidden = list.length === 0;
    empty.hidden = list.length > 0;
    pager.hidden = list.length === 0;
    const start = page * PAGE_SIZE;
    const slice = list.slice(start, start + PAGE_SIZE);
    replaceChildren(tbody, ...slice.map((r, i) => {
      const total = r.blocked + r.allowed;
      const reasons = h('td', { class: 'reasons' }, ...(r.reasons.length
        ? r.reasons.map((x) => h('span', { class: 'tag rule-tag mono', title: x }, x))
        : ['—']));
      const rate = allowRate(r);
      const hot = rate >= HIGH_ALLOW;
      const bar = h('div', { class: `ab-bar ${hot ? 'hot' : ''}`.trim(), title: `${formatNumber(r.blocked)} BLOCK, ${formatNumber(r.allowed)} ALLOW` },
        h('span', { class: 'ab-allow' }), h('span', { class: 'ab-block' }));
      (bar.firstElementChild as HTMLElement).style.width = `${rate * 100}%`;
      (bar.lastElementChild as HTMLElement).style.width = `${(1 - rate) * 100}%`;
      const copyBtn = h('button', { type: 'button', class: 'btn small nowrap', title: `Copia a Query 2 com o IP ${r.ip} e o período escolhido na importação` }, icon('copy', 13), 'Copiar Query do IP');
      if (investigateQuery({ from: '', to: '' }, r.ip) === null) {
        copyBtn.disabled = true;
        copyBtn.title = 'IP com formato inválido: query não gerada.';
      }
      copyBtn.addEventListener('click', () => {
        // Janela resolvida no clique, para "Últimas 24h" usar o instante atual.
        const range = resolveRange(store.getState().queryWindow);
        const q = typeof range === 'string' ? null : investigateQuery(range, r.ip);
        if (q === null) { flash(copyBtn, false, 'Copiar Query do IP', 'Período inválido'); return; }
        void copyText(q).then((ok) => flash(copyBtn, ok, 'Copiar Query do IP'));
      });
      return h('tr', { class: hot ? 'hot-row' : '' },
        h('td', { class: 'num muted' }, String(start + i + 1)),
        h('td', { class: 'mono nowrap ip-cell' }, r.ip),
        h('td', { class: 'mono' }, r.country || '—'),
        h('td', { class: 'num act-block' }, formatNumber(r.blocked)),
        h('td', { class: 'num act-allow' }, formatNumber(r.allowed)),
        h('td', { class: 'num' }, formatNumber(total)),
        h('td', { class: 'ab-cell' }, bar,
          h('span', { class: `ab-label ${hot ? 'hot' : ''}`.trim() }, `${formatPercent(rate * 100)} ALLOW${hot ? ' ⚠' : ''}`)),
        h('td', { class: 'num' }, formatNumber(r.distinctRoutes)),
        reasons,
        h('td', { class: 'act-cell' }, copyBtn),
      );
    }));
    info.textContent = `Exibindo ${formatNumber(start + 1)}–${formatNumber(start + slice.length)} de ${formatNumber(list.length)}`;
    prev.disabled = page === 0;
    next.disabled = page >= pages - 1;
  };
  store.subscribe(render);
  render();
}
