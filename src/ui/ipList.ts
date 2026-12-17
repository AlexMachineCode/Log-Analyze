import { h, sectionHead } from '../dom.ts';
import { formatNumber } from '../format.ts';
import { RISK_LABEL } from '../risk.ts';
import type { IpRow } from '../risk.ts';
import type { Store } from '../store.ts';

export type IpSort = 'risk' | 'volume';
const TABLE_LIMIT = 50;

function sortRows(rows: readonly IpRow[], by: IpSort): IpRow[] {
  const byRisk = (a: IpRow, b: IpRow): number =>
    Number(b.offensiveAllow) - Number(a.offensiveAllow) || b.score - a.score || b.total - a.total || a.ip.localeCompare(b.ip);
  const byVolume = (a: IpRow, b: IpRow): number => b.total - a.total || b.score - a.score || a.ip.localeCompare(b.ip);
  return [...rows].sort(by === 'risk' ? byRisk : byVolume);
}

/** Lista de IPs do CSV. Devolve null quando há menos de 2 IPs (sem seletor). */
export function buildIpPanel(store: Store, sort: IpSort, setSort: (s: IpSort) => void): HTMLElement | null {
  const st = store.getState();
  const rows = st.present.ip ? store.ipRows() : [];
  if (rows.length < 2) return null;
  const sorted = sortRows(rows, sort);
  const showAction = st.present.action;
  const select = (ip: string | null): void => store.setState({ selectedIp: ip, page: 0, expanded: new Set() });

  const picker = h('select', { id: 'ip-select', class: 'compact-select', 'aria-label': 'IP analisado' },
    h('option', { value: '' }, `Todos os IPs (${formatNumber(rows.length)})`),
    ...sorted.map((r) => h('option', { value: r.ip }, `${r.ip} (${formatNumber(r.total)})`)));
  picker.value = st.selectedIp ?? '';
  picker.addEventListener('change', () => select(picker.value || null));

  const sortBtn = (id: IpSort, label: string): HTMLButtonElement => {
    const b = h('button', { type: 'button', class: `seg ${sort === id ? 'on' : ''}`.trim(), 'aria-pressed': String(sort === id) }, label);
    b.addEventListener('click', () => setSort(id));
    return b;
  };
  const tools = h('div', { class: 'chart-tools' },
    picker,
    h('div', { class: 'seg-group', role: 'group', 'aria-label': 'Ordenação da lista de IPs' }, sortBtn('risk', 'Risco'), sortBtn('volume', 'Volume')));

  const th = (t: string): HTMLElement => h('th', { scope: 'col' }, t);
  const tbody = h('tbody');
  for (const r of sorted.slice(0, TABLE_LIMIT)) {
    const on = st.selectedIp === r.ip;
    const tr = h('tr', {
      class: `row ${on ? 'open' : ''}`.trim(), tabindex: '0', role: 'button', 'aria-pressed': String(on),
      'aria-label': `IP ${r.ip}, risco ${RISK_LABEL[r.level]}. ${on ? 'Voltar para todos os IPs' : 'Analisar este IP'}`,
    },
      h('td', { class: 'mono nowrap' }, r.ip,
        r.offensiveAllow && h('span', { class: 'tag recon-tag crit', title: 'Requisição com categoria ofensiva que passou pelo WAF (ALLOW)' }, 'ALLOW ofensivo')),
      h('td', { class: 'mono' }, formatNumber(r.total)),
      showAction && h('td', { class: 'mono act-block' }, formatNumber(r.block)),
      showAction && h('td', { class: 'mono act-allow' }, formatNumber(r.allow)),
      h('td', null, h('span', { class: `risk-badge risk-${r.level}`, title: `Pontuação ${r.score}` }, h('i', { class: 'pill-dot' }), `${RISK_LABEL[r.level]} · ${r.score}`)),
      h('td', { class: 'mono', title: r.topRule }, r.topRule || '—'));
    const go = (): void => select(on ? null : r.ip);
    tr.addEventListener('click', go);
    tr.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); go(); }
    });
    tbody.append(tr);
  }
  const table = h('table', { class: 'events ip-table' },
    h('thead', null, h('tr', null, th('IP'), th('Requisições'), showAction && th('Block'), showAction && th('Allow'), th('Risco'), th('Regra principal'))),
    tbody);

  return h('div', { class: 'card ip-panel' },
    sectionHead('list', 'IPs encontrados',
      `${formatNumber(rows.length)} IPs distintos. Clique em um IP para filtrar o dossiê e a tabela de eventos.`, tools),
    h('div', { class: 'table-wrap ip-wrap' }, table),
    rows.length > TABLE_LIMIT && h('p', { class: 'hint' }, `Mostrando os ${TABLE_LIMIT} primeiros. Use o seletor para ver todos os ${formatNumber(rows.length)} IPs.`));
}
