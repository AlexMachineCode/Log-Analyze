import { h, replaceChildren, sectionHead } from '../dom.ts';
import { CATEGORY_LABEL, isCorsPreflight, isStaticAsset, isStrong } from '../classify.ts';
import { formatDate, formatNumber, tzLabel } from '../format.ts';
import type { Store } from '../store.ts';
import type { TimeZoneMode, WafEvent } from '../types.ts';

const PAGE_SIZE = 100;

export function mountEventTable(root: HTMLElement, store: Store): void {
  const info = h('span', { class: 'page-info', 'aria-live': 'polite' });
  const prev = h('button', { type: 'button', class: 'btn' }, '‹ Anterior');
  const next = h('button', { type: 'button', class: 'btn' }, 'Próxima ›');
  const empty = h('p', { class: 'empty big' });
  const hideInput = h('input', { type: 'checkbox', role: 'switch', id: 'hide-static' });
  const suspInput = h('input', { type: 'checkbox', role: 'switch', id: 'only-suspicious' });
  const staticInfo = h('span', { class: 'muted' });
  const tzBtn = (mode: TimeZoneMode): HTMLButtonElement => {
    const b = h('button', { type: 'button', class: 'seg' });
    b.addEventListener('click', () => store.setState({ tz: mode }));
    return b;
  };
  const tzLocal = tzBtn('local');
  const tzUtc = tzBtn('utc');
  const tzGroup = h('div', { class: 'tz-toggle' },
    h('span', { class: 'tz-label' }, 'Horário:'),
    h('div', { class: 'seg-group', role: 'group', 'aria-label': 'Fuso horário de exibição' }, tzLocal, tzUtc),
  );
  const toolbar = h('div', { class: 'toolbar' },
    h('label', { class: 'switch', for: 'hide-static' }, hideInput, h('span', { class: 'slider' }), h('span', { class: 'switch-text' }, 'Ocultar assets estáticos')),
    h('label', { class: 'switch', for: 'only-suspicious' }, suspInput, h('span', { class: 'slider' }), h('span', { class: 'switch-text' }, 'Apenas rotas suspeitas/críticas')),
    tzGroup,
    staticInfo,
  );
  hideInput.addEventListener('change', () =>
    store.setState({ filters: { ...store.getState().filters, hideStatic: hideInput.checked }, page: 0 }));
  suspInput.addEventListener('change', () =>
    store.setState({ filters: { ...store.getState().filters, onlySuspicious: suspInput.checked }, page: 0 }));
  let staticFor: { src: WafEvent[]; n: number } | null = null;
  const tbody = h('tbody');

  const sortBtn = h('button', { type: 'button', class: 'th-btn' });
  const th = (label: string): HTMLElement => h('th', { scope: 'col' }, label);
  const argsTh = th('Args');
  let showArgs = true;
  const table = h('table', { class: 'events' },
    h('thead', null, h('tr', null,
      h('th', { scope: 'col' }, sortBtn),
      th('Ação'), th('Regra'), th('País'), th('Método'), th('URI'), argsTh, th('User-Agent'),
    )),
    tbody,
  );

  const section = h('section', { class: 'panel', 'aria-labelledby': 'table-title' },
      sectionHead('table', 'Eventos', 'Inspeção linha a linha. Clique em uma linha para ver o JSON bruto.', undefined, 'table-title', 'h2'),
      toolbar,
      empty,
      h('div', { class: 'table-wrap' }, table),
      h('div', { class: 'pager' }, prev, info, next),
  );
  root.append(section);

  const toggle = (id: number): void => {
    const set = new Set(store.getState().expanded);
    if (!set.delete(id)) set.add(id);
    store.setState({ expanded: set });
  };
  sortBtn.addEventListener('click', () =>
    store.setState({ sortDir: store.getState().sortDir === 'desc' ? 'asc' : 'desc', page: 0 }));
  prev.addEventListener('click', () => store.setState({ page: Math.max(0, store.getState().page - 1) }));
  next.addEventListener('click', () => store.setState({ page: store.getState().page + 1 }));

  const cell = (text: string, cls = '', full = false): HTMLElement => {
    const td = h('td', cls ? { class: cls } : null, text || '—');
    if (full && text) td.title = text;
    return td;
  };

  const ruleCell = (e: WafEvent): HTMLElement => {
    const td = h('td', { class: 'mono rule-cell', title: e.ruleLabel }, e.ruleLabel || '—');
    if (e.matchedData) {
      const shown = e.matchedData.length > 120 ? `${e.matchedData.slice(0, 120)}…` : e.matchedData;
      td.append(h('div', { class: 'match-detail', title: `Local: ${e.matchLocation || '—'}\nMatch: ${e.matchedData}` },
        `Local: ${e.matchLocation || '—'} | Match: ${shown}`));
    }
    return td;
  };

  const uriCell = (e: WafEvent): HTMLElement => {
    const td = h('td', { class: 'mono uri-cell', title: e.uri });
    const wrap = h('div', { class: 'uri-wrap' });
    const first = e.patterns[0];
    if (first) {
      const extra = e.patterns.length - 1;
      const detail = e.findings.map((f) => `${CATEGORY_LABEL[f.category]}: ${f.indicator}`).join('\n');
      wrap.append(h('span', {
        class: `tag recon-tag ${e.patterns.some(isStrong) ? 'crit' : ''}`.trim(),
        title: detail,
      }, `${CATEGORY_LABEL[first]}${extra > 0 ? ` +${extra}` : ''}`));
    }
    wrap.append(h('span', { class: 'uri-text' }, e.uri || '—'));
    td.append(wrap);
    return td;
  };

  const rows = (e: WafEvent, open: boolean): HTMLElement[] => {
    const tr = h('tr', {
      class: `row ${open ? 'open' : ''} ${e.severity === 'critical' ? 'recon crit' : e.patterns.length ? 'recon' : ''}`.replace(/\s+/g, ' ').trim(), tabindex: '0', role: 'button',
      'aria-expanded': String(open), 'aria-label': `Evento ${e.action} em ${e.uri}. Expandir JSON bruto`,
    },
      cell(formatDate(e.timestamp, store.getState().tz), 'mono nowrap'),
      h('td', null, h('span', { class: `badge act-${/^[A-Z]+$/.test(e.action) ? e.action.toLowerCase() : 'other'}` }, h('i', { class: 'pill-dot' }), e.action)),
      ruleCell(e),
      cell(e.country, 'mono'),
      isCorsPreflight(e.httpMethod)
        ? h('td', { class: 'mono' }, e.httpMethod, ' ', h('span', { class: 'tag info-tag', title: 'Requisição OPTIONS: verificação prévia de CORS feita pelo navegador. Não é método incomum.' }, 'CORS Preflight'))
        : cell(e.httpMethod, 'mono'),
      uriCell(e),
      showArgs && cell(e.args, 'mono args-col'),
      cell(e.userAgent, 'trunc ua-col', true),
    );
    tr.addEventListener('click', () => toggle(e.id));
    tr.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        toggle(e.id);
      }
    });
    const out = [tr];
    if (open) {
      out.push(h('tr', { class: 'detail' },
        h('td', { colspan: String(showArgs ? 8 : 7) }, h('pre', null, JSON.stringify(e.raw, null, 2)))));
    }
    return out;
  };

  let sortedFor: { src: WafEvent[]; dir: string; out: WafEvent[] } | null = null;
  const sorted = (src: WafEvent[], dir: string): WafEvent[] => {
    if (sortedFor && sortedFor.src === src && sortedFor.dir === dir) return sortedFor.out;
    const mul = dir === 'desc' ? -1 : 1;
    const out = [...src].sort((a, b) => (a.timestamp - b.timestamp || a.id - b.id) * mul);
    sortedFor = { src, dir, out };
    return out;
  };

  const render = (): void => {
    const s = store.getState();
    section.hidden = store.isSummaryMode();
    if (section.hidden) return;
    sortBtn.textContent = `Horário (${tzLabel(s.tz)}) ${s.sortDir === 'desc' ? '▼' : '▲'}`;
    for (const [btn, mode, label] of [[tzLocal, 'local', `Local (${tzLabel('local')})`], [tzUtc, 'utc', 'UTC']] as const) {
      btn.textContent = label;
      btn.classList.toggle('on', s.tz === mode);
      btn.setAttribute('aria-pressed', String(s.tz === mode));
    }
    sortBtn.title = 'Alternar ordenação por horário';
    table.setAttribute('aria-label', 'Eventos do AWS WAF');
    const th0 = table.querySelector('th');
    th0?.setAttribute('aria-sort', s.sortDir === 'desc' ? 'descending' : 'ascending');

    if (!staticFor || staticFor.src !== s.events) {
      staticFor = { src: s.events, n: s.events.filter((e) => isStaticAsset(e.uri)).length };
      showArgs = s.events.some((e) => e.args !== '' && e.args !== 'N/A');
    }
    argsTh.hidden = !showArgs;
    hideInput.checked = s.filters.hideStatic;
    suspInput.checked = s.filters.onlySuspicious;
    staticInfo.textContent = `${formatNumber(staticFor.n)} asset(s) estático(s) no log`;
    toolbar.hidden = !s.analyzed || s.events.length === 0;

    const list = sorted(store.filtered(), s.sortDir);
    const pages = Math.max(1, Math.ceil(list.length / PAGE_SIZE));
    const page = Math.min(s.page, pages - 1);
    if (page !== s.page) { store.setState({ page }); return; }

    const hasData = s.analyzed && s.events.length > 0;
    table.hidden = !hasData || list.length === 0;
    empty.hidden = hasData && list.length > 0;
    empty.textContent = !hasData ? 'Sem eventos para exibir.' : 'Nenhum evento corresponde aos filtros';

    const start = page * PAGE_SIZE;
    const slice = list.slice(start, start + PAGE_SIZE);
    replaceChildren(tbody, ...slice.flatMap((e) => rows(e, s.expanded.has(e.id))));
    info.textContent = list.length
      ? `Exibindo ${formatNumber(start + 1)}–${formatNumber(start + slice.length)} de ${formatNumber(list.length)}`
      : '';
    prev.disabled = page === 0;
    next.disabled = page >= pages - 1;
    prev.parentElement!.hidden = list.length === 0;
  };
  store.subscribe(render);
  render();
}
