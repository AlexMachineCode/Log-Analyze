import { h } from '../dom.ts';
import { CATEGORY_LABEL, CATEGORY_ORDER } from '../classify.ts';
import { EMPTY_FILTERS, listDistinct } from '../filters.ts';
import { fromLocalInput, toLocalInput, tzLabel } from '../format.ts';
import type { Store } from '../store.ts';
import type { Filters } from '../types.ts';

export function mountFiltersBar(root: HTMLElement, store: Store): void {
  const query = h('input', { id: 'f-query', type: 'search', placeholder: 'IP, URI ou User-Agent', autocomplete: 'off' });
  const action = h('select', { id: 'f-action' });
  const rule = h('select', { id: 'f-rule' });
  const country = h('select', { id: 'f-country' });
  const method = h('select', { id: 'f-method' });
  const service = h('select', { id: 'f-service' });
  const category = h('select', { id: 'f-category' });
  const from = h('input', { id: 'f-from', type: 'datetime-local' });
  const to = h('input', { id: 'f-to', type: 'datetime-local' });
  const fromLabel = h('label', { for: 'f-from' }, 'De');
  const toLabel = h('label', { for: 'f-to' }, 'Até');
  const error = h('p', { class: 'error', role: 'alert' });
  const chips = h('div', { class: 'chips filter-chips' });
  const clear = h('button', { type: 'button', class: 'btn' }, 'Limpar filtros');

  const field = (label: string, id: string, el: HTMLElement): HTMLElement =>
    h('div', { class: 'field' }, h('label', { for: id }, label), el);
  const fromField = h('div', { class: 'field' }, fromLabel, from);
  const toField = h('div', { class: 'field' }, toLabel, to);
  const actionField = field('Ação', 'f-action', action);
  const methodField = field('Método HTTP', 'f-method', method);
  const serviceField = field('Serviço (prefixo da URI)', 'f-service', service);
  const categoryField = field('Categoria de padrão', 'f-category', category);

  const form = h('section', { class: 'panel filters', 'aria-label': 'Filtros' },
    field('Busca (URI, args, IP, User-Agent; no resumo: IP/país)', 'f-query', query),
    actionField,
    field('Regra (terminatingRuleId > sub-regra)', 'f-rule', rule),
    methodField,
    serviceField,
    categoryField,
    field('País', 'f-country', country),
    fromField,
    toField,
    h('div', { class: 'field field-btn' }, clear),
    chips,
    error,
  );
  root.append(form);

  let dateError = false;
  let optionsFor: unknown = null;

  const patch = (p: Partial<Filters>): void =>
    store.setState({ filters: { ...store.getState().filters, ...p }, page: 0 });

  let timer: number | undefined;
  query.addEventListener('input', () => {
    window.clearTimeout(timer);
    timer = window.setTimeout(() => patch({ query: query.value }), 150);
  });
  action.addEventListener('change', () => patch({ action: action.value }));
  rule.addEventListener('change', () => patch({ ruleId: rule.value }));
  country.addEventListener('change', () => patch({ country: country.value }));
  method.addEventListener('change', () => patch({ method: method.value }));
  service.addEventListener('change', () => patch({ service: service.value }));
  category.addEventListener('change', () => patch({ category: category.value }));

  const applyDates = (): void => {
    const f = from.value ? fromLocalInput(from.value, store.getState().tz) : null;
    const t = to.value ? fromLocalInput(to.value, store.getState().tz) + 59_999 : null;
    if (f !== null && t !== null && f > t) {
      dateError = true;
      error.textContent = 'O horário inicial é posterior ao final. O filtro de horário não foi aplicado.';
      patch({ from: null, to: null });
      return;
    }
    dateError = false;
    error.textContent = '';
    patch({ from: f, to: t });
  };
  from.addEventListener('change', applyDates);
  to.addEventListener('change', applyDates);

  clear.addEventListener('click', () => {
    window.clearTimeout(timer);
    dateError = false;
    error.textContent = '';
    store.setState({ filters: EMPTY_FILTERS, page: 0 });
  });

  const fillSelect = (sel: HTMLSelectElement, allLabel: string, values: string[], current: string): void => {
    sel.replaceChildren(h('option', { value: '' }, allLabel), ...values.map((v) => h('option', { value: v }, v)));
    sel.value = values.includes(current) ? current : '';
  };

  const renderChips = (): void => {
    const f = store.getState().filters;
    chips.replaceChildren();
    const ip = store.getState().selectedIp;
    if (ip !== null) {
      const b = h('button', { type: 'button', class: 'chip chip-info chip-btn', title: 'Voltar para todos os IPs' }, `IP: ${ip}  ✕`);
      b.addEventListener('click', () => store.setState({ selectedIp: null, page: 0 }));
      chips.append(b);
    }
    for (const [label, value, key] of [['Rota', f.uri, 'uri']] as const) {
      if (!value) continue;
      const b = h('button', { type: 'button', class: 'chip chip-info chip-btn', title: `Remover filtro ${label}` }, `${label}: ${value}  ✕`);
      b.addEventListener('click', () => patch({ [key]: '' }));
      chips.append(b);
    }
    chips.hidden = chips.childElementCount === 0;
  };

  const render = (): void => {
    const s = store.getState();
    renderChips();
    const summaryMode = store.isSummaryMode();
    if (summaryMode && optionsFor !== (s.summaries as unknown)) {
      optionsFor = s.summaries as unknown;
      fillSelect(action, 'Todas', ['ALLOW', 'BLOCK', 'COUNT'], '');
      fillSelect(method, 'Todos', [], '');
      category.replaceChildren(h('option', { value: '' }, 'Todos'));
      fillSelect(service, 'Todos', [], '');
      fillSelect(rule, 'Todas', [...new Set(s.summaries.flatMap((x) => x.reasons))].sort((a, b) => a.localeCompare(b)), s.filters.ruleId);
      fillSelect(country, 'Todos', [...new Set(s.summaries.map((x) => x.country).filter(Boolean))].sort(), s.filters.country);
    } else if (!summaryMode && optionsFor !== (s.events as unknown)) {
      optionsFor = s.events as unknown;
      const actions = [...new Set(['ALLOW', 'BLOCK', 'COUNT', ...listDistinct(s.events, (e) => e.action)])];
      fillSelect(action, 'Todas', actions, s.filters.action);
      fillSelect(rule, 'Todas', [...new Set(s.events.flatMap((e) => (e.subRule ? [e.terminatingRuleId, e.ruleLabel] : [e.terminatingRuleId])))].filter(Boolean).sort((a, b) => a.localeCompare(b)), s.filters.ruleId);
      fillSelect(country, 'Todos', listDistinct(s.events, (e) => e.country), s.filters.country);
      fillSelect(method, 'Todos', listDistinct(s.events, (e) => e.httpMethod), s.filters.method);
      fillSelect(service, 'Todos', listDistinct(s.events, (e) => e.service), s.filters.service);
      const counts = new Map<string, number>();
      for (const e of s.events) for (const c of e.patterns) counts.set(c, (counts.get(c) ?? 0) + 1);
      category.replaceChildren(
        h('option', { value: '' }, 'Todos'),
        ...CATEGORY_ORDER.map((c) => h('option', { value: c }, `${CATEGORY_LABEL[c]} (${counts.get(c) ?? 0})`)),
      );
    }
    action.value = s.filters.action;
    rule.value = s.filters.ruleId;
    country.value = s.filters.country;
    method.value = s.filters.method;
    service.value = s.filters.service;
    category.value = s.filters.category;
    if (document.activeElement !== query) query.value = s.filters.query;
    if (!dateError) {
      const fv = toLocalInput(s.filters.from, s.tz);
      const tv = toLocalInput(s.filters.to, s.tz);
      if (document.activeElement !== from && from.value !== fv) from.value = fv;
      if (document.activeElement !== to && to.value !== tv) to.value = tv;
    }
    fromLabel.textContent = `De (${tzLabel(s.tz)})`;
    toLabel.textContent = `Até (${tzLabel(s.tz)})`;
    // Colunas ausentes no CSV: esconde só os filtros que não teriam dados.
    const evMode = !summaryMode;
    actionField.hidden = evMode && !s.present.action;
    methodField.hidden = evMode && !s.present.method;
    serviceField.hidden = categoryField.hidden = evMode && !s.present.uri;
    fromField.hidden = toField.hidden = evMode && !s.present.timestamp;
    query.placeholder = evMode ? [s.present.ip && 'IP', s.present.uri && 'URI', 'User-Agent'].filter(Boolean).join(', ') : 'IP ou país';
    const disabled = !s.analyzed || (s.events.length === 0 && s.summaries.length === 0);
    for (const el of [query, action, rule, country, method, service, category, from, to, clear]) el.disabled = disabled;
    if (summaryMode) for (const el of [action, method, service, category, from, to]) el.disabled = true;
  };
  store.subscribe(render);
  render();
}
