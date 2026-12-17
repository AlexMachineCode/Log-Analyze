import { copyText } from '../clipboard.ts';
import { h, icon, replaceChildren, s, sectionHead } from '../dom.ts';
import { EMPTY_FILTERS } from '../filters.ts';
import { formatAxisTime, formatInterval, formatNumber, formatPercent, formatWindow, tzLabel } from '../format.ts';
import { CATEGORY_LABEL, isCorsPreflight, isStrong } from '../classify.ts';
import { buildDossier, buildTicketText, buildTimeline, shortRule } from '../dossier.ts';
import { assessRisk, buildReferral } from '../risk.ts';
import type { Dossier, Route, Timeline } from '../dossier.ts';
import type { RankItem, WafEvent } from '../types.ts';
import type { DossierAction, Store } from '../store.ts';
import { buildIpPanel } from './ipList.ts';
import type { IpSort } from './ipList.ts';

const W = 1000, H = 270, ML = 46, MR = 10, MT = 34, MB = 30;
const MAX_BAR = 28;
const MAX_BUCKETS = 500;
const GRANULARITIES: Array<{ label: string; size: number | null }> = [
  { label: '1 min', size: 60_000 },
  { label: '5 min', size: 300_000 },
  { label: '15 min', size: 900_000 },
  { label: 'Auto', size: null },
];
const ROUTES_LIMIT = 150;

function niceMax(v: number): number {
  if (v <= 4) return Math.max(v, 1);
  const p = 10 ** Math.floor(Math.log10(v));
  const f = v / p;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p;
}

/**
 * Encurta a rota preservando os 2 últimos segmentos: /a/b/c/admin/formSysCmd vira
 * ".../admin/formSysCmd". `lead` é o penúltimo segmento (destaque médio) e `tail` o último (destaque forte).
 */
function splitRoute(uri: string): { ellipsis: string; lead: string; tail: string } {
  const path = uri.replace(/[?#].*$/, '');
  const segs = path.split('/').filter(Boolean);
  const slash = path.endsWith('/') && segs.length > 0 ? '/' : '';
  if (segs.length === 0) return { ellipsis: '', lead: '', tail: uri || '/' };
  if (segs.length <= 2) {
    const head = path.slice(0, path.indexOf(segs[0] ?? '')); // preserva "/" ou "//" iniciais
    return {
      ellipsis: head,
      lead: segs.length === 2 ? `${segs[0]}/` : '',
      tail: `${segs.length === 2 ? segs[1] : segs[0]}${slash}`,
    };
  }
  return { ellipsis: '.../', lead: `${segs[segs.length - 2]}/`, tail: `${segs[segs.length - 1]}${slash}` };
}

export function mountDossier(root: HTMLElement, store: Store): void {
  const box = h('section', { class: 'dossier', 'aria-label': 'Dossiê e diagnóstico visual' });
  root.append(box);
  let routeView: 'all' | 'patterns' = 'all';
  let granularity: number | null = null;
  let referralOpen = false;
  let ipSort: IpSort = 'risk';
  let tlCache: { events: unknown; size: number; value: Timeline } | null = null;

  const gotoEvents = (patch: Partial<ReturnType<Store['getState']>['filters']>): void => {
    const act = store.getState().dossierAction;
    // Mantém na tabela a mesma visão (BLOCK/ALLOW) escolhida no Dossiê.
    store.setState({ filters: { ...EMPTY_FILTERS, ...(act === 'ALL' ? {} : { action: act }), ...patch }, page: 0, tab: 'events' });
  };

  /* ---------- Visão filtrada por ação ---------- */
  let viewCache: { source: WafEvent[]; action: DossierAction; events: WafEvent[]; dossier: Dossier } | null = null;
  const view = (): { events: WafEvent[]; dossier: Dossier } => {
    const st = store.getState();
    const scoped = store.scopedEvents();
    if (st.dossierAction === 'ALL') return { events: scoped, dossier: store.dossier() };
    if (!viewCache || viewCache.source !== scoped || viewCache.action !== st.dossierAction) {
      const events = scoped.filter((e) => e.action === st.dossierAction);
      viewCache = { source: scoped, action: st.dossierAction, events, dossier: buildDossier(events, st.present) };
    }
    return { events: viewCache.events, dossier: viewCache.dossier };
  };

  /* ---------- Cabeçalho técnico do alvo ---------- */
  const banner = (d: Dossier, tz: ReturnType<Store['getState']>['tz']): HTMLElement => {
    const fact = (label: string, value: Node | string, title = ''): HTMLElement =>
      h('div', { class: 'fact', title }, h('span', { class: 'fact-label' }, label), h('div', { class: 'fact-value' }, value));

    const pct = (n: number): number => (d.total ? (n / d.total) * 100 : 0);
    const stack = h('div', { class: 'stack small', role: 'img', 'aria-label': 'Proporção por action' });
    for (const [cls, n] of [['allow', d.allow], ['block', d.block], ['count', d.count], ['other', d.other]] as const) {
      if (n === 0) continue;
      const seg = h('span', { class: `seg-${cls}` });
      seg.style.width = `${pct(n)}%`;
      stack.append(seg);
    }
    const ratio = h('div', null,
      stack,
      h('span', { class: 'ratio-text' },
        h('span', { class: 'act-allow' }, `ALLOW ${formatNumber(d.allow)} (${formatPercent(pct(d.allow))})`), ' · ',
        h('span', { class: 'act-block' }, `BLOCK ${formatNumber(d.block)} (${formatPercent(pct(d.block))})`),
        d.count > 0 && h('span', { class: 'act-count' }, ` · COUNT ${formatNumber(d.count)}`),
        d.other > 0 && ` · outras ${formatNumber(d.other)}`),
    );

    const av = d.available;
    const uas = d.userAgents.length
      ? h('div', { class: 'ua-list' },
          ...d.userAgents.slice(0, 3).map((u) => h('span', { class: 'ua', title: `${u.value} (${formatNumber(u.count)})` }, u.value)),
          d.userAgents.length > 3 && h('span', { class: 'muted' }, `+${d.userAgents.length - 3}`))
      : 'N/A';

    return h('div', { class: 'card target hero' },
      h('div', { class: 'target-head' },
        h('span', { class: 'sec-icon accent' }, icon('target', 18)),
        h('div', { class: 'target-id' },
          h('span', { class: 'eyebrow' }, d.targetIp ? 'IP Investigado' : 'Visão geral'),
          h('strong', { class: 'target-ip mono' },
            d.targetIp ?? (av.ip && d.distinctIps > 1 ? `Todos os IPs (${formatNumber(d.distinctIps)})` : 'Métricas gerais do CSV'))),
        d.countries.length > 0 && h('span', { class: 'country-badge mono' }, d.countries.join(' · ')),
      ),
      d.targetIp === null && av.ip && d.distinctIps > 1 && h('p', { class: 'hint' }, 'Visão agregada: os indicadores consideram os eventos de todos os IPs listados acima.'),
      h('div', { class: 'facts' },
        fact(av.count ? 'Total de requisições' : 'Total de eventos', formatNumber(d.total)),
        av.action && fact('ALLOW vs BLOCK', ratio),
        av.uri && fact('Rotas distintas', `${formatNumber(d.distinctRoutes)} (${formatPercent(d.dispersion)}${d.highDispersion ? ' • alta dispersão' : ''})`,
          'URIs únicas ÷ total de eventos. Acima de 60% em amostras com mais de 15 eventos indica alta dispersão'),
        av.timestamp && fact('Pico máximo', `${formatNumber(d.peakPerMin)} req/min`, 'Maior número de eventos em um minuto'),
        av.timestamp && fact('Média', `${d.avgPerMin.toLocaleString('pt-BR', { maximumFractionDigits: 1 })} req/min`, 'Total de eventos ÷ minutos da janela (mínimo de 1 min)'),
        av.timestamp && h('div', { class: 'fact fact-wide' },
          h('span', { class: 'fact-label' }, `Janela temporal (${tzLabel(tz)})`),
          h('div', { class: 'fact-value' }, d.minTs !== null && d.maxTs !== null
            ? h('span', { class: 'mono window-text' }, formatWindow(d.minTs, d.maxTs, tz)) : '—')),
        d.userAgents.length > 0 && fact('User-Agent(s)', uas),
      ),
      h('div', { class: 'chips', 'aria-label': 'Fatos observados' },
        ...d.facts.map((f) => {
          const cls = `chip chip-${f.level}`;
          const cat = f.category;
          if (!cat) return h('span', { class: cls, title: f.title ?? '' }, f.text);
          const b = h('button', { type: 'button', class: `${cls} chip-btn`, title: f.title ?? '' }, f.text);
          b.addEventListener('click', () => gotoEvents({ category: cat }));
          return b;
        })),
    );
  };

  /* ---------- Timeline ---------- */
  const currentTimeline = (d: Dossier, events: WafEvent[]): Timeline => {
    if (granularity === null) return d.timeline;
    if (!tlCache || tlCache.events !== events || tlCache.size !== granularity) {
      tlCache = { events, size: granularity, value: buildTimeline(events, d.minTs, d.maxTs, granularity) };
    }
    return tlCache.value;
  };

  const barPath = (x: number, top: number, bottom: number, w: number, round: boolean): string => {
    const hgt = bottom - top;
    const r = round ? Math.min(3.5, w / 2, hgt) : 0;
    if (r <= 0) return `M${x} ${top}H${x + w}V${bottom}H${x}Z`;
    return `M${x} ${bottom}V${top + r}Q${x} ${top} ${x + r} ${top}H${x + w - r}Q${x + w} ${top} ${x + w} ${top + r}V${bottom}Z`;
  };

  const timeline = (d: Dossier, events: WafEvent[], tz: ReturnType<Store['getState']>['tz']): HTMLElement | false => {
    if (!d.available.timestamp) return false;
    const t = currentTimeline(d, events);
    const span = (d.maxTs ?? 0) - (d.minTs ?? 0);

    const picker = h('div', { class: 'seg-group', role: 'group', 'aria-label': 'Granularidade dos intervalos' });
    for (const g of GRANULARITIES) {
      const tooMany = g.size !== null && Math.floor(span / g.size) + 1 > MAX_BUCKETS;
      const on = g.size === granularity;
      const b = h('button', {
        type: 'button', class: `seg ${on ? 'on' : ''}`.trim(), 'aria-pressed': String(on),
        title: tooMany ? 'Intervalo pequeno demais para esta janela' : `Intervalos de ${g.label === 'Auto' ? 'tamanho automático' : g.label}`,
      }, g.label);
      b.disabled = tooMany;
      b.addEventListener('click', () => { granularity = g.size; render(true); });
      picker.append(b);
    }
    const legend = h('span', { class: 'legend' },
      h('span', { class: 'legend-item' }, h('i', { class: 'dot dot-allow' }), 'ALLOW'),
      h('span', { class: 'legend-item' }, h('i', { class: 'dot dot-block' }), 'BLOCK'),
      h('span', { class: 'legend-item' }, h('i', { class: 'dot dot-count' }), 'COUNT'));
    const header = sectionHead('activity', 'Picos na timeline',
      `Intervalos de ${formatInterval(t.size)} · barras empilhadas por action`,
      h('div', { class: 'chart-tools' }, legend, picker));

    const wrap = h('div', { class: 'chart-wrap' });
    const tip = h('div', { class: 'chart-tip', role: 'status' });
    tip.hidden = true;
    if (t.buckets.length === 0) {
      return h('div', { class: 'card' }, header, h('p', { class: 'empty' }, 'Sem dados.'));
    }
    const ymax = niceMax(t.max);
    const pw = W - ML - MR, ph = H - MT - MB;
    const slot = pw / t.buckets.length;
    const bw = Math.max(1, Math.min(slot * 0.62, MAX_BAR));
    const y = (v: number): number => MT + ph - (v / ymax) * ph;
    const withDate = span > 86_400_000;
    const withSec = t.size < 60_000;

    const svg = s('svg', { viewBox: `0 0 ${W} ${H}`, class: 'chart', role: 'img',
      'aria-label': `Requisições por intervalo de ${formatInterval(t.size)}, empilhadas por action` });
    const grad = (id: string, top: string, bottom: string): SVGElement =>
      s('linearGradient', { id, x1: '0', y1: '0', x2: '0', y2: '1' },
        s('stop', { offset: '0', 'stop-color': top }), s('stop', { offset: '1', 'stop-color': bottom }));
    svg.append(s('defs', null,
      grad('g-allow', '#34d399', '#059669'), grad('g-block', '#fb7185', '#e11d48'),
      grad('g-count', '#fbbf24', '#d97706'), grad('g-other', '#94a3b8', '#64748b')));

    for (let i = 0; i <= 4; i++) {
      const v = (ymax / 4) * i;
      svg.append(
        s('line', { x1: String(ML), x2: String(W - MR), y1: String(y(v)), y2: String(y(v)), class: i === 0 ? 'grid base' : 'grid' }),
        s('text', { x: String(ML - 8), y: String(y(v) + 4), class: 'axis', 'text-anchor': 'end' }, formatNumber(Math.round(v))),
      );
    }
    const ticks = Math.min(6, t.buckets.length);
    for (let i = 0; i < ticks; i++) {
      const idx = ticks === 1 ? 0 : Math.round((i * (t.buckets.length - 1)) / (ticks - 1));
      const b = t.buckets[idx];
      if (!b) continue;
      svg.append(s('text', { x: String(ML + idx * slot + slot / 2), y: String(H - 8), class: 'axis',
        'text-anchor': i === 0 ? 'start' : i === ticks - 1 ? 'end' : 'middle' }, formatAxisTime(b.start, tz, withDate, withSec)));
    }

    const showTip = (i: number, ev: MouseEvent | FocusEvent): void => {
      const b = t.buckets[i];
      if (!b) return;
      replaceChildren(tip,
        h('strong', null, `${formatAxisTime(b.start, tz, true, true)} – ${formatAxisTime(b.start + t.size - 1, tz, false, true)} (${tzLabel(tz)})`),
        h('div', null, `Total: ${formatNumber(b.total)}`),
        h('div', { class: 'act-allow' }, `ALLOW: ${formatNumber(b.allow)}`),
        h('div', { class: 'act-block' }, `BLOCK: ${formatNumber(b.block)}`),
        h('div', { class: 'act-count' }, `COUNT: ${formatNumber(b.count)}`),
        b.other > 0 && h('div', { class: 'act-other' }, `Outras: ${formatNumber(b.other)}`),
        h('em', null, 'Clique para filtrar a tabela'),
      );
      tip.hidden = false;
      const r = wrap.getBoundingClientRect();
      const x = ev instanceof MouseEvent ? ev.clientX - r.left : ((ML + i * slot) / W) * r.width;
      const yy = ev instanceof MouseEvent ? ev.clientY - r.top : 20;
      tip.style.left = `${Math.min(Math.max(x + 12, 0), Math.max(r.width - 190, 0))}px`;
      tip.style.top = `${Math.max(yy - 10, 0)}px`;
    };

    let peak: { cx: number; top: number; total: number } | null = null;
    t.buckets.forEach((b, i) => {
      const x = ML + i * slot + (slot - bw) / 2;
      const g = s('g', { class: 'bucket' });
      const parts = ([['allow', b.allow], ['block', b.block], ['count', b.count], ['other', b.other]] as const).filter(([, v]) => v > 0);
      let acc = 0;
      parts.forEach(([key, v], idx) => {
        const top = y(acc + v);
        g.append(s('path', { d: barPath(x, top, y(acc), bw, idx === parts.length - 1), class: `bar bar-${key}` }));
        acc += v;
      });
      if (i === t.peakIndex) peak = { cx: x + bw / 2, top: y(b.total), total: b.total };

      const hit = s('rect', { x: String(ML + i * slot), y: String(MT), width: String(slot), height: String(ph), class: 'hit',
        tabindex: b.total ? '0' : '-1', role: 'button',
        'aria-label': `${formatAxisTime(b.start, tz, true, true)}: ${b.total} requisições. Filtrar tabela` });
      hit.addEventListener('mousemove', (ev) => showTip(i, ev));
      hit.addEventListener('focus', (ev) => showTip(i, ev));
      hit.addEventListener('mouseleave', () => { tip.hidden = true; });
      hit.addEventListener('blur', () => { tip.hidden = true; });
      const go = (): void => gotoEvents({ from: b.start, to: b.start + t.size - 1 });
      hit.addEventListener('click', go);
      hit.addEventListener('keydown', (ev) => { if ((ev as KeyboardEvent).key === 'Enter') go(); });
      g.append(hit);
      svg.append(g);
    });

    // Marcador de pico: pill centralizada acima da barra mais alta, sem invadir o eixo Y.
    const pk = peak as { cx: number; top: number; total: number } | null;
    if (pk) {
      const label = `pico ${formatNumber(pk.total)}`;
      const pw2 = label.length * 6.4 + 16, ph2 = 18;
      const cx = Math.min(Math.max(pk.cx, ML + pw2 / 2 + 2), W - MR - pw2 / 2);
      const py = Math.max(pk.top - ph2 - 6, 2);
      svg.append(
        s('g', { class: 'peak-pill', 'pointer-events': 'none' },
          s('rect', { x: String(cx - pw2 / 2), y: String(py), width: String(pw2), height: String(ph2), rx: '9' }),
          s('text', { x: String(cx), y: String(py + 12.5), 'text-anchor': 'middle' }, label)),
      );
    }

    wrap.append(svg, tip);
    return h('div', { class: 'card' }, header, wrap);
  };

  /* ---------- Regras WAF & Métodos HTTP ---------- */
  const miniRank = (title: string, items: RankItem[], total: number, onPick: (v: string) => void, empty: string, note?: (v: string) => Node | null): HTMLElement => {
    const max = items[0]?.count ?? 1;
    const list = h('ul', { class: 'mini-rank' });
    for (const it of items) {
      const bar = h('span', { class: 'mini-bar' });
      bar.style.width = `${(it.count / max) * 100}%`;
      const blockedBar = h('span', { class: 'mini-bar-block' });
      blockedBar.style.width = `${it.count ? (it.blocked / it.count) * 100 : 0}%`;
      bar.append(blockedBar);
      const b = h('button', { type: 'button', class: 'mini-item', title: `${it.value}\n${formatNumber(it.count)} evento(s), ${formatNumber(it.blocked)} bloqueio(s)\nClique para filtrar a tabela` },
        h('span', { class: 'mini-head' },
          h('span', { class: 'mini-name mono' }, it.value, note?.(it.value)),
          h('span', { class: 'mini-count' }, `${formatNumber(it.count)} · ${formatPercent(total ? (it.count / total) * 100 : 0)}`)),
        h('span', { class: 'mini-track' }, bar),
      );
      b.addEventListener('click', () => onPick(it.value));
      list.append(h('li', null, b));
    }
    return h('div', { class: 'mini-col' }, h('h4', null, title), items.length ? list : h('p', { class: 'empty' }, empty));
  };

  /** Exemplos de local + dado casado, para separar falso positivo (ex.: parênteses em busca) de payload real. */
  const matchExamples = (d: Dossier): HTMLElement | false => {
    if (d.matches.length === 0) return false;
    const list = h('ul', { class: 'match-list' });
    for (const m of d.matches) {
      const data = m.data.length > 140 ? `${m.data.slice(0, 140)}…` : m.data;
      list.append(h('li', { class: 'match-item', title: `${m.rule}\nLocal: ${m.location || '—'}\nMatch: ${m.data}` },
        h('span', { class: 'match-head' },
          h('span', { class: 'match-rule mono' }, shortRule(m.rule)),
          h('span', { class: 'mini-count' }, `${formatNumber(m.count)}×${m.blocked ? ` · ${formatNumber(m.blocked)} bloq.` : ''}`)),
        h('span', { class: 'match-body mono' }, h('span', { class: 'match-loc' }, m.location || '—'), ' ', data)));
    }
    return h('div', { class: 'mini-col' }, h('h4', null, 'Exemplos de match (local + dado)'), list);
  };

  const rulesAndMethods = (d: Dossier): HTMLElement =>
    h('div', { class: 'card bento-card' },
      sectionHead('list', 'Regras WAF & métodos HTTP', 'Distribuição por terminatingruleid e método'),
      h('div', { class: 'mini-grid scroll' },
        miniRank('Regras (grupo > sub-regra)', d.topRules, d.total, (v) => gotoEvents({ ruleId: v === '(sem regra)' ? '' : v }), 'Sem dados.'),
        matchExamples(d),
        miniRank('Métodos HTTP', d.methods, d.total, (v) => gotoEvents({ method: v }), 'Método indisponível (N/A) neste formato.',
          (v) => (isCorsPreflight(v) ? h('span', { class: 'tag info-tag', title: 'Verificação prévia de CORS feita pelo navegador. Não é método incomum.' }, 'CORS Preflight') : null)),
      ),
      h('p', { class: 'hint' }, 'A parte em rosa de cada barra indica a proporção de BLOCK.'),
    );

  /* ---------- Endpoints acessados ---------- */
  const endpoints = (d: Dossier): HTMLElement => {
    const withPattern = d.routes.filter((r) => r.severity !== 'normal');
    const items = routeView === 'patterns' ? withPattern : d.routes;
    const shown = items.slice(0, ROUTES_LIMIT);
    const max = d.routes[0]?.hits ?? 1;

    const viewBtn = (id: 'all' | 'patterns', label: string): HTMLButtonElement => {
      const b = h('button', { type: 'button', class: `seg ${routeView === id ? 'on' : ''}`.trim(), 'aria-pressed': String(routeView === id) }, label);
      b.addEventListener('click', () => { routeView = id; render(true); });
      return b;
    };
    const list = h('ul', { class: 'routes scroll' });
    for (const r of shown) list.append(h('li', null, routeButton(r, max)));

    return h('div', { class: 'card bento-card' },
      sectionHead('globe', 'Endpoints acessados & padrões observados',
        'Clique em um endpoint para filtrar a Timeline & Eventos',
        h('div', { class: 'seg-group', role: 'group', 'aria-label': 'Filtro da lista de endpoints' },
          viewBtn('all', `Todos (${formatNumber(d.routes.length)})`),
          viewBtn('patterns', `Com padrões (${formatNumber(withPattern.length)})`))),
      items.length ? list : h('p', { class: 'empty' }, 'Nenhum endpoint nesta visão.'),
      h('p', { class: 'hint' }, `${items.length > ROUTES_LIMIT ? `Mostrando os ${ROUTES_LIMIT} mais acessados. ` : ''}${d.staticOmitted > 0 ? `${formatNumber(d.staticOmitted)} requisição(ões) a assets estáticos não entram na lista.` : ''}`),
    );
  };

  const routeButton = (r: Route, max: number): HTMLElement => {
    const { ellipsis, lead, tail } = splitRoute(r.uri);
    const bar = h('span', { class: 'route-bar' });
    bar.style.width = `${(r.hits / max) * 100}%`;
    const first = r.categories[0];
    const extra = r.categories.length - 1;
    const strong = r.categories.some(isStrong);
    const tip = [
      r.uri,
      `${formatNumber(r.hits)} hit(s), ${formatNumber(r.blocked)} bloqueio(s)`,
      r.categories.length ? `Categorias: ${r.categories.map((c) => CATEGORY_LABEL[c]).join(', ')}` : '',
      r.indicators.length ? `Indicadores: ${r.indicators.slice(0, 6).join(', ')}` : '',
      r.args.length ? `Args: ${r.args.join(' | ')}` : '',
      'Clique para ver na Timeline & Eventos',
    ].filter(Boolean).join('\n');
    const b = h('button', { type: 'button', class: 'route', title: tip },
      h('span', { class: 'route-main' },
        h('span', { class: 'route-text mono' },
          ellipsis && h('span', { class: 'route-prefix' }, ellipsis),
          lead && h('span', { class: 'route-lead' }, lead),
          h('span', { class: 'route-tail' }, tail)),
        first && h('span', { class: `tag recon-tag ${strong ? 'crit' : ''}`.trim() }, `${CATEGORY_LABEL[first]}${extra > 0 ? ` +${extra}` : ''}`),
        h('span', { class: 'hits' }, formatNumber(r.hits))),
      h('span', { class: 'route-track' }, bar),
    );
    b.addEventListener('click', () => gotoEvents({ uri: r.uri }));
    return b;
  };

  /** Aviso discreto sobre colunas ausentes e o que deixou de ser exibido. */
  const missingNote = (d: Dossier): HTMLElement | false => {
    const a = d.available;
    const notes: string[] = [];
    if (!a.timestamp) notes.push('sem data/hora: gráfico de picos por horário oculto');
    if (!a.uri) notes.push('sem URI: ranking de rotas e regras de padrão desativados');
    if (!a.action) notes.push('sem action nem status: métrica e filtro de Block/Allow ocultos');
    if (!a.ip) notes.push('sem IP: visão por IP oculta');
    const list = notes.filter(Boolean);
    if (!list.length) return false;
    return h('p', { class: 'hint missing-note' }, `Colunas ausentes no CSV (${list.join('; ')}).`);
  };

  /* ---------- Filtro rápido por ação ---------- */
  const actionBar = (d: Dossier, current: DossierAction): HTMLElement => {
    const opt = (id: DossierAction, label: string, n: number): HTMLButtonElement => {
      const b = h('button', { type: 'button', class: `seg ${current === id ? 'on' : ''}`.trim(), 'aria-pressed': String(current === id) },
        `${label} (${formatNumber(n)})`);
      b.addEventListener('click', () => store.setState({ dossierAction: id }));
      return b;
    };
    return h('div', { class: 'action-bar' },
      h('span', { class: 'eyebrow' }, 'Visão dos gráficos, regras e endpoints'),
      h('div', { class: 'seg-group', role: 'group', 'aria-label': 'Filtro rápido por ação' },
        opt('ALL', 'Todos os eventos', d.total), opt('BLOCK', 'Apenas BLOCK', d.block), opt('ALLOW', 'Apenas ALLOW', d.allow)));
  };

  /* ---------- Diagnóstico & ação sugerida ---------- */
  const diagnosis = (d: Dossier, tz: ReturnType<Store['getState']>['tz']): HTMLElement => {
    const risk = assessRisk(d);
    const text = buildReferral(d, risk, tz);
    const btn = h('button', { type: 'button', class: 'btn copy-btn' }, icon('copy', 14), 'Copiar Encaminhamento');
    btn.addEventListener('click', () => {
      void copyText(text).then((ok) => {
        btn.classList.toggle('copied', ok);
        btn.replaceChildren(icon(ok ? 'check' : 'copy', 14), ok ? 'Copiado ✓' : 'Falha ao copiar');
        window.setTimeout(() => { btn.classList.remove('copied'); btn.replaceChildren(icon('copy', 14), 'Copiar Encaminhamento'); }, 2000);
      });
    });
    // O painel e o botão de cópia usam a mesma string `text`.
    const panel = h('pre', { class: 'referral-text mono', id: 'referral-text' }, text);
    const toggle = h('button', { type: 'button', class: 'btn', 'aria-controls': 'referral-text' });
    const syncToggle = (): void => {
      panel.hidden = !referralOpen;
      toggle.setAttribute('aria-expanded', String(referralOpen));
      toggle.replaceChildren(icon(referralOpen ? 'collapse' : 'expand', 14), referralOpen ? 'Ocultar texto' : 'Ver texto completo');
    };
    toggle.addEventListener('click', () => { referralOpen = !referralOpen; syncToggle(); });
    syncToggle();
    return h('div', { class: `card diagnosis risk-${risk.level}` },
      sectionHead('shield', 'Diagnóstico & Ação Sugerida', 'Classificação por pontuação sobre todos os eventos carregados', h('div', { class: 'chart-tools' }, toggle, btn)),
      h('div', { class: 'risk-body' },
        h('span', { class: `risk-badge risk-${risk.level}`, title: `Pontuação ${risk.score}` }, h('i', { class: 'pill-dot' }), risk.label),
        h('p', { class: 'risk-text' }, risk.rationale)),
      h('p', { class: 'risk-action' }, h('strong', null, 'Ação sugerida: '), risk.recommendation),
      panel,
    );
  };

  /* ---------- Ticket ---------- */
  const ticket = (d: Dossier, tz: ReturnType<Store['getState']>['tz']): HTMLElement => {
    const text = buildTicketText(d, tz);
    const btn = h('button', { type: 'button', class: 'btn copy-btn' });
    const setBtn = (state: 'idle' | 'ok' | 'fail'): void => {
      btn.classList.toggle('copied', state === 'ok');
      btn.replaceChildren(
        icon(state === 'ok' ? 'check' : 'copy', 14),
        state === 'ok' ? 'Copiado ✓' : state === 'fail' ? 'Falha ao copiar' : 'Copiar resumo',
      );
    };
    setBtn('idle');
    btn.addEventListener('click', () => {
      void copyText(text).then((ok) => {
        setBtn(ok ? 'ok' : 'fail');
        window.setTimeout(() => setBtn('idle'), 2000);
      });
    });
    return h('div', { class: 'card' },
      sectionHead('terminal', 'Resumo para triagem / ticket', 'Texto técnico gerado a partir dos dados carregados', btn),
      h('div', { class: 'terminal' },
        h('div', { class: 'term-bar' },
          h('i', { class: 'term-dot' }), h('i', { class: 'term-dot' }), h('i', { class: 'term-dot' }),
          h('span', { class: 'term-title mono' }, 'resumo-triagem.txt')),
        h('pre', { class: 'term-body mono' }, text)),
    );
  };

  let last: unknown[] = [];
  const render = (force = false): void => {
    const st = store.getState();
    const key = [st.events, st.tz, st.analyzed, st.summaries, st.dossierAction, st.selectedIp];
    if (!force && key.every((v, i) => v === last[i])) return;
    last = key;
    box.hidden = !st.analyzed || store.isSummaryMode() || st.events.length === 0;
    if (box.hidden) return;
    const d = store.dossier();
    const v = view();
    const ipPanel = buildIpPanel(store, ipSort, (m) => { ipSort = m; render(true); });
    replaceChildren(box, ipPanel, d.available.action && actionBar(d, st.dossierAction), missingNote(d), banner(d, st.tz), diagnosis(d, st.tz),
      timeline(v.dossier, v.events, st.tz),
      h('div', { class: 'bento' }, rulesAndMethods(v.dossier), d.available.uri && endpoints(v.dossier)), ticket(d, st.tz));
  };
  store.subscribe(() => render());
  render();
}
