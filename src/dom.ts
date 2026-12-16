export type Child = string | number | Node | null | undefined | false;

/** Cria elementos. Filhos string/number viram nós de texto (nunca HTML). */
export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> | null = null,
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  append(el, children);
  return el;
}

export function append(el: Element, children: Child[]): void {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    el.append(typeof c === 'object' ? c : document.createTextNode(String(c)));
  }
}

export function replaceChildren(el: Element, ...children: Child[]): void {
  el.replaceChildren();
  append(el, children);
}

const SVG_NS = 'http://www.w3.org/2000/svg';

/** Cria elementos SVG. Filhos string viram nós de texto. */
export function s(tag: string, attrs: Record<string, string> | null = null, ...children: Child[]): SVGElement {
  const el = document.createElementNS(SVG_NS, tag);
  if (attrs) for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  append(el, children);
  return el;
}

/* ---------- Ícones minimalistas (traço, 24x24) ---------- */

export type IconName = 'upload' | 'activity' | 'list' | 'globe' | 'terminal' | 'table' | 'filter' | 'target' | 'shield' | 'copy' | 'check' | 'users' | 'expand' | 'collapse';

const ICONS: Record<IconName, Array<[string, Record<string, string>]>> = {
  upload: [['path', { d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12' }]],
  activity: [['path', { d: 'M22 12h-4l-3 9L9 3l-3 9H2' }]],
  list: [['path', { d: 'M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01' }]],
  globe: [['circle', { cx: '12', cy: '12', r: '10' }], ['path', { d: 'M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z' }]],
  terminal: [['path', { d: 'M4 17l6-6-6-6M12 19h8' }]],
  table: [['rect', { x: '3', y: '3', width: '18', height: '18', rx: '2' }], ['path', { d: 'M3 9h18M3 15h18M9 3v18' }]],
  filter: [['path', { d: 'M22 3H2l8 9.46V19l4 2v-8.54L22 3z' }]],
  target: [['circle', { cx: '12', cy: '12', r: '10' }], ['circle', { cx: '12', cy: '12', r: '6' }], ['circle', { cx: '12', cy: '12', r: '2' }]],
  shield: [['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }]],
  copy: [['rect', { x: '9', y: '9', width: '13', height: '13', rx: '2' }], ['path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }]],
  check: [['path', { d: 'M20 6L9 17l-5-5' }]],
  expand: [['path', { d: 'M6 9l6 6 6-6' }]],
  collapse: [['path', { d: 'M18 15l-6-6-6 6' }]],
  users: [['path', { d: 'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2' }], ['circle', { cx: '9', cy: '7', r: '4' }]],
};

export function icon(name: IconName, size = 16): SVGElement {
  const svg = s('svg', {
    viewBox: '0 0 24 24', width: String(size), height: String(size), fill: 'none', stroke: 'currentColor',
    'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', class: 'icon', 'aria-hidden': 'true',
  });
  for (const [tag, attrs] of ICONS[name]) svg.append(s(tag, attrs));
  return svg;
}

/** Cabeçalho de seção: ícone, título, subtítulo discreto e controles opcionais à direita. */
export function sectionHead(
  iconName: IconName, title: string, subtitle = '', extra?: Node, headingId?: string, level: 'h2' | 'h3' = 'h3',
): HTMLElement {
  const heading = h(level, headingId ? { id: headingId } : null, title);
  return h('div', { class: 'sec-head' },
    h('span', { class: 'sec-icon' }, icon(iconName, 16)),
    h('div', { class: 'sec-titles' }, heading, subtitle && h('span', { class: 'sec-sub' }, subtitle)),
    extra && h('div', { class: 'sec-extra' }, extra),
  );
}
