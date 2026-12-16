import type { Finding, PatternCategory, WafEvent } from './types.ts';

const STATIC_EXT = new Set(['css', 'js', 'png', 'jpg', 'svg', 'ico', 'woff', 'woff2', 'map']);

export function pathOf(uri: string): string {
  const i = uri.search(/[?#]/);
  return i >= 0 ? uri.slice(0, i) : uri;
}

function segmentsOf(uri: string): string[] {
  return pathOf(uri).split('/').filter(Boolean);
}

export function isStaticAsset(uri: string): boolean {
  const last = segmentsOf(uri).pop();
  if (!last) return false;
  const dot = last.lastIndexOf('.');
  return dot > 0 && STATIC_EXT.has(last.slice(dot + 1).toLowerCase());
}

/** Primeiro segmento da URI (ex.: /renajud-service). */
export function serviceOf(uri: string): string {
  if (!uri || uri === 'N/A') return '(sem URI)';
  const segs = segmentsOf(uri);
  const first = segs[0];
  if (!first || (segs.length === 1 && first.includes('.'))) return '(raiz)';
  return `/${first}`;
}

export type Severity = 'critical' | 'recon' | 'normal';

export const CATEGORY_ORDER: PatternCategory[] = [
  'traversal', 'encoding', 'injection', 'ssrf', 'exposure', 'exploit', 'bruteforce', 'idor', 'method', 'doubleslash',
];

export const CATEGORY_LABEL: Record<PatternCategory, string> = {
  traversal: 'Path Traversal / LFI',
  encoding: 'URL Encoding / Ofuscação',
  injection: 'SQLi / Injection',
  ssrf: 'SSRF / Metadata',
  exposure: 'Exposição / Config',
  exploit: 'Exploit / Sonda',
  doubleslash: 'Barra dupla //',
  bruteforce: 'Auth / Brute Force',
  idor: 'IDOR / Scraping',
  method: 'Método Incomum',
};

/** Categorias de maior sensibilidade recebem destaque levemente mais forte (vermelho discreto). */
const STRONG: ReadonlySet<PatternCategory> = new Set<PatternCategory>(['traversal', 'injection', 'ssrf', 'exploit']);
export const isStrong = (c: PatternCategory): boolean => STRONG.has(c);

export function severityOf(cats: readonly PatternCategory[]): Severity {
  if (cats.length === 0) return 'normal';
  return cats.some((c) => STRONG.has(c)) ? 'critical' : 'recon';
}

export const UNUSUAL_METHODS = new Set(['TRACE', 'TRACK', 'PROPFIND', 'CONNECT']);

/** OPTIONS é tráfego legítimo de CORS: não é método incomum, só uma nota informativa. */
export const isCorsPreflight = (method: string): boolean => method.toUpperCase() === 'OPTIONS';

const isRealValue = (v: string): boolean => v !== '' && v !== 'N/A';

function safeDecode(v: string): string {
  let out = v;
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(out);
      if (next === out) break;
      out = next;
    } catch {
      break;
    }
  }
  return out;
}

const firstHit = (hay: string, needles: readonly string[]): string | null => {
  for (const n of needles) if (hay.includes(n)) return n;
  return null;
};

/** Detecta padrões técnicos por requisição, inspecionando uri + args (bruto e decodificado). */
export function analyzeRequest(uri: string, args: string, method: string): Finding[] {
  const out: Finding[] = [];
  const add = (category: PatternCategory, indicator: string): void => {
    if (!out.some((f) => f.category === category && f.indicator === indicator)) out.push({ category, indicator });
  };
  const u = isRealValue(uri) ? uri : '';
  const a = isRealValue(args) ? args : '';
  const rawFull = a ? `${u}?${a}` : u;
  const raw = rawFull.toLowerCase();
  const dec = safeDecode(rawFull).replace(/\+/g, ' ').toLowerCase();
  const both = [raw, dec];

  // Path Traversal / LFI
  for (const hay of both) {
    const hit = firstHit(hay, ['../', '..\\', '%2e%2e', '/etc/passwd', 'win.ini', '/proc/self']);
    if (hit) { add('traversal', hit); break; }
  }
  // URL Encoding / Ofuscação
  const seq = (raw.match(/%[0-9a-f]{2}/g) ?? []).length;
  if (raw.includes('%25')) add('encoding', 'duplo encoding (%25)');
  else if (seq >= 2) add('encoding', `${seq} sequências %XX`);
  // SQLi / Injection
  for (const hay of both) {
    const hit = firstHit(hay, ['union select', "' or ", '1=1', '<script', '${jndi:', 'eval(', 'base64_']);
    if (hit) { add('injection', hit.trim()); break; }
  }
  // SSRF / Metadata
  for (const hay of both) {
    const hit = firstHit(hay, ['169.254.169.254', '127.0.0.1', 'localhost', 'file://', 'gopher://']);
    if (hit) { add('ssrf', hit); break; }
    const m = /(?:^|[?&])(url|redirect|next|dest)=https?/.exec(hay);
    if (m) { add('ssrf', `${m[1]}=http`); break; }
  }
  // Exposição / Config e Exploit / Sonda (por segmento do caminho)
  const path = safeDecode(pathOf(u)).toLowerCase();
  const segs = path.split('/').filter(Boolean);
  const last = segs[segs.length - 1] ?? '';
  if (segs.includes('env')) add('exposure', '/env');
  if (segs.includes('.env')) add('exposure', '.env');
  if (segs.some((s) => s.startsWith('.git'))) add('exposure', '.git');
  if (last.endsWith('.sql')) add('exposure', '.sql');
  if (last.endsWith('.bak')) add('exposure', '.bak');
  if (segs.includes('actuator')) add('exposure', '/actuator');
  if (segs.some((s) => s.startsWith('swagger'))) add('exposure', '/swagger');
  if (segs.includes('api-docs')) add('exposure', '/api-docs');
  if (segs.some((s) => s.includes('boaform'))) add('exploit', '/boaform');
  if (path.includes('formsyscmd')) add('exploit', 'formSysCmd');
  if (path.includes('formsaveconfig')) add('exploit', 'formSaveConfig');
  if (segs.includes('wp-admin')) add('exploit', 'wp-admin');
  if (path.includes('phpmyadmin')) add('exploit', 'phpmyadmin');
  if (path.includes('xmlrpc.php')) add('exploit', 'xmlrpc.php');
  // Barra dupla no caminho
  if (pathOf(u).includes('//')) add('doubleslash', '//');
  // Método incomum
  const m = method.toUpperCase();
  if (UNUSUAL_METHODS.has(m)) add('method', m);
  return out;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AUTH_ROUTE = /\/(login|auth|token|signin|session|password)/i;
export const BRUTE_MIN = 5;
export const IDOR_MIN = 5;

/** Troca segmentos numéricos ou UUID por {id}. Devolve null se não houver identificador. */
export function idTemplate(uri: string): { template: string; ids: string } | null {
  const segs = pathOf(uri).split('/');
  const ids: string[] = [];
  const t = segs.map((s) => {
    if (/^\d+$/.test(s) || UUID.test(s)) { ids.push(s); return '{id}'; }
    return s;
  });
  return ids.length ? { template: t.join('/'), ids: ids.join('/') } : null;
}

/** Padrões comportamentais, que dependem da amostra inteira. Atualiza os eventos no lugar. */
export function applyBehaviors(events: WafEvent[]): void {
  const post = new Map<string, WafEvent[]>();
  const idor = new Map<string, { ids: Set<string>; events: WafEvent[] }>();
  for (const e of events) {
    const path = pathOf(e.uri);
    if (e.httpMethod.toUpperCase() === 'POST' && AUTH_ROUTE.test(path)) {
      const list = post.get(path) ?? [];
      list.push(e);
      post.set(path, list);
    }
    if (!e.isStatic && isRealValue(e.uri)) {
      const t = idTemplate(e.uri);
      if (t) {
        const g = idor.get(t.template) ?? { ids: new Set<string>(), events: [] };
        g.ids.add(t.ids);
        g.events.push(e);
        idor.set(t.template, g);
      }
    }
  }
  const mark = (list: WafEvent[], finding: Finding): void => {
    for (const e of list) {
      e.findings.push(finding);
      if (!e.patterns.includes(finding.category)) e.patterns.push(finding.category);
      e.severity = severityOf(e.patterns);
    }
  };
  for (const [path, list] of post) {
    if (list.length >= BRUTE_MIN) mark(list, { category: 'bruteforce', indicator: `POST ×${list.length} em ${path}` });
  }
  for (const [template, g] of idor) {
    if (g.ids.size >= IDOR_MIN) mark(g.events, { category: 'idor', indicator: `${template} (${g.ids.size} IDs distintos)` });
  }
}
