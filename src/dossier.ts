import { CATEGORY_LABEL, CATEGORY_ORDER, isStrong, severityOf } from './classify.ts';
import { formatDate, formatDuration, formatNumber, formatPercent, tzLabel } from './format.ts';
import type { PatternCategory, RankItem, TimeZoneMode, WafEvent } from './types.ts';

/* Fatos exibidos como tags (observações objetivas, sem classificação de risco). */
const PEAK_TAG_MIN = 10; // req/min
const RULE_TAGS = 3;
const TOOL_UA = /sqlmap|nikto|nuclei|ffuf|gobuster|dirbuster|curl|python-requests|go-http-client|wget|zgrab|masscan/i;
const DISPERSION_HIGH_PCT = 60;
const DISPERSION_MIN_EVENTS = 15;
const UA_ROTATION_MIN = 3;
export const MATCH_SAMPLES = 8;

export interface Fact {
  text: string;
  level: 'neutral' | 'amber';
  /** Quando presente, o chip filtra a aba 2 por esta categoria. */
  category?: PatternCategory;
  title?: string;
}

export interface CategoryStat {
  category: PatternCategory;
  label: string;
  count: number;
  indicators: string[];
}

export interface Bucket {
  start: number;
  allow: number;
  block: number;
  count: number;
  other: number;
  total: number;
}

export interface Timeline {
  size: number;
  buckets: Bucket[];
  max: number;
  peakIndex: number;
}

export interface MatchSample {
  /** Regra no formato `Grupo > Sub-regra`. */
  rule: string;
  location: string;
  data: string;
  count: number;
  blocked: number;
}

export interface Route {
  uri: string;
  hits: number;
  blocked: number;
  severity: 'critical' | 'recon' | 'normal';
  categories: PatternCategory[];
  indicators: string[];
  args: string[];
}

export interface Dossier {
  targetIp: string;
  distinctIps: number;
  total: number;
  allow: number;
  block: number;
  count: number;
  other: number;
  blockRate: number;
  minTs: number | null;
  maxTs: number | null;
  countries: string[];
  userAgents: RankItem[];
  avgPerMin: number;
  peakPerMin: number;
  facts: Fact[];
  categories: CategoryStat[];
  distinctRoutes: number;
  dispersion: number;
  highDispersion: boolean;
  uaTools: string[];
  uaAbsent: number;
  distinctUas: number;
  topRules: RankItem[];
  methods: RankItem[];
  matches: MatchSample[];
  routes: Route[];
  patternHits: number;
  staticOmitted: number;
  timeline: Timeline;
}

const NICE_SIZES = [
  1e3, 5e3, 10e3, 30e3, 60e3, 5 * 60e3, 10 * 60e3, 15 * 60e3, 30 * 60e3,
  3600e3, 3 * 3600e3, 6 * 3600e3, 12 * 3600e3, 86400e3,
];
const TARGET_BUCKETS = 60;

export function buildTimeline(
  events: readonly WafEvent[],
  minTs: number | null,
  maxTs: number | null,
  forcedSize?: number,
): Timeline {
  if (minTs === null || maxTs === null || events.length === 0) {
    return { size: 60_000, buckets: [], max: 0, peakIndex: -1 };
  }
  const span = Math.max(maxTs - minTs, 1);
  const size = forcedSize ?? NICE_SIZES.find((s) => s >= span / TARGET_BUCKETS) ?? 86400e3;
  const first = Math.floor(minTs / size) * size;
  const n = Math.floor((maxTs - first) / size) + 1;
  const buckets: Bucket[] = Array.from({ length: n }, (_, i) => ({
    start: first + i * size, allow: 0, block: 0, count: 0, other: 0, total: 0,
  }));
  for (const e of events) {
    const b = buckets[Math.floor((e.timestamp - first) / size)];
    if (!b) continue;
    b.total++;
    if (e.action === 'ALLOW') b.allow++;
    else if (e.action === 'BLOCK') b.block++;
    else if (e.action === 'COUNT') b.count++;
    else b.other++;
  }
  let max = 0, peakIndex = -1;
  buckets.forEach((b, i) => { if (b.total > max) { max = b.total; peakIndex = i; } });
  return { size, buckets, max, peakIndex };
}

function rankOf(map: Map<string, RankItem>, n: number): RankItem[] {
  return [...map.values()].sort((a, b) => b.count - a.count || a.value.localeCompare(b.value)).slice(0, n);
}

const isReal = (v: string): boolean => v !== '' && v !== 'N/A';

/** Remove o prefixo gerenciado: AWS-AWSManagedRulesUnixRuleSet vira UnixRuleSet. */
export function shortRule(rule: string): string {
  const t = rule.replace(/^(AWS-)?(AWSManagedRules)?/, '');
  return t || rule;
}

const plural = (n: number, one: string, many: string): string => `${formatNumber(n)} ${n === 1 ? one : many}`;

/** Dados do alvo. O conjunto de eventos é tratado como a consulta de um único IP alvo. */
export function buildDossier(events: readonly WafEvent[]): Dossier {
  const ipCounts = new Map<string, number>();
  for (const e of events) if (isReal(e.clientIp)) ipCounts.set(e.clientIp, (ipCounts.get(e.clientIp) ?? 0) + 1);
  const ranked = [...ipCounts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  const targetIp = ranked[0]?.[0] ?? 'N/A';

  let allow = 0, block = 0, count = 0, other = 0;
  let minTs: number | null = null, maxTs: number | null = null;
  let patternHits = 0, staticOmitted = 0;
  const scanners = new Set<string>();
  const catStats = new Map<PatternCategory, { count: number; indicators: Set<string> }>();
  const allRoutes = new Set<string>();
  let uaAbsent = 0;
  const countries = new Map<string, RankItem>();
  const uas = new Map<string, RankItem>();
  const rules = new Map<string, RankItem>();
  const methods = new Map<string, RankItem>();
  const routes = new Map<string, Route>();
  const perMinute = new Map<number, number>();
  const matchMap = new Map<string, MatchSample>();

  const bump = (m: Map<string, RankItem>, key: string, blocked: boolean): void => {
    const it = m.get(key) ?? { value: key, count: 0, blocked: 0 };
    it.count++;
    if (blocked) it.blocked++;
    m.set(key, it);
  };

  for (const e of events) {
    const isBlock = e.action === 'BLOCK';
    if (isBlock) block++;
    else if (e.action === 'ALLOW') allow++;
    else if (e.action === 'COUNT') count++;
    else other++;
    if (minTs === null || e.timestamp < minTs) minTs = e.timestamp;
    if (maxTs === null || e.timestamp > maxTs) maxTs = e.timestamp;

    if (isReal(e.country)) bump(countries, e.country, isBlock);
    if (isReal(e.userAgent)) {
      bump(uas, e.userAgent, isBlock);
      const m = TOOL_UA.exec(e.userAgent);
      if (m) scanners.add(m[0].toLowerCase());
    } else uaAbsent++;
    if (isReal(e.uri)) allRoutes.add(e.uri);
    bump(rules, e.ruleLabel || '(sem regra)', isBlock);
    if (e.matchedData) {
      const mk = `${e.ruleLabel}\u0000${e.matchLocation}\u0000${e.matchedData}`;
      const ms = matchMap.get(mk) ?? { rule: e.ruleLabel, location: e.matchLocation, data: e.matchedData, count: 0, blocked: 0 };
      ms.count++;
      if (isBlock) ms.blocked++;
      matchMap.set(mk, ms);
    }
    if (isReal(e.httpMethod)) bump(methods, e.httpMethod.toUpperCase(), isBlock);
    const minute = Math.floor(e.timestamp / 60_000);
    perMinute.set(minute, (perMinute.get(minute) ?? 0) + 1);

    if (e.isStatic) { staticOmitted++; continue; }
    if (e.patterns.length > 0) patternHits++;
    for (const f of e.findings) {
      const st = catStats.get(f.category) ?? { count: 0, indicators: new Set<string>() };
      st.indicators.add(f.indicator);
      catStats.set(f.category, st);
    }
    for (const c of e.patterns) catStats.get(c)!.count++;
    const key = e.uri || '(sem URI)';
    const r = routes.get(key) ?? { uri: key, hits: 0, blocked: 0, severity: 'normal' as Route['severity'], categories: [], indicators: [], args: [] };
    r.hits++;
    if (isBlock) r.blocked++;
    for (const c of e.patterns) if (!r.categories.includes(c)) r.categories.push(c);
    for (const f of e.findings) if (!r.indicators.includes(f.indicator)) r.indicators.push(f.indicator);
    if (isReal(e.args) && r.args.length < 5 && !r.args.includes(e.args)) r.args.push(e.args);
    r.severity = severityOf(r.categories);
    routes.set(key, r);
  }

  const total = events.length;
  const blockRate = total ? (block / total) * 100 : 0;
  const spanMin = minTs !== null && maxTs !== null ? Math.max((maxTs - minTs) / 60_000, 1) : 1;
  const avgPerMin = total / spanMin;
  const peakPerMin = Math.max(0, ...perMinute.values());

  const categories: CategoryStat[] = CATEGORY_ORDER
    .filter((c) => catStats.has(c))
    .map((c) => {
      const st = catStats.get(c)!;
      return { category: c, label: CATEGORY_LABEL[c], count: st.count, indicators: [...st.indicators] };
    });

  const distinctRoutes = allRoutes.size;
  const dispersion = total ? (distinctRoutes / total) * 100 : 0;
  const highDispersion = total > DISPERSION_MIN_EVENTS && dispersion > DISPERSION_HIGH_PCT;
  const distinctUas = uas.size;
  const allUaMissing = total > 0 && uaAbsent === total;

  /* Fatos observados (tags objetivas) */
  const facts: Fact[] = [];
  const list = (set: Iterable<string>, n = 5): string => [...set].slice(0, n).join(', ');
  const blockedRules = [...rules.values()]
    .filter((r) => r.blocked > 0 && r.value !== '(sem regra)')
    .sort((a, b) => b.blocked - a.blocked || a.value.localeCompare(b.value))
    .slice(0, RULE_TAGS);
  for (const r of blockedRules) facts.push({ level: 'neutral', text: `${plural(r.blocked, 'bloqueio', 'bloqueios')} ${shortRule(r.value)}` });
  for (const c of categories) {
    // Comportamentais mostram o detalhe no próprio chip. As demais mostram a contagem.
    const text = c.category === 'bruteforce' || c.category === 'idor'
      ? `${c.label}: ${list(c.indicators, 2)}`
      : `${c.label} · ${formatNumber(c.count)} req`;
    facts.push({ level: isStrong(c.category) ? 'amber' : 'neutral', text, category: c.category, title: `${c.label}\nIndicadores: ${list(c.indicators, 8)}\nClique para filtrar a tabela` });
  }
  if (highDispersion) facts.push({ level: 'amber', text: 'Alta dispersão de rotas (possível enumeração)' });
  if (distinctUas >= UA_ROTATION_MIN) facts.push({ level: 'amber', text: `Rotação de User-Agent (${formatNumber(distinctUas)} distintos)` });
  if (scanners.size > 0) facts.push({ level: 'amber', text: `User-Agent de ferramenta/CLI: ${list(scanners)}` });
  if (allUaMissing) facts.push({ level: 'neutral', text: 'User-Agent não informado nos dados' });
  else if (uaAbsent > 0) facts.push({ level: 'amber', text: `User-Agent ausente (${formatNumber(uaAbsent)} evento(s))` });
  if (peakPerMin >= PEAK_TAG_MIN) facts.push({ level: 'neutral', text: `Pico de ${formatNumber(peakPerMin)} req/min` });

  return {
    targetIp,
    distinctIps: ranked.length,
    total, allow, block, count, other, blockRate, minTs, maxTs,
    countries: rankOf(countries, 5).map((c) => c.value),
    userAgents: rankOf(uas, 5),
    avgPerMin, peakPerMin, facts, categories, distinctRoutes, dispersion, highDispersion,
    uaTools: [...scanners], uaAbsent, distinctUas,
    topRules: rankOf(rules, 8),
    methods: rankOf(methods, 8),
    matches: [...matchMap.values()].sort((a, b) => b.count - a.count || a.data.localeCompare(b.data)).slice(0, MATCH_SAMPLES),
    routes: [...routes.values()].sort((a, b) => b.hits - a.hits || a.uri.localeCompare(b.uri)),
    patternHits, staticOmitted,
    timeline: buildTimeline(events, minTs, maxTs),
  };
}

/** Parágrafo técnico para colar em ticket. */
export function buildTicketText(d: Dossier, tz: TimeZoneMode): string {
  if (d.total === 0 || d.minTs === null || d.maxTs === null) return 'Sem eventos para resumir.';
  const country = d.countries.length ? ` (${d.countries.join(', ')})` : '';
  const who = d.distinctIps > 1
    ? `Os eventos do log (${formatNumber(d.distinctIps)} IPs distintos; mais frequente: ${d.targetIp}${country})`
    : `O IP ${d.targetIp}${country}`;
  const fmt = (n: number): string => n.toLocaleString('pt-BR', { maximumFractionDigits: 1 });
  const parts: string[] = [];
  parts.push(
    `${who} realizou ${formatNumber(d.total)} requisição(ões) ao WAF entre ${formatDate(d.minTs, tz)} e ${formatDate(d.maxTs, tz)} (${tzLabel(tz)}, janela de ${formatDuration(d.maxTs - d.minTs)}), com média de ${fmt(d.avgPerMin)} req/min e pico de ${formatNumber(d.peakPerMin)} req/min.`,
  );
  parts.push(
    `Foram ${formatNumber(d.block)} bloqueada(s) (${formatPercent(d.blockRate)}), ${formatNumber(d.allow)} permitida(s) e ${formatNumber(d.count)} contada(s)${d.other ? `, além de ${formatNumber(d.other)} com outras ações` : ''}.`,
  );
  parts.push(
    `Acessou ${formatNumber(d.distinctRoutes)} rota(s) distinta(s) (${formatPercent(d.dispersion)} das requisições${d.highDispersion ? ', alta dispersão, compatível com enumeração' : ''}).`,
  );
  const uas = d.userAgents.slice(0, 3).map((u) => `"${u.value}"`).join('; ');
  if (uas) parts.push(`User-Agent(s): ${uas}.`);
  const rules = d.topRules.slice(0, 5).map((r) => `${r.value} (${formatNumber(r.count)}${r.blocked ? `, ${formatNumber(r.blocked)} bloq.` : ''})`).join(', ');
  if (rules) parts.push(`Regras (terminatingruleid): ${rules}.`);
  const routes = d.routes.slice(0, 5).map((r) => `${r.uri} (${formatNumber(r.hits)})`).join(', ');
  if (routes) parts.push(`Endpoints mais acessados${d.staticOmitted ? `, excluídos ${formatNumber(d.staticOmitted)} assets estáticos` : ''}: ${routes}.`);
  const tech = d.categories.filter((c) => c.category !== 'bruteforce' && c.category !== 'idor');
  const behav = d.categories.filter((c) => c.category === 'bruteforce' || c.category === 'idor');
  if (tech.length) {
    parts.push(`Padrões técnicos detectados em uri/args (${formatNumber(d.patternHits)} requisição(ões) no total): ${tech.map((c) => `${c.label} (${formatNumber(c.count)} req; ${c.indicators.slice(0, 3).join(', ')})`).join('; ')}.`);
  }
  if (behav.length) {
    parts.push(`Comportamento agregado: ${behav.map((c) => `${c.label} (${c.indicators.slice(0, 2).join('; ')})`).join('; ')}.`);
  }
  const ua: string[] = [];
  if (d.distinctUas >= UA_ROTATION_MIN) ua.push(`rotação de User-Agent (${formatNumber(d.distinctUas)} distintos)`);
  if (d.uaTools.length) ua.push(`ferramenta/CLI no User-Agent (${d.uaTools.join(', ')})`);
  if (d.uaAbsent > 0 && d.uaAbsent < d.total) ua.push(`User-Agent ausente em ${formatNumber(d.uaAbsent)} evento(s)`);
  if (ua.length) parts.push(`Anomalias de User-Agent: ${ua.join('; ')}.`);
  return parts.join(' ');
}
