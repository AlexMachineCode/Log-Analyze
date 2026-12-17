import { formatDate, formatDuration, formatNumber, formatPercent, tzLabel } from './format.ts';
import { buildDossier, shortRule } from './dossier.ts';
import type { Dossier } from './dossier.ts';
import type { ColumnPresence, PatternCategory, TimeZoneMode, WafEvent } from './types.ts';

export type RiskLevel = 'critical' | 'high' | 'medium' | 'low';

export interface Risk {
  level: RiskLevel;
  label: string;
  score: number;
  /** Sinais que contribuíram para a pontuação, em texto. */
  factors: string[];
  /** Critérios não avaliados por falta de coluna no CSV. */
  notEvaluated: string[];
  rationale: string;
  recommendation: string;
}

export const RISK_LABEL: Record<RiskLevel, string> = {
  critical: 'Crítico',
  high: 'Alto',
  medium: 'Médio',
  low: 'Baixo / Provável Legítimo',
};

/** Categorias ofensivas consideradas, com o peso de cada uma. */
const OFFENSIVE: ReadonlyArray<[PatternCategory, number]> = [
  ['exploit', 2], ['traversal', 2], ['injection', 2], ['ssrf', 2], ['exposure', 1], ['bruteforce', 1],
];
const CATEGORY_CAP = 6;
const LEVEL_CRITICAL = 8;
const LEVEL_HIGH = 5;
const LEVEL_MEDIUM = 2;

const RECOMMENDATION: Record<RiskLevel, string> = {
  critical: 'Adicionar o IP na blacklist do WAF (IP set de bloqueio) e revisar as requisições ALLOW do período.',
  high: 'Adicionar o IP na blacklist do WAF após validar as evidências.',
  medium: 'Monitorar / Rate-limit: aplicar rate-based rule ou acompanhar a recorrência do IP.',
  low: 'Provável tráfego legítimo. Se houver bloqueios, avaliar exceção na regra que os causou antes de qualquer bloqueio do IP.',
};

/** Classificação objetiva por pontuação. A tabela de pesos está em .kiro/specs/incident-response-upgrade/design.md. */
export function assessRisk(d: Dossier): Risk {
  const factors: string[] = [];
  const notEvaluated: string[] = [];
  const a = d.available;
  if (!a.action) notEvaluated.push('bloqueios (sem action/status)');
  if (!a.uri) notEvaluated.push('dispersão de rotas e categorias ofensivas (sem uri)');
  // Em CSV agregado por contagem, a linha não é um minuto: o pico por minuto não é confiável.
  const peakUsable = a.timestamp && !a.count;
  if (!a.timestamp) notEvaluated.push('pico por minuto (sem timestamp)');
  else if (a.count) notEvaluated.push('pico por minuto (CSV agregado por contagem)');
  let score = 0;

  const blocksPts = !a.action ? 0 : d.block >= 100 ? 3 : d.block >= 30 ? 2 : d.block >= 10 ? 1 : 0;
  if (blocksPts) { score += blocksPts; factors.push(`${formatNumber(d.block)} bloqueios (${formatPercent(d.blockRate)} dos eventos)`); }

  if (a.uri && d.highDispersion) { score += 1; factors.push(`dispersão de rotas de ${formatPercent(d.dispersion)} (${formatNumber(d.distinctRoutes)} rotas distintas)`); }

  const peakPts = !peakUsable ? 0 : d.peakPerMin >= 100 ? 2 : d.peakPerMin >= 30 ? 1 : 0;
  if (peakPts) { score += peakPts; factors.push(`pico de ${formatNumber(d.peakPerMin)} req/min`); }

  let catPts = 0;
  const offensive: string[] = [];
  for (const [cat, weight] of a.uri ? OFFENSIVE : []) {
    const st = d.categories.find((c) => c.category === cat);
    if (!st) continue;
    catPts += weight;
    offensive.push(st.label);
  }
  catPts = Math.min(catPts, CATEGORY_CAP);
  score += catPts;
  if (offensive.length) factors.push(`categorias ofensivas: ${offensive.join(', ')}`);

  let level: RiskLevel = score >= LEVEL_CRITICAL ? 'critical' : score >= LEVEL_HIGH ? 'high' : score >= LEVEL_MEDIUM ? 'medium' : 'low';
  // Volume ou pico isolados não justificam blacklist: sem categoria ofensiva, o teto é Médio.
  const capped = offensive.length === 0 && (level === 'critical' || level === 'high');
  if (capped) level = 'medium';

  const label = RISK_LABEL[level];
  const rationale = factors.length === 0
    ? `Pontuação ${score}: sem categorias ofensivas, poucos bloqueios e sem pico relevante de requisições.`
    : `Pontuação ${score}: ${factors.join('; ')}.${capped ? ' Sem categoria ofensiva, o nível é limitado a Médio.' : ''}`;
  const note = notEvaluated.length ? ` Critérios não avaliados por falta de coluna: ${notEvaluated.join('; ')}.` : '';

  return { level, label, score, factors, notEvaluated, rationale: rationale + note, recommendation: RECOMMENDATION[level] };
}

/** Bloco estruturado para colar em chamados de bloqueio. */
export function buildReferral(d: Dossier, risk: Risk, tz: TimeZoneMode): string {
  const country = d.countries.length ? ` (${d.countries.join(', ')})` : '';
  const lines: string[] = ['ENCAMINHAMENTO: ANÁLISE DE IP (AWS WAF)', ''];
  if (d.available.ip) lines.push(d.targetIp ? `Alvo: ${d.targetIp}${country}` : `Alvo: todos os IPs do CSV (${formatNumber(d.distinctIps)} distintos)`);
  if (d.minTs !== null && d.maxTs !== null) {
    lines.push(`Janela: ${formatDate(d.minTs, tz)} a ${formatDate(d.maxTs, tz)} (${tzLabel(tz)}, ${formatDuration(d.maxTs - d.minTs)})`);
  }
  lines.push(`Risco: ${risk.label} (pontuação ${risk.score})`);
  lines.push(`Justificativa: ${risk.rationale}`);
  lines.push(`Ação sugerida: ${risk.recommendation}`, '');

  lines.push('Evidências principais:');
  lines.push(d.available.action
    ? `- ${formatNumber(d.total)} evento(s): ${formatNumber(d.block)} BLOCK, ${formatNumber(d.allow)} ALLOW${d.count ? `, ${formatNumber(d.count)} COUNT` : ''}`
    : `- ${formatNumber(d.total)} evento(s)`);
  const stats = [
    d.available.uri ? `${formatNumber(d.distinctRoutes)} rota(s) distinta(s)` : '',
    d.available.timestamp && !d.available.count ? `pico de ${formatNumber(d.peakPerMin)} req/min` : '',
  ].filter(Boolean);
  if (stats.length) lines.push(`- ${stats.join(', ')}`);
  for (const c of d.categories.filter((x) => OFFENSIVE.some(([k]) => k === x.category))) {
    lines.push(`- ${c.label}: ${formatNumber(c.count)} req (${c.indicators.slice(0, 3).join(', ')})`);
  }
  const sample = d.matches.find((m) => m.blocked > 0) ?? d.matches[0];
  if (sample) {
    const data = sample.data.length > 160 ? `${sample.data.slice(0, 160)}…` : sample.data;
    lines.push(`- Match em ${sample.rule}${sample.location ? ` (${sample.location})` : ''}: "${data}" (${formatNumber(sample.count)}×)`);
  }
  if (d.uaTools.length) lines.push(`- User-Agent de ferramenta/CLI: ${d.uaTools.join(', ')}`);
  const sus = d.routes.filter((r) => r.severity !== 'normal').slice(0, 3);
  for (const r of sus) lines.push(`- Endpoint: ${r.uri} (${formatNumber(r.hits)} hit(s))`);
  lines.push('');

  lines.push('Regras acionadas:');
  const blocked = d.topRules.filter((r) => r.blocked > 0);
  const rules = (blocked.length ? blocked : d.topRules).slice(0, 5);
  if (rules.length === 0) lines.push('- (nenhuma)');
  for (const r of rules) lines.push(`- ${r.value}: ${formatNumber(r.count)} evento(s), ${formatNumber(r.blocked)} bloqueio(s)`);
  return lines.join('\n');
}

export interface IpRow {
  ip: string;
  total: number;
  block: number;
  allow: number;
  score: number;
  level: RiskLevel;
  topRule: string;
  /** Houve ao menos uma requisição ALLOW com categoria ofensiva (payload que passou pelo WAF). */
  offensiveAllow: boolean;
}

/** Um dossiê e um risco por IP. Eventos sem IP ficam fora da lista. */
export function buildIpRows(events: readonly WafEvent[], present: ColumnPresence): IpRow[] {
  if (!present.ip) return [];
  const groups = new Map<string, WafEvent[]>();
  for (const e of events) {
    if (e.clientIp === '' || e.clientIp === 'N/A') continue;
    const g = groups.get(e.clientIp);
    if (g) g.push(e);
    else groups.set(e.clientIp, [e]);
  }
  const rows: IpRow[] = [];
  for (const [ip, list] of groups) {
    const d = buildDossier(list, present);
    const r = assessRisk(d);
    const top = d.topRules[0]?.value ?? '';
    const offensiveAllow = list.some((e) => e.action === 'ALLOW' && e.weight > 0 && e.patterns.some((p) => OFFENSIVE.some(([c]) => c === p)));
    rows.push({
      ip, total: d.total, block: d.block, allow: d.allow, score: r.score, level: r.level, offensiveAllow,
      topRule: top === '' || top === 'N/A' || top === '(sem regra)' ? '' : shortRule(top),
    });
  }
  return rows;
}
