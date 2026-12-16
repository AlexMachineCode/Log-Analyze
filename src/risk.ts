import { formatDate, formatDuration, formatNumber, formatPercent, tzLabel } from './format.ts';
import type { Dossier } from './dossier.ts';
import type { PatternCategory, TimeZoneMode } from './types.ts';

export type RiskLevel = 'critical' | 'high' | 'medium' | 'low';

export interface Risk {
  level: RiskLevel;
  label: string;
  score: number;
  /** Sinais que contribuíram para a pontuação, em texto. */
  factors: string[];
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
  let score = 0;

  const blocksPts = d.block >= 100 ? 3 : d.block >= 30 ? 2 : d.block >= 10 ? 1 : 0;
  if (blocksPts) { score += blocksPts; factors.push(`${formatNumber(d.block)} bloqueios (${formatPercent(d.blockRate)} dos eventos)`); }

  if (d.highDispersion) { score += 1; factors.push(`dispersão de rotas de ${formatPercent(d.dispersion)} (${formatNumber(d.distinctRoutes)} rotas distintas)`); }

  const peakPts = d.peakPerMin >= 100 ? 2 : d.peakPerMin >= 30 ? 1 : 0;
  if (peakPts) { score += peakPts; factors.push(`pico de ${formatNumber(d.peakPerMin)} req/min`); }

  let catPts = 0;
  const offensive: string[] = [];
  for (const [cat, weight] of OFFENSIVE) {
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

  return { level, label, score, factors, rationale, recommendation: RECOMMENDATION[level] };
}

/** Bloco estruturado para colar em chamados de bloqueio. */
export function buildReferral(d: Dossier, risk: Risk, tz: TimeZoneMode): string {
  const country = d.countries.length ? ` (${d.countries.join(', ')})` : '';
  const lines: string[] = ['ENCAMINHAMENTO: ANÁLISE DE IP (AWS WAF)', ''];
  lines.push(`Alvo: ${d.targetIp}${country}`);
  if (d.minTs !== null && d.maxTs !== null) {
    lines.push(`Janela: ${formatDate(d.minTs, tz)} a ${formatDate(d.maxTs, tz)} (${tzLabel(tz)}, ${formatDuration(d.maxTs - d.minTs)})`);
  }
  lines.push(`Risco: ${risk.label} (pontuação ${risk.score})`);
  lines.push(`Justificativa: ${risk.rationale}`);
  lines.push(`Ação sugerida: ${risk.recommendation}`, '');

  lines.push('Evidências principais:');
  lines.push(`- ${formatNumber(d.total)} evento(s): ${formatNumber(d.block)} BLOCK, ${formatNumber(d.allow)} ALLOW${d.count ? `, ${formatNumber(d.count)} COUNT` : ''}`);
  lines.push(`- ${formatNumber(d.distinctRoutes)} rota(s) distinta(s), pico de ${formatNumber(d.peakPerMin)} req/min`);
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
