import type { IpSummary, Metrics, RankItem, SummaryMetrics, WafEvent } from './types.ts';

export const NO_RULE = '(sem regra)';
export const NO_URI = '(sem URI)';

function bump(map: Map<string, RankItem>, key: string, blocked: boolean): void {
  let item = map.get(key);
  if (!item) {
    item = { value: key, count: 0, blocked: 0 };
    map.set(key, item);
  }
  item.count++;
  if (blocked) item.blocked++;
}

function topN(map: Map<string, RankItem>, n: number, by: 'count' | 'blocked'): RankItem[] {
  return [...map.values()]
    .filter((i) => i[by] > 0)
    .sort((a, b) => b[by] - a[by] || a.value.localeCompare(b.value))
    .slice(0, n);
}

export function computeMetrics(events: readonly WafEvent[]): Metrics {
  let allow = 0, block = 0, count = 0, other = 0;
  let minTs: number | null = null, maxTs: number | null = null;
  const services = new Map<string, RankItem>();
  const ips = new Map<string, RankItem>();
  const rules = new Map<string, RankItem>();
  const uris = new Map<string, RankItem>();
  for (const e of events) {
    const isBlock = e.action === 'BLOCK';
    if (isBlock) block++;
    else if (e.action === 'ALLOW') allow++;
    else if (e.action === 'COUNT') count++;
    else other++;
    if (e.clientIp && e.clientIp !== 'N/A') bump(ips, e.clientIp, isBlock);
    bump(services, e.service, isBlock);
    if (minTs === null || e.timestamp < minTs) minTs = e.timestamp;
    if (maxTs === null || e.timestamp > maxTs) maxTs = e.timestamp;
    bump(rules, e.ruleLabel || NO_RULE, isBlock);
    bump(uris, e.uri || NO_URI, isBlock);
  }
  const total = events.length;
  return {
    total, allow, block, count, other,
    blockRate: total ? (block / total) * 100 : 0,
    minTs, maxTs,
    topIpsActive: topN(ips, 5, 'count'),
    topIpsBlocked: topN(ips, 5, 'blocked'),
    topRules: topN(rules, 5, 'count'),
    topUris: topN(uris, 5, 'count'),
    topServices: topN(services, 5, 'count'),
  };
}

export function computeSummaryMetrics(items: readonly IpSummary[]): SummaryMetrics {
  let blocked = 0, allowed = 0;
  const ips = new Map<string, RankItem>();
  const rules = new Map<string, RankItem>();
  const countries = new Map<string, RankItem>();
  for (const s of items) {
    blocked += s.blocked;
    allowed += s.allowed;
    const total = s.blocked + s.allowed;
    ips.set(s.ip, { value: s.ip, count: total, blocked: s.blocked });
    for (const r of new Set(s.reasons)) {
      const it = rules.get(r) ?? { value: r, count: 0, blocked: 0 };
      it.count++;
      it.blocked += s.blocked;
      rules.set(r, it);
    }
    const ck = s.country || '(sem país)';
    const c = countries.get(ck) ?? { value: ck, count: 0, blocked: 0 };
    c.count += total;
    c.blocked += s.blocked;
    countries.set(ck, c);
  }
  const total = blocked + allowed;
  return {
    ips: items.length, countries: [...countries.keys()].filter((k) => k !== '(sem país)').length, total, blocked, allowed,
    blockRate: total ? (blocked / total) * 100 : 0,
    topIpsActive: topN(ips, 5, 'count'),
    topIpsBlocked: topN(ips, 5, 'blocked'),
    topRules: topN(rules, 5, 'count'),
    topCountries: topN(countries, 5, 'count'),
  };
}
