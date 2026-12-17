import type { Filters, IpSummary, PatternCategory, WafEvent } from './types.ts';

export const EMPTY_FILTERS: Filters = {
  query: '',
  action: '',
  ruleId: '',
  country: '',
  method: '',
  service: '',
  hideStatic: false,
  category: '',
  onlySuspicious: false,
  uri: '',
  from: null,
  to: null,
};

export function applyFilters(events: readonly WafEvent[], f: Filters): WafEvent[] {
  const q = f.query.trim().toLowerCase();
  return events.filter((e) => {
    if (f.action && e.action !== f.action) return false;
    if (f.ruleId && e.terminatingRuleId !== f.ruleId && e.ruleLabel !== f.ruleId) return false;
    if (f.country && e.country !== f.country) return false;
    if (f.method && e.httpMethod !== f.method) return false;
    if (f.service && e.service !== f.service) return false;
    if (f.hideStatic && e.isStatic) return false;
    if (f.category && !e.patterns.includes(f.category as PatternCategory)) return false;
    if (f.onlySuspicious && e.severity === 'normal') return false;
    if (f.uri && e.uri !== f.uri) return false;
    if (f.from !== null && (e.timestamp === null || e.timestamp < f.from)) return false;
    if (f.to !== null && (e.timestamp === null || e.timestamp > f.to)) return false;
    if (q && !e.searchText.includes(q)) return false;
    return true;
  });
}

export function listDistinct(events: readonly WafEvent[], pick: (e: WafEvent) => string): string[] {
  const set = new Set<string>();
  for (const e of events) {
    const v = pick(e);
    if (v) set.add(v);
  }
  return [...set].sort((a, b) => a.localeCompare(b));
}

export function applySummaryFilters(items: readonly IpSummary[], f: Filters): IpSummary[] {
  const q = f.query.trim().toLowerCase();
  return items.filter((s) => {
    if (f.country && s.country !== f.country) return false;
    if (f.ruleId && !s.reasons.includes(f.ruleId)) return false;
    if (q && !s.searchText.includes(q) && !s.country.toLowerCase().includes(q)) return false;
    return true;
  });
}
