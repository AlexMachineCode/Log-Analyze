export type WafAction = string;

export type PatternCategory =
  | 'traversal' | 'encoding' | 'injection' | 'ssrf' | 'exposure' | 'exploit' | 'doubleslash'
  | 'bruteforce' | 'idor' | 'method';

export interface Finding {
  category: PatternCategory;
  indicator: string;
}

export interface WafEvent {
  id: number;
  timestamp: number;
  action: WafAction;
  terminatingRuleId: string;
  /** Sub-regra do grupo gerenciado (ex.: SQLi_QUERYARGUMENTS). Vazio se não informada. */
  subRule: string;
  /** `terminatingRuleId > subRule` quando há sub-regra; senão só o terminatingRuleId. */
  ruleLabel: string;
  matchLocation: string;
  matchedData: string;
  clientIp: string;
  country: string;
  httpMethod: string;
  uri: string;
  args: string;
  userAgent: string;
  service: string;
  isStatic: boolean;
  findings: Finding[];
  patterns: PatternCategory[];
  severity: 'critical' | 'recon' | 'normal';
  raw: unknown;
  searchText: string;
}

export interface ParseWarning {
  line: number;
  kind: 'json' | 'schema' | 'extension';
  message: string;
  snippet: string;
}

export interface IpSummary {
  id: number;
  rank: number | null;
  ip: string;
  country: string;
  blocked: number;
  allowed: number;
  distinctRoutes: number;
  reasons: string[];
  searchText: string;
}

export type SummarySortKey = 'blocked' | 'allowed' | 'total' | 'rate' | 'routes' | 'ip' | 'country';

export interface SummaryMetrics {
  ips: number;
  countries: number;
  total: number;
  blocked: number;
  allowed: number;
  blockRate: number;
  topIpsActive: RankItem[];
  topIpsBlocked: RankItem[];
  topRules: RankItem[];
  topCountries: RankItem[];
}

export interface ParseResult {
  events: WafEvent[];
  summaries: IpSummary[];
  warnings: ParseWarning[];
  totalLines: number;
}

export interface Filters {
  query: string;
  action: string;
  ruleId: string;
  country: string;
  method: string;
  service: string;
  hideStatic: boolean;
  category: string;
  onlySuspicious: boolean;
  uri: string;
  from: number | null;
  to: number | null;
}

export interface RankItem {
  value: string;
  count: number;
  blocked: number;
}

export interface Metrics {
  total: number;
  allow: number;
  block: number;
  count: number;
  other: number;
  blockRate: number;
  minTs: number | null;
  maxTs: number | null;
  topIpsActive: RankItem[];
  topIpsBlocked: RankItem[];
  topRules: RankItem[];
  topUris: RankItem[];
  topServices: RankItem[];
}

export type IpRankMode = 'active' | 'blocked';
export type SortDir = 'asc' | 'desc';

export type TimeZoneMode = 'local' | 'utc';
