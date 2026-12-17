export type WafAction = string;

export type PatternCategory =
  | 'traversal' | 'encoding' | 'injection' | 'ssrf' | 'exposure' | 'exploit' | 'doubleslash'
  | 'bruteforce' | 'idor' | 'method';

export interface Finding {
  category: PatternCategory;
  indicator: string;
}

/** Campos que o parser sabe extrair de uma coluna do CSV/TSV. */
export type ColumnField =
  | 'timestamp' | 'action' | 'ip' | 'country' | 'method' | 'uri' | 'args' | 'rule' | 'userAgent'
  | 'subRule' | 'matchLocation' | 'matchedData' | 'status' | 'count';

/** Quais colunas existem de fato nos dados carregados. A UI e os cálculos se adaptam a isto. */
export interface ColumnPresence {
  ip: boolean;
  timestamp: boolean;
  uri: boolean;
  action: boolean;
  status: boolean;
  method: boolean;
  count: boolean;
}

/** Mapeamento manual: nome normalizado da coluna -> campo (null = ignorar). */
export type ColumnOverrides = Record<string, ColumnField | null>;

export interface ColumnInfo {
  columns: Array<{ name: string; key: string; field: ColumnField | null }>;
}

export interface WafEvent {
  id: number;
  /** null quando o CSV não tem coluna de data/hora. */
  timestamp: number | null;
  /** Texto original de data_hora quando veio truncado (ex.: `16:58.0`) e não virou timestamp. */
  timeText?: string;
  /** Peso da linha: valor da coluna de contagem, ou 1 em log cru. */
  weight: number;
  /** Código HTTP, quando existe coluna de status. */
  status: string | null;
  /** 'N/A' quando não há coluna action nem status. */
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
  present: ColumnPresence;
  /** Cabeçalho tabular detectado (base do mapeamento manual). null em JSON e em resumo por IP. */
  columns: ColumnInfo | null;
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
