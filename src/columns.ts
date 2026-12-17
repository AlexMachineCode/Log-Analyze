import type { ColumnField, ColumnOverrides, ColumnPresence } from './types.ts';

export const ALL_PRESENT: ColumnPresence = {
  ip: true, timestamp: true, uri: true, action: true, status: true, method: true, count: true,
};

/** Minúsculas, sem aspas nem espaços. */
export const normalizeHeader = (c: string): string =>
  c.replace(/^"|"$/g, '').trim().toLowerCase().replace(/\s+/g, '');

export const ALIASES: Record<string, ColumnField> = {
  ip: 'ip', client_ip: 'ip', clientip: 'ip', src_ip: 'ip',
  timestamp: 'timestamp', data_hora: 'timestamp', time: 'timestamp', date: 'timestamp', hora: 'timestamp', datetime: 'timestamp',
  uri: 'uri', url: 'uri', path: 'uri', request_uri: 'uri',
  action: 'action', acao: 'action', decision: 'action',
  status: 'status', status_code: 'status', elb_status_code: 'status', responsecodesent: 'status',
  method: 'method', httpmethod: 'method', metodo: 'method',
  count: 'count', total: 'count', qtd: 'count', requests: 'count', hits: 'count', requisicoes: 'count', volume: 'count',
  args: 'args',
  user_agent: 'userAgent', 'user-agent': 'userAgent', useragent: 'userAgent', ua: 'userAgent',
  country: 'country', pais: 'country',
  terminatingruleid: 'rule', terminating_rule_id: 'rule', rule: 'rule', regra: 'rule',
  sub_regra: 'subRule', subregra: 'subRule',
  match_location: 'matchLocation',
  matched_data: 'matchedData',
};

export const FIELD_LABEL: Record<ColumnField, string> = {
  timestamp: 'Data/hora', action: 'Ação', ip: 'IP', country: 'País', method: 'Método', uri: 'URI', args: 'Args',
  rule: 'Regra (terminatingruleid)', userAgent: 'User-Agent', subRule: 'Sub-regra', matchLocation: 'Local do match',
  matchedData: 'Dado casado', status: 'Status HTTP', count: 'Contagem (peso)',
};

/** Campo da coluna: o mapeamento manual vence os aliases. null = ignorada ou desconhecida. */
export function resolveColumn(key: string, overrides: ColumnOverrides): ColumnField | null {
  if (key in overrides) return overrides[key] ?? null;
  return ALIASES[key] ?? null;
}

/** 403 vira BLOCK; 2xx/3xx vira ALLOW; demais códigos viram OTHER. Sem código numérico, N/A. */
export function actionFromStatus(status: string): string {
  const n = Number.parseInt(status, 10);
  if (!Number.isFinite(n)) return 'N/A';
  if (n === 403) return 'BLOCK';
  return n >= 200 && n < 400 ? 'ALLOW' : 'OTHER';
}
