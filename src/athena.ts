import { fromLocalInput } from './format.ts';

export type QueryPeriod = 'today' | '24h' | '7d' | 'custom';

export interface QueryWindow {
  period: QueryPeriod;
  /** Valores de input datetime-local (fuso do navegador). Usados só em 'custom'. */
  from: string;
  to: string;
}

export interface PartitionRange {
  from: string;
  to: string;
}

export const DEFAULT_WINDOW: QueryWindow = { period: '24h', from: '', to: '' };

export const PERIOD_LABEL: Record<QueryPeriod, string> = {
  today: 'Hoje',
  '24h': 'Últimas 24h',
  '7d': 'Últimos 7 dias',
  custom: 'Personalizado',
};

const pad = (n: number): string => String(n).padStart(2, '0');

/** Partição `YYYY/MM/DD/HH` em UTC, como gravada pelo Firehose do AWS WAF. */
export function partitionOf(ms: number): string {
  const d = new Date(ms);
  return `${d.getUTCFullYear()}/${pad(d.getUTCMonth() + 1)}/${pad(d.getUTCDate())}/${pad(d.getUTCHours())}`;
}

/** Converte a janela escolhida em partições. Devolve texto de erro se o período personalizado for inválido. */
export function resolveRange(win: QueryWindow, now: Date = new Date()): PartitionRange | string {
  const end = now.getTime();
  let start: number;
  let stop = end;
  switch (win.period) {
    case 'today':
      start = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
      break;
    case '24h':
      start = end - 24 * 3_600_000;
      break;
    case '7d':
      start = end - 7 * 24 * 3_600_000;
      break;
    case 'custom':
      if (!win.from || !win.to) return 'Informe início e fim do período personalizado.';
      start = fromLocalInput(win.from, 'local');
      stop = fromLocalInput(win.to, 'local');
      if (!Number.isFinite(start) || !Number.isFinite(stop)) return 'Data/hora do período personalizado inválida.';
      if (start > stop) return 'O início do período não pode ser depois do fim.';
      break;
  }
  return { from: partitionOf(start), to: partitionOf(stop) };
}

/** Texto curto do intervalo para exibir ao lado do seletor. */
export const describeRange = (r: PartitionRange | string): string =>
  typeof r === 'string' ? r : `${r.from} → ${r.to} (UTC)`;

/** Query 1 (Hunting): ranking agregado de IPs suspeitos. Ajuste o nome da tabela. */
export function huntingQuery(r: PartitionRange): string {
  return `SELECT 
    httprequest.clientip AS ip,
    httprequest.country AS pais,
    count_if(action = 'BLOCK') AS qtd_ataques_bloqueados,
    count_if(action = 'ALLOW') AS qtd_passou_allow,
    count(DISTINCT httprequest.uri) AS rotas_distintas,
    array_agg(DISTINCT terminatingruleid) FILTER (WHERE action = 'BLOCK') AS motivos_do_block
FROM waf_exemplo
WHERE date >= '${r.from}'
  AND date <= '${r.to}'
GROUP BY httprequest.clientip, httprequest.country
HAVING count_if(action = 'BLOCK') >= 30 
   AND count_if(action = 'ALLOW') >= 10
ORDER BY qtd_ataques_bloqueados DESC
LIMIT 20;`;
}

/** Query 2 (Investigação): logs brutos de um IP. Sem `ip`, mantém o marcador x.x.x.x para edição manual. */
export function investigateQuery(r: PartitionRange, ip?: string): string | null {
  if (ip !== undefined && !/^[0-9A-Fa-f:.]{2,45}$/.test(ip)) return null;
  return `SELECT 
    from_unixtime(timestamp / 1000) AS data_hora,
    action,
    httprequest.clientip AS client_ip,
    httprequest.country AS country,
    httprequest.httpmethod AS method,
    httprequest.uri AS uri,
    httprequest.args AS args,
    terminatingruleid,
    COALESCE(
        element_at(filter(httprequest.headers, h -> lower(h.name) = 'user-agent'), 1).value,
        'N/A'
    ) AS user_agent,
    COALESCE(element_at(filter(rulegrouplist, r -> r.terminatingrule IS NOT NULL), 1).terminatingrule.ruleid, '') AS sub_regra,
    COALESCE(element_at(terminatingrulematchdetails, 1).location, '') AS match_location,
    COALESCE(array_join(element_at(terminatingrulematchdetails, 1).matcheddata, ' '), '') AS matched_data
FROM waf_exemplo
WHERE date >= '${r.from}'
  AND date <= '${r.to}'
  AND httprequest.clientip = '${ip ?? 'x.x.x.x'}'
  --AND action = 'ALLOW'
ORDER BY timestamp DESC
LIMIT 500;`;
}
