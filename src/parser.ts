import { analyzeRequest, applyBehaviors, severityOf, isStaticAsset, serviceOf } from './classify.ts';
import { actionFromStatus, normalizeHeader, resolveColumn } from './columns.ts';
import type {
  ColumnField, ColumnInfo, ColumnOverrides, ColumnPresence, IpSummary, ParseResult, ParseWarning, WafEvent,
} from './types.ts';

type Rec = Record<string, unknown>;

const isRecord = (v: unknown): v is Rec =>
  typeof v === 'object' && v !== null && !Array.isArray(v);
const asString = (v: unknown): string => (typeof v === 'string' ? v : '');

function snippet(s: string): string {
  const t = s.trim();
  return t.length > 80 ? `${t.slice(0, 80)}…` : t;
}

/* ---------- Criação de evento (comum a todos os formatos) ---------- */

interface EventFields {
  timestamp: number | null;
  timeText?: string;
  action: string;
  status?: string | null;
  weight?: number;
  rule: string;
  ip: string;
  country: string;
  method: string;
  uri: string;
  args: string;
  userAgent: string;
  subRule?: string;
  matchLocation?: string;
  matchedData?: string;
}

const RULE_SEP = ' > ';

function makeEvent(f: EventFields, raw: unknown, id: number): WafEvent {
  const findings = analyzeRequest(f.uri, f.args, f.method);
  const patterns = [...new Set(findings.map((x) => x.category))];
  const subRule = (f.subRule ?? '').trim();
  const matchedData = (f.matchedData ?? '').trim();
  return {
    id,
    timestamp: f.timestamp,
    ...(f.timeText ? { timeText: f.timeText } : {}),
    weight: f.weight ?? 1,
    status: f.status ?? null,
    action: f.action.toUpperCase(),
    terminatingRuleId: f.rule,
    subRule,
    ruleLabel: subRule && subRule !== f.rule ? `${f.rule}${RULE_SEP}${subRule}` : f.rule,
    matchLocation: (f.matchLocation ?? '').trim(),
    matchedData,
    clientIp: f.ip,
    country: f.country,
    httpMethod: f.method,
    uri: f.uri,
    args: f.args,
    userAgent: f.userAgent,
    service: serviceOf(f.uri),
    isStatic: isStaticAsset(f.uri),
    findings,
    patterns,
    severity: severityOf(patterns),
    raw,
    searchText: `${f.ip}\n${f.uri}\n${f.args}\n${f.userAgent}\n${matchedData}`.toLowerCase(),
  };
}

/* ---------- JSON nativo do AWS WAF ---------- */

function findUserAgent(headers: unknown): string {
  if (!Array.isArray(headers)) return '';
  for (const h of headers) {
    if (isRecord(h) && asString(h['name']).toLowerCase() === 'user-agent') {
      return asString(h['value']);
    }
  }
  return '';
}

/** Sub-regra (ruleGroupList[].terminatingRule.ruleId) e primeiro item de terminatingRuleMatchDetails do JSON nativo. */
function jsonRuleDetails(value: Rec): { subRule: string; matchLocation: string; matchedData: string } {
  let subRule = asString(value['sub_regra']);
  const groups = value['ruleGroupList'];
  if (!subRule && Array.isArray(groups)) {
    for (const g of groups) {
      const tr = isRecord(g) ? g['terminatingRule'] : null;
      if (isRecord(tr) && asString(tr['ruleId'])) { subRule = asString(tr['ruleId']); break; }
    }
  }
  let matchLocation = asString(value['match_location']);
  let matchedData = asString(value['matched_data']);
  const details = value['terminatingRuleMatchDetails'];
  const d0 = Array.isArray(details) ? details[0] : null;
  if (isRecord(d0)) {
    if (!matchLocation) matchLocation = asString(d0['location']);
    const md = d0['matchedData'];
    if (!matchedData && Array.isArray(md)) matchedData = md.filter((x): x is string => typeof x === 'string').join(' ');
  }
  return { subRule, matchLocation, matchedData };
}

function jsonToEvent(value: unknown, id: number): WafEvent | null {
  if (!isRecord(value)) return null;
  const ts = value['timestamp'];
  const action = value['action'];
  if (typeof ts !== 'number' || !Number.isFinite(ts) || typeof action !== 'string') return null;
  const req = isRecord(value['httpRequest']) ? value['httpRequest'] : {};
  return makeEvent(
    {
      timestamp: ts,
      action,
      status: typeof value['responseCodeSent'] === 'number' ? String(value['responseCodeSent']) : null,
      rule: asString(value['terminatingRuleId']),
      ip: asString(req['clientIp']),
      country: asString(req['country']),
      method: asString(req['httpMethod']),
      uri: asString(req['uri']),
      args: asString(req['args']),
      userAgent: findUserAgent(req['headers']),
      ...jsonRuleDetails(value),
    },
    value,
    id,
  );
}

/* ---------- Athena: CSV / TSV ---------- */

const NA = 'N/A';

/** Converte data/hora em epoch ms. Sem fuso explícito, assume UTC. NaN se inválido. */
export function parseTimestamp(input: string): number {
  const s = input.trim().replace(/^"|"$/g, '').trim();
  if (/^\d+(\.\d+)?$/.test(s)) {
    const n = Number(s);
    return n < 1e11 ? Math.round(n * 1000) : Math.round(n);
  }
  const iso = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:[.,](\d{1,9}))?)?\s*(Z|UTC|[+-]\d{2}:?\d{2})?$/i.exec(s);
  const br = iso ? null : /^(\d{2})\/(\d{2})\/(\d{4})[ T](\d{2}):(\d{2})(?::(\d{2}))?$/.exec(s);
  let y: number, mo: number, d: number, hh: number, mi: number, ss: number, ms = 0, off = 0;
  if (iso) {
    [y, mo, d, hh, mi] = [Number(iso[1]), Number(iso[2]), Number(iso[3]), Number(iso[4]), Number(iso[5])];
    ss = Number(iso[6] ?? 0);
    ms = iso[7] ? Number(iso[7].padEnd(3, '0').slice(0, 3)) : 0;
    const z = iso[8];
    if (z && /^[+-]/.test(z)) {
      const digits = z.slice(1).replace(':', '');
      off = (z.startsWith('-') ? -1 : 1) * (Number(digits.slice(0, 2)) * 60 + Number(digits.slice(2)));
    }
  } else if (br) {
    [d, mo, y, hh, mi] = [Number(br[1]), Number(br[2]), Number(br[3]), Number(br[4]), Number(br[5])];
    ss = Number(br[6] ?? 0);
  } else {
    return NaN;
  }
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || hh > 23 || mi > 59 || ss > 59) return NaN;
  return Date.UTC(y, mo - 1, d, hh, mi, ss, ms) - off * 60_000;
}

/** Divide uma linha CSV (RFC 4180): aspas duplas, "" como aspas escapadas. */
function splitCsv(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) {
      if (c === '"') {
        if (line[i + 1] === '"') { cur += '"'; i++; } else q = false;
      } else cur += c;
    } else if (c === '"') q = true;
    else if (c === ',') { out.push(cur.trim()); cur = ''; }
    else cur += c;
  }
  out.push(cur.trim());
  return out;
}

const splitTsv = (line: string): string[] => line.split('\t').map((c) => c.trim());

type FieldKey = ColumnField;
type HeaderCell = FieldKey | 'index' | null;

const FULL_ORDER: FieldKey[] = ['timestamp', 'action', 'ip', 'country', 'method', 'uri', 'args', 'rule', 'userAgent'];
const REDUCED_ORDER: FieldKey[] = ['timestamp', 'action', 'uri', 'rule'];
const RAW_NAMES: Record<FieldKey, string> = {
  timestamp: 'data_hora', action: 'action', ip: 'client_ip', country: 'country', method: 'method',
  uri: 'uri', args: 'args', rule: 'terminatingruleid', userAgent: 'user_agent',
  subRule: 'sub_regra', matchLocation: 'match_location', matchedData: 'matched_data',
  status: 'status', count: 'count',
};

const headerCells = (t: string): string[] =>
  t.includes('\t') ? splitTsv(t) : t.includes(',') ? splitCsv(t) : t.split(/\s+/);

/** Cabeçalho = pelo menos uma coluna reconhecida (alias ou mapeamento manual) e nenhuma célula começando por dígito. */
const isHeaderLine = (t: string, ov: ColumnOverrides): boolean => {
  const names = headerCells(t).map(normalizeHeader);
  if (names.some((n) => /^\d/.test(n))) return false;
  return names.some((n) => resolveColumn(n, ov) !== null || n in ov);
};

/** Primeira linha tabular só com rótulos (sem nenhum alias): vira cabeçalho para o mapeamento manual. */
const looksLikeUnknownHeader = (t: string): boolean => {
  if (!t.includes(',') && !t.includes('\t')) return false;
  const cells = headerCells(t).map((c) => c.replace(/^"|"$/g, '').trim());
  return cells.length > 0 && cells.every((c) => /^[A-Za-z_][\w .-]*$/.test(c));
};

function parseHeader(t: string, ov: ColumnOverrides): { cells: HeaderCell[]; info: ColumnInfo } {
  const raw = headerCells(t);
  const info: ColumnInfo = { columns: [] };
  const cells = raw.map((c, i): HeaderCell => {
    const key = normalizeHeader(c);
    if ((key === '' && i === 0) || key === '#' || key === 'index') return 'index';
    const field = resolveColumn(key, ov);
    info.columns.push({ name: c.replace(/^"|"$/g, '').trim() || `(coluna ${i + 1})`, key, field });
    return field;
  });
  return { cells, info };
}

/** `mm:ss` ou `mm:ss.0`: data_hora truncada pelo Excel. */
const TRUNCATED_TIME = /^\d{1,2}:\d{2}(?:[.,]\d+)?$/;

function rowToEvent(
  cellsIn: string[],
  header: HeaderCell[] | null,
  id: number,
): WafEvent | string {
  let cells = cellsIn;
  const values: Partial<Record<FieldKey, string>> = {};
  const clean = (v: string): string => (v.toLowerCase() === 'null' ? '' : v);

  if (header) {
    if (header[0] !== 'index' && cells.length === header.length + 1 && /^\d+$/.test(cells[0] ?? '')) {
      cells = cells.slice(1);
    }
    if (cells.length > header.length) return `número de colunas (${cells.length}) maior que o do cabeçalho (${header.length}).`;
    header.forEach((key, i) => {
      if (key && key !== 'index' && !(key in values)) values[key] = clean(cells[i] ?? '');
    });
  } else {
    const hasIndex =
      (cells.length === 5 || cells.length === 10) &&
      /^\d+$/.test(cells[0] ?? '') &&
      Number.isFinite(parseTimestamp(cells[1] ?? ''));
    if (hasIndex) cells = cells.slice(1);
    const order = cells.length === 9 ? FULL_ORDER : cells.length === 4 ? REDUCED_ORDER : null;
    if (!order) {
      return `${cells.length} coluna(s) sem cabeçalho. Esperado: 9 (data_hora, action, client_ip, country, method, uri, args, terminatingruleid, user_agent) ou 4 (data_hora, action, uri, terminatingruleid), com índice (#) opcional.`;
    }
    order.forEach((key, i) => { values[key] = clean(cells[i] ?? ''); });
  }

  let timestamp: number | null = null;
  let timeText: string | undefined;
  const tsText = values.timestamp;
  if (tsText !== undefined) {
    if (TRUNCATED_TIME.test(tsText.trim())) {
      // Excel cortou a data (mm:ss.0): mantém a linha, sem timestamp.
      timeText = tsText.trim();
    } else {
      timestamp = parseTimestamp(tsText);
      if (!Number.isFinite(timestamp)) return `data_hora inválida: "${tsText}".`;
    }
  }
  let action = values.action;
  if (action === '') return 'coluna "action" vazia.';
  const status = values.status === undefined ? null : values.status || null;
  if (action === undefined) action = status !== null ? actionFromStatus(status) : NA;

  const f: EventFields = {
    timestamp,
    ...(timeText ? { timeText } : {}),
    action,
    status,
    weight: values.count === undefined ? 1 : Number(values.count) || 0,
    rule: values.rule ?? NA,
    ip: values.ip ?? NA,
    country: values.country ?? NA,
    method: values.method ?? NA,
    uri: values.uri ?? NA,
    args: values.args ?? NA,
    userAgent: values.userAgent ?? NA,
    subRule: values.subRule ?? '',
    matchLocation: values.matchLocation ?? '',
    matchedData: values.matchedData ?? '',
  };
  const raw: Record<string, string> = {};
  for (const key of Object.keys(values) as FieldKey[]) raw[RAW_NAMES[key]] = values[key] ?? '';
  return makeEvent(f, raw, id);
}

const LOOKS_CSV = (t: string): boolean =>
  t.includes(',') && (t[0] === '"' || /^(\d+,)?\d{4}-\d{2}-\d{2}/.test(t) || /^(\d+,)?\d{10,13},/.test(t));

/* ---------- Resumo por IP (tabela com espaços) ---------- */

const SUMMARY_RE =
  /^(?:(\d+)\s+)?(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]+)\s+([A-Za-z]{2}|-|\?)\s+(\d+)\s+(\d+)\s+(\d+)\s*(?:\[(.*)\])?$/;

function toSummary(line: string, id: number): IpSummary | null {
  const m = SUMMARY_RE.exec(line.trim());
  if (!m) return null;
  const ip = m[2] ?? '';
  const country = (m[3] ?? '').toUpperCase();
  const reasons = (m[7] ?? '').split(',').map((r) => r.trim()).filter(Boolean);
  return {
    id,
    rank: m[1] ? Number(m[1]) : null,
    ip,
    country: country === '-' || country === '?' ? '' : country,
    blocked: Number(m[4]),
    allowed: Number(m[5]),
    distinctRoutes: Number(m[6]),
    reasons,
    searchText: ip.toLowerCase(),
  };
}

/* ---------- Resumo por IP (Query 1 do Athena: Hunting) ---------- */

type SummaryKey = 'ip' | 'country' | 'blocked' | 'allowed' | 'routes' | 'reasons';
const SUMMARY_HEADER_KEYS: Record<string, SummaryKey> = {
  ip: 'ip', client_ip: 'ip', clientip: 'ip',
  pais: 'country', country: 'country',
  qtd_ataques_bloqueados: 'blocked',
  qtd_passou_allow: 'allowed',
  rotas_distintas: 'routes',
  motivos_do_block: 'reasons',
};

const isSummaryHeader = (t: string): boolean => {
  const l = t.toLowerCase();
  return l.includes('qtd_ataques_bloqueados') && l.includes('qtd_passou_allow');
};

function parseSummaryHeader(t: string): Array<SummaryKey | 'index' | null> {
  const cells = t.includes('\t') ? splitTsv(t) : t.includes(',') ? splitCsv(t) : t.split(/\s+/);
  return cells.map((c, i) => {
    const name = c.replace(/^"|"$/g, '').trim().toLowerCase();
    if (name === '#' || name === 'index' || (name === '' && i === 0)) return 'index';
    return SUMMARY_HEADER_KEYS[name] ?? null;
  });
}

/** Aceita array formatado `[A, B]`, array JSON `["A","B"]` ou texto separado por vírgula. */
function parseReasons(v: unknown): string[] {
  const items = Array.isArray(v)
    ? v.map((x) => (typeof x === 'string' ? x : String(x ?? '')))
    : typeof v === 'string'
      ? v.trim().replace(/^\[/, '').replace(/\]$/, '').split(',')
      : [];
  return items
    .map((x) => x.trim().replace(/^["']+|["']+$/g, '').trim())
    .filter((x) => x !== '' && x.toLowerCase() !== 'null');
}

function toCount(v: unknown, required: boolean): number {
  if (typeof v === 'number') return Number.isFinite(v) && v >= 0 ? Math.round(v) : NaN;
  const t = typeof v === 'string' ? v.replace(/^"|"$/g, '').trim() : '';
  if (t === '' || t.toLowerCase() === 'null') return required ? NaN : 0;
  const n = Number(t);
  return Number.isFinite(n) && n >= 0 ? Math.round(n) : NaN;
}

function makeSummary(
  v: Partial<Record<SummaryKey, unknown>>,
  id: number,
): IpSummary | string {
  const ip = asString(v.ip).replace(/^"|"$/g, '').trim();
  if (!ip || ip.toLowerCase() === 'null') return 'coluna "ip" vazia.';
  const blocked = toCount(v.blocked, true);
  const allowed = toCount(v.allowed, true);
  const routes = toCount(v.routes, false);
  if (Number.isNaN(blocked)) return 'valor inválido em "qtd_ataques_bloqueados".';
  if (Number.isNaN(allowed)) return 'valor inválido em "qtd_passou_allow".';
  if (Number.isNaN(routes)) return 'valor inválido em "rotas_distintas".';
  const c = asString(v.country).replace(/^"|"$/g, '').trim().toUpperCase();
  const country = c === '-' || c === '?' || c === 'NULL' || c === 'N/A' ? '' : c;
  return {
    id, rank: null, ip, country, blocked, allowed, distinctRoutes: routes,
    reasons: parseReasons(v.reasons), searchText: ip.toLowerCase(),
  };
}

function rowToSummary(cellsIn: string[], header: Array<SummaryKey | 'index' | null>, id: number): IpSummary | string {
  let cells = cellsIn;
  if (header[0] !== 'index' && cells.length === header.length + 1 && /^\d+$/.test(cells[0] ?? '')) cells = cells.slice(1);
  if (cells.length > header.length) {
    // Array sem aspas (`[A, B]`) vira várias células: reagrupa na última coluna, se for a de motivos.
    if (header[header.length - 1] !== 'reasons') return `número de colunas (${cells.length}) maior que o do cabeçalho (${header.length}).`;
    cells = [...cells.slice(0, header.length - 1), cells.slice(header.length - 1).join(',')];
  }
  const values: Partial<Record<SummaryKey, string>> = {};
  header.forEach((key, i) => {
    if (key && key !== 'index') values[key] = cells[i] ?? '';
  });
  return makeSummary(values, id);
}

/** Retorna null se o objeto não tiver o formato da Query 1. */
function jsonToSummary(value: unknown, id: number): IpSummary | string | null {
  if (!isRecord(value)) return null;
  const v: Partial<Record<SummaryKey, unknown>> = {};
  for (const [k, val] of Object.entries(value)) {
    const key = SUMMARY_HEADER_KEYS[k.toLowerCase()];
    if (key) v[key] = val;
  }
  if (!('blocked' in v) || !('allowed' in v) || !('ip' in v)) return null;
  return makeSummary(v, id);
}

/* ---------- Entrada principal ---------- */

function tryParse(text: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(text) as unknown };
  } catch {
    return { ok: false };
  }
}

function presenceOf(events: readonly WafEvent[], weighted: boolean): ColumnPresence {
  const real = (v: string): boolean => v !== '' && v !== NA;
  return {
    ip: events.some((e) => real(e.clientIp)),
    timestamp: events.some((e) => e.timestamp !== null),
    uri: events.some((e) => real(e.uri)),
    action: events.some((e) => e.action !== NA),
    status: events.some((e) => e.status !== null),
    method: events.some((e) => real(e.httpMethod)),
    count: weighted,
  };
}

/** `overrides` = mapeamento manual de colunas (nome normalizado -> campo, null = ignorar). */
export function parseWafLogs(input: string, overrides: ColumnOverrides = {}): ParseResult {
  const meta: { weighted: boolean; columns: ColumnInfo | null } = { weighted: false, columns: null };
  const result = parseInner(input, overrides, meta);
  result.present = presenceOf(result.events, meta.weighted);
  result.columns = meta.columns;
  if (result.events.length > 0 && result.summaries.length > 0) {
    result.warnings.push({
      line: 0, kind: 'schema',
      message: `Formato misto: ${result.summaries.length} linha(s) de resumo por IP ignorada(s), pois há eventos na entrada.`,
      snippet: '',
    });
    result.summaries.length = 0;
  }
  applyBehaviors(result.events);
  return result;
}

function parseInner(input: string, ov: ColumnOverrides, meta: { weighted: boolean; columns: ColumnInfo | null }): ParseResult {
  const empty = (): ColumnPresence => ({ ip: false, timestamp: false, uri: false, action: false, status: false, method: false, count: false });
  const text = input.replace(/^\uFEFF/, '').trim();
  const events: WafEvent[] = [];
  const warnings: ParseWarning[] = [];
  const summaries: IpSummary[] = [];
  if (!text) return { events, summaries, warnings, totalLines: 0, present: empty(), columns: null };

  let nextId = 0;
  const addJson = (value: unknown, line: number, raw: string): void => {
    const sm = jsonToSummary(value, summaries.length);
    if (sm !== null) {
      if (typeof sm === 'string') warnings.push({ line, kind: 'schema', message: `Resumo ignorado: ${sm}`, snippet: snippet(raw) });
      else summaries.push(sm);
      return;
    }
    const ev = jsonToEvent(value, nextId);
    if (ev) {
      events.push(ev);
      nextId++;
    } else {
      warnings.push({
        line, kind: 'schema',
        message: 'Evento ignorado: faltam "timestamp" numérico ou "action" textual.',
        snippet: snippet(raw),
      });
    }
  };

  // Documento JSON inteiro (array ou objeto único).
  const first = text[0];
  if (first === '[' || first === '{') {
    const whole = tryParse(text);
    if (whole.ok) {
      if (Array.isArray(whole.value)) {
        whole.value.forEach((item, i) => addJson(item, i + 1, JSON.stringify(item) ?? ''));
        return { events, summaries, warnings, totalLines: whole.value.length, present: empty(), columns: null };
      }
      addJson(whole.value, 1, text);
      return { events, summaries, warnings, totalLines: 1, present: empty(), columns: null };
    }
  }

  // Linha a linha: JSONL, CSV/TSV do Athena e resumo por IP.
  let header: HeaderCell[] | null = null;
  let skipRows = false;
  let truncatedWarned = false;
  const setHeader = (t: string, lineNo: number): void => {
    const parsed = parseHeader(t, ov);
    header = parsed.cells;
    if (!meta.columns) {
      meta.columns = parsed.info;
      meta.weighted = parsed.cells.includes('count');
    }
    skipRows = !parsed.cells.some((c) => c !== null && c !== 'index');
    if (skipRows) {
      warnings.push({
        line: lineNo, kind: 'schema',
        message: 'Nenhuma coluna reconhecida no cabeçalho. Use "Mapear colunas" para indicar o que cada coluna representa.',
        snippet: snippet(t),
      });
    }
  };
  let summaryHeader: Array<SummaryKey | 'index' | null> | null = null;
  let counted = 0;
  text.split(/\r?\n/).forEach((line, i) => {
    const t = line.trim();
    if (!t) return;
    const lineNo = i + 1;

    if (t[0] === '{' || t[0] === '[') {
      counted++;
      const r = tryParse(t);
      if (r.ok) addJson(r.value, lineNo, t);
      else warnings.push({ line: lineNo, kind: 'json', message: 'JSON inválido: linha ignorada.', snippet: snippet(t) });
      return;
    }
    if (isSummaryHeader(t)) {
      summaryHeader = parseSummaryHeader(t);
      return;
    }
    if (isHeaderLine(t, ov)) {
      setHeader(t, lineNo);
      return;
    }
    if (t[0] === '#') return;
    if (counted === 0 && !header && !summaryHeader && looksLikeUnknownHeader(t)) {
      setHeader(t, lineNo);
      return;
    }
    counted++;
    if (skipRows) return;

    const sm = toSummary(t, summaries.length);
    if (sm) {
      summaries.push(sm);
      return;
    }

    if (summaryHeader && (line.includes('\t') || t.includes(','))) {
      const cols = line.includes('\t') ? splitTsv(line.replace(/\r$/, '')) : splitCsv(t);
      const r = rowToSummary(cols, summaryHeader, summaries.length);
      if (typeof r === 'string') warnings.push({ line: lineNo, kind: 'schema', message: `Linha de resumo ignorada: ${r}`, snippet: snippet(t) });
      else summaries.push(r);
      return;
    }

    let cells: string[] | null = null;
    if (line.includes('\t')) cells = splitTsv(line.replace(/\r$/, ''));
    else if (header && (t.includes(',') || (header as HeaderCell[]).length === 1)) cells = splitCsv(t);
    else if (LOOKS_CSV(t)) cells = splitCsv(t);
    if (cells) {
      const res = rowToEvent(cells, header, nextId);
      if (typeof res === 'string') {
        warnings.push({ line: lineNo, kind: 'schema', message: `Linha tabular ignorada: ${res}`, snippet: snippet(t) });
      } else {
        if (res.timeText !== undefined && !truncatedWarned) {
          truncatedWarned = true;
          warnings.push({
            line: 0, kind: 'schema',
            message: 'data_hora truncado no formato mm:ss.0; timeline desativada.',
            snippet: res.timeText,
          });
        }
        events.push(res);
        nextId++;
      }
      return;
    }
    warnings.push({ line: lineNo, kind: 'json', message: 'Formato não reconhecido: linha ignorada.', snippet: snippet(t) });
  });

  return { events, summaries, warnings, totalLines: counted, present: empty(), columns: null };
}
