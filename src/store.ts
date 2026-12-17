import { ALL_PRESENT } from './columns.ts';
import { DEFAULT_WINDOW } from './athena.ts';
import type { QueryWindow } from './athena.ts';
import { applyFilters, applySummaryFilters, EMPTY_FILTERS } from './filters.ts';
import { buildDossier } from './dossier.ts';
import { computeMetrics, computeSummaryMetrics } from './metrics.ts';
import { buildIpRows } from './risk.ts';
import type { Dossier } from './dossier.ts';
import type { IpRow } from './risk.ts';
import type {
  ColumnInfo, ColumnPresence, Filters, IpRankMode, IpSummary, Metrics, ParseWarning, SortDir, SummaryMetrics, SummarySortKey, TimeZoneMode, WafEvent,
} from './types.ts';

export type DossierAction = 'ALL' | 'BLOCK' | 'ALLOW';

export interface AppState {
  events: WafEvent[];
  summaries: IpSummary[];
  summarySort: { key: SummarySortKey; dir: SortDir };
  warnings: ParseWarning[];
  totalLines: number;
  /** Colunas presentes nos dados carregados. */
  present: ColumnPresence;
  /** Cabeçalho tabular detectado, base do mapeamento manual. */
  columns: ColumnInfo | null;
  analyzed: boolean;
  filters: Filters;
  ipRankMode: IpRankMode;
  tz: TimeZoneMode;
  tab: 'dossier' | 'events';
  queryWindow: QueryWindow;
  dossierAction: DossierAction;
  /** IP escolhido para o dossiê e a tabela de eventos. null = todos os IPs. */
  selectedIp: string | null;
  sortDir: SortDir;
  page: number;
  expanded: ReadonlySet<number>;
}

export interface Store {
  getState(): AppState;
  setState(partial: Partial<AppState>): void;
  subscribe(fn: () => void): void;
  /** Eventos do IP selecionado (todos, se nenhum). */
  scopedEvents(): WafEvent[];
  /** Um registro por IP, com risco individual. */
  ipRows(): IpRow[];
  filtered(): WafEvent[];
  metrics(): Metrics;
  filteredSummaries(): IpSummary[];
  summaryMetrics(): SummaryMetrics;
  isSummaryMode(): boolean;
  dossier(): Dossier;
}

export function createStore(): Store {
  let state: AppState = {
    events: [],
    summaries: [],
    summarySort: { key: 'blocked', dir: 'desc' },
    warnings: [],
    totalLines: 0,
    present: ALL_PRESENT,
    columns: null,
    analyzed: false,
    filters: EMPTY_FILTERS,
    ipRankMode: 'active',
    tz: 'local',
    tab: 'dossier',
    queryWindow: DEFAULT_WINDOW,
    dossierAction: 'ALL',
    selectedIp: null,
    sortDir: 'desc',
    page: 0,
    expanded: new Set(),
  };
  const listeners: Array<() => void> = [];

  let scopeKey: { events: WafEvent[]; ip: string | null } | null = null;
  let scoped: WafEvent[] = [];
  const refreshScope = (): void => {
    if (scopeKey && scopeKey.events === state.events && scopeKey.ip === state.selectedIp) return;
    scopeKey = { events: state.events, ip: state.selectedIp };
    const ip = state.selectedIp;
    scoped = ip === null ? state.events : state.events.filter((e) => e.clientIp === ip);
  };
  let rowsKey: WafEvent[] | null = null;
  let rows: IpRow[] = [];

  let memoKey: { scope: WafEvent[]; filters: Filters } | null = null;
  let memoFiltered: WafEvent[] = [];
  let memoMetrics: Metrics = computeMetrics([]);

  let sKey: { summaries: IpSummary[]; filters: Filters } | null = null;
  let sFiltered: IpSummary[] = [];
  let sMetrics: SummaryMetrics = computeSummaryMetrics([]);
  const refreshSummary = (): void => {
    if (sKey && sKey.summaries === state.summaries && sKey.filters === state.filters) return;
    sKey = { summaries: state.summaries, filters: state.filters };
    sFiltered = applySummaryFilters(state.summaries, state.filters);
    sMetrics = computeSummaryMetrics(sFiltered);
  };

  let dKey: WafEvent[] | null = null;
  let dVal: Dossier | null = null;

  const refresh = (): void => {
    refreshScope();
    if (memoKey && memoKey.scope === scoped && memoKey.filters === state.filters) return;
    memoKey = { scope: scoped, filters: state.filters };
    memoFiltered = applyFilters(scoped, state.filters);
    memoMetrics = computeMetrics(memoFiltered, state.present);
  };

  return {
    getState: () => state,
    setState(partial) {
      state = { ...state, ...partial };
      for (const fn of listeners) fn();
    },
    subscribe: (fn) => void listeners.push(fn),
    scopedEvents: () => (refreshScope(), scoped),
    ipRows() {
      if (rowsKey !== state.events) {
        rowsKey = state.events;
        rows = buildIpRows(state.events, state.present);
      }
      return rows;
    },
    filtered: () => (refresh(), memoFiltered),
    metrics: () => (refresh(), memoMetrics),
    filteredSummaries: () => (refreshSummary(), sFiltered),
    summaryMetrics: () => (refreshSummary(), sMetrics),
    dossier() {
      refreshScope();
      if (!dVal || dKey !== scoped) {
        dKey = scoped;
        dVal = buildDossier(scoped, state.present);
      }
      return dVal;
    },
    isSummaryMode: () => state.summaries.length > 0 && state.events.length === 0,
  };
}
