import { DEFAULT_WINDOW } from './athena.ts';
import type { QueryWindow } from './athena.ts';
import { applyFilters, applySummaryFilters, EMPTY_FILTERS } from './filters.ts';
import { buildDossier } from './dossier.ts';
import { computeMetrics, computeSummaryMetrics } from './metrics.ts';
import type { Dossier } from './dossier.ts';
import type {
  Filters, IpRankMode, IpSummary, Metrics, ParseWarning, SortDir, SummaryMetrics, SummarySortKey, TimeZoneMode, WafEvent,
} from './types.ts';

export type DossierAction = 'ALL' | 'BLOCK' | 'ALLOW';

export interface AppState {
  events: WafEvent[];
  summaries: IpSummary[];
  summarySort: { key: SummarySortKey; dir: SortDir };
  warnings: ParseWarning[];
  totalLines: number;
  analyzed: boolean;
  filters: Filters;
  ipRankMode: IpRankMode;
  tz: TimeZoneMode;
  tab: 'dossier' | 'events';
  queryWindow: QueryWindow;
  dossierAction: DossierAction;
  sortDir: SortDir;
  page: number;
  expanded: ReadonlySet<number>;
}

export interface Store {
  getState(): AppState;
  setState(partial: Partial<AppState>): void;
  subscribe(fn: () => void): void;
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
    analyzed: false,
    filters: EMPTY_FILTERS,
    ipRankMode: 'active',
    tz: 'local',
    tab: 'dossier',
    queryWindow: DEFAULT_WINDOW,
    dossierAction: 'ALL',
    sortDir: 'desc',
    page: 0,
    expanded: new Set(),
  };
  const listeners: Array<() => void> = [];

  let memoKey: { events: WafEvent[]; filters: Filters } | null = null;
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
    if (memoKey && memoKey.events === state.events && memoKey.filters === state.filters) return;
    memoKey = { events: state.events, filters: state.filters };
    memoFiltered = applyFilters(state.events, state.filters);
    memoMetrics = computeMetrics(memoFiltered);
  };

  return {
    getState: () => state,
    setState(partial) {
      state = { ...state, ...partial };
      for (const fn of listeners) fn();
    },
    subscribe: (fn) => void listeners.push(fn),
    filtered: () => (refresh(), memoFiltered),
    metrics: () => (refresh(), memoMetrics),
    filteredSummaries: () => (refreshSummary(), sFiltered),
    summaryMetrics: () => (refreshSummary(), sMetrics),
    dossier() {
      if (!dVal || dKey !== state.events) {
        dKey = state.events;
        dVal = buildDossier(state.events);
      }
      return dVal;
    },
    isSummaryMode: () => state.summaries.length > 0 && state.events.length === 0,
  };
}
