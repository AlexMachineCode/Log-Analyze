import type { TimeZoneMode } from './types.ts';

const dtf = new Intl.DateTimeFormat('pt-BR', {
  day: '2-digit', month: '2-digit', year: 'numeric',
  hour: '2-digit', minute: '2-digit', second: '2-digit',
});
const dtfUtc = new Intl.DateTimeFormat('pt-BR', {
  day: '2-digit', month: '2-digit', year: 'numeric',
  hour: '2-digit', minute: '2-digit', second: '2-digit', timeZone: 'UTC',
});
const nf = new Intl.NumberFormat('pt-BR');
const pf = new Intl.NumberFormat('pt-BR', { minimumFractionDigits: 1, maximumFractionDigits: 1 });

export const formatDate = (ms: number, tz: TimeZoneMode = 'local'): string =>
  (tz === 'utc' ? dtfUtc : dtf).format(new Date(ms));
export const formatNumber = (n: number): string => nf.format(n);
export const formatPercent = (n: number): string => `${pf.format(n)}%`;

const pad = (n: number): string => String(n).padStart(2, '0');

/** Converte epoch ms para o valor de um input datetime-local, no fuso escolhido. */
export function toLocalInput(ms: number | null, tz: TimeZoneMode = 'local'): string {
  if (ms === null) return '';
  const d = new Date(ms);
  if (tz === 'utc') {
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}T${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  }
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** Interpreta o valor de um input datetime-local no fuso escolhido. */
export function fromLocalInput(value: string, tz: TimeZoneMode = 'local'): number {
  return tz === 'utc' ? Date.parse(`${value}Z`) : new Date(value).getTime();
}

/** Rótulo do fuso local do navegador: "BRT" para UTC-3, senão "GMT±n". */
export function localTzLabel(): string {
  const off = -new Date().getTimezoneOffset();
  if (off === -180) return 'BRT';
  const sign = off < 0 ? '-' : '+';
  const abs = Math.abs(off);
  const hh = Math.floor(abs / 60);
  const mm = abs % 60;
  return `GMT${sign}${hh}${mm ? `:${pad(mm)}` : ''}`;
}

export const tzLabel = (tz: TimeZoneMode): string => (tz === 'utc' ? 'UTC' : localTzLabel());

export function formatDuration(ms: number): string {
  const s = Math.floor(ms / 1000);
  if (s < 1) return 'menos de 1 s';
  const d = Math.floor(s / 86400);
  const hh = Math.floor((s % 86400) / 3600);
  const mm = Math.floor((s % 3600) / 60);
  const ss = s % 60;
  if (d > 0) return `${d} d ${hh} h`;
  if (hh > 0) return `${hh} h ${pad(mm)} min`;
  if (mm > 0) return `${mm} min ${pad(ss)} s`;
  return `${ss} s`;
}

const timeFmt = (tz: TimeZoneMode, withDate: boolean, withSeconds: boolean): Intl.DateTimeFormat =>
  new Intl.DateTimeFormat('pt-BR', {
    ...(withDate ? { day: '2-digit', month: '2-digit' } : {}),
    hour: '2-digit', minute: '2-digit', ...(withSeconds ? { second: '2-digit' } : {}),
    ...(tz === 'utc' ? { timeZone: 'UTC' } : {}),
  });

/** Rótulo curto de eixo: hora (e data quando a janela passa de 1 dia). */
export function formatAxisTime(ms: number, tz: TimeZoneMode, withDate: boolean, withSeconds: boolean): string {
  return timeFmt(tz, withDate, withSeconds).format(new Date(ms));
}

/** Duração compacta: "2h 10m", "5m 03s", "45s". */
export function formatDurationShort(ms: number): string {
  const s = Math.floor(ms / 1000);
  if (s < 1) return '<1s';
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${pad(s % 60)}s`;
  return `${s}s`;
}

/** Tamanho de intervalo: "30 s", "5 min", "3 h", "1 d". */
export function formatInterval(ms: number): string {
  if (ms < 60_000) return `${Math.round(ms / 1000)} s`;
  if (ms < 3_600_000) return `${Math.round(ms / 60_000)} min`;
  if (ms < 86_400_000) return `${Math.round(ms / 3_600_000)} h`;
  return `${Math.round(ms / 86_400_000)} d`;
}

const part = (ms: number, tz: TimeZoneMode, opts: Intl.DateTimeFormatOptions): string =>
  new Intl.DateTimeFormat('pt-BR', { ...opts, hourCycle: 'h23', ...(tz === 'utc' ? { timeZone: 'UTC' } : {}) }).format(new Date(ms));

/**
 * Janela compacta. Mesmo dia: "14/12/2026 • 10:01:02 → 12:12:01 (2h 10m)".
 * Dias diferentes: "14/12 10:01 → 15/12 12:12 (26h 11m)".
 */
export function formatWindow(min: number, max: number, tz: TimeZoneMode): string {
  const day = (ms: number): string => part(ms, tz, { day: '2-digit', month: '2-digit', year: 'numeric' });
  const dur = formatDurationShort(max - min);
  if (day(min) === day(max)) {
    const t = (ms: number): string => part(ms, tz, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    return `${day(min)} • ${t(min)} → ${t(max)} (${dur})`;
  }
  const dm = (ms: number): string => part(ms, tz, { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' }).replace(', ', ' ');
  return `${dm(min)} → ${dm(max)} (${dur})`;
}
