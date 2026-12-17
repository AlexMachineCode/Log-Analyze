import { copyText } from '../clipboard.ts';
import { h, icon, sectionHead } from '../dom.ts';
import { formatNumber } from '../format.ts';
import { ALL_PRESENT, FIELD_LABEL } from '../columns.ts';
import { EMPTY_FILTERS } from '../filters.ts';
import { parseWafLogs } from '../parser.ts';
import { describeRange, huntingQuery, investigateQuery, PERIOD_LABEL, resolveRange } from '../athena.ts';
import type { PartitionRange, QueryPeriod } from '../athena.ts';
import { generateSampleLogs } from '../sample.ts';
import type { Store } from '../store.ts';
import type { ColumnField, ColumnInfo, ColumnOverrides } from '../types.ts';

const ALLOWED_EXT = ['.json', '.jsonl', '.log', '.txt', '.csv', '.tsv'];
const MAX_BYTES = 50 * 1024 * 1024;
const MAX_TEXTAREA_BYTES = 2 * 1024 * 1024;

export function mountInputPanel(root: HTMLElement, store: Store): void {
  // Fonte dos logs, mantida apenas em memória (não persistida).
  let source = '';
  let collapsed = false;
  // Mapeamento manual de colunas. Vale só para a fonte atual (zera quando o conteúdo muda).
  let overrides: ColumnOverrides = {};
  let analyzedSource = '';

  const textarea = h('textarea', {
    id: 'log-input',
    rows: '8',
    spellcheck: 'false',
    placeholder: 'Cole aqui o resultado da Query 1 (Hunting) ou da Query 2 (logs de um IP) do Athena (CSV/TSV/JSON), ou JSON/JSONL do AWS WAF, ou solte arquivos nesta área.',
  });
  const status = h('p', { class: 'status', role: 'status', 'aria-live': 'polite' });
  const fileInput = h('input', { type: 'file', multiple: '', accept: ALLOWED_EXT.join(','), hidden: '' });

  const btn = (label: string, cls: string): HTMLButtonElement =>
    h('button', { type: 'button', class: cls }, label);
  const analyzeBtn = btn('Analisar', 'btn primary');
  const sampleBtn = btn('Gerar Logs AWS WAF de Exemplo', 'btn');
  const uploadBtn = btn('Carregar arquivo', 'btn');
  const clearBtn = btn('Limpar', 'btn danger');
  const collapseBtn = btn('Recolher', 'btn');
  const newBtn = btn('Novo / Colar outros logs', 'btn primary');
  const loadedInfo = h('span', { class: 'loaded-info', role: 'status' });
  const compact = h('div', { class: 'panel compact-input' }, h('span', { class: 'status-dot ok', 'aria-hidden': 'true' }), loadedInfo, newBtn);

  const setStatus = (msg: string): void => { status.textContent = msg; };

  const analyze = (): void => {
    const text = source;
    if (!text.trim()) {
      setStatus('Nada para analisar. Cole logs, carregue um arquivo ou gere o exemplo.');
      return;
    }
    if (text.length > MAX_BYTES) {
      setStatus('Entrada acima de 50 MB. Divida o arquivo e tente novamente.');
      return;
    }
    const t0 = performance.now();
    if (text !== analyzedSource) overrides = {};
    analyzedSource = text;
    const res = parseWafLogs(text, overrides);
    store.setState({
      present: res.present,
      columns: res.columns,
      events: res.events,
      summaries: res.summaries,
      warnings: res.warnings,
      totalLines: res.totalLines,
      analyzed: true,
      filters: EMPTY_FILTERS,
      page: 0,
      expanded: new Set(),
      tab: 'dossier',
      dossierAction: 'ALL',
      selectedIp: null,
    });
    collapsed = res.events.length > 0 || res.summaries.length > 0;
    syncLayout();
    setStatus(
      `Análise concluída em ${Math.round(performance.now() - t0)} ms: ${res.summaries.length > 0 ? `${res.summaries.length} IP(s) no resumo` : `${res.events.length} evento(s) válido(s)`}, ${res.warnings.length} aviso(s).`,
    );
  };

  const setSource = (text: string, note: string): void => {
    const replaced = source.trim() !== '' || store.getState().analyzed;
    source = text;
    if (text.length <= MAX_TEXTAREA_BYTES) {
      textarea.value = text;
    } else {
      textarea.value = '';
      note += ' Conteúdo grande mantido em memória (não exibido na caixa de texto).';
    }
    analyze();
    if (replaced) note += ' O conteúdo anterior foi substituído.';
    setStatus(`${note} ${status.textContent ?? ''}`.trim());
  };

  const loadFiles = async (files: FileList | File[]): Promise<void> => {
    const accepted: File[] = [];
    const skipped: string[] = [];
    for (const f of Array.from(files)) {
      const lower = f.name.toLowerCase();
      if (ALLOWED_EXT.some((e) => lower.endsWith(e))) accepted.push(f);
      else skipped.push(f.name);
    }
    const warn = skipped.length ? `Arquivo(s) ignorado(s) por extensão não suportada: ${skipped.join(', ')}.` : '';
    if (accepted.length === 0) {
      setStatus(warn || 'Nenhum arquivo selecionado.');
      return;
    }
    if (accepted.reduce((s, f) => s + f.size, 0) > MAX_BYTES) {
      setStatus('Arquivos somam mais de 50 MB. Divida-os e tente novamente.');
      return;
    }
    try {
      const texts = await Promise.all(accepted.map((f) => f.text()));
      setSource(texts.join('\n'), `${accepted.length} arquivo(s) carregado(s). ${warn}`.trim());
    } catch {
      setStatus('Não foi possível ler o(s) arquivo(s).');
    }
  };

  textarea.addEventListener('input', () => { source = textarea.value; });
  analyzeBtn.addEventListener('click', () => {
    source = textarea.value || source;
    analyze();
  });
  sampleBtn.addEventListener('click', () => setSource(generateSampleLogs(), 'Exemplo gerado.'));
  uploadBtn.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', () => {
    if (fileInput.files) void loadFiles(fileInput.files);
    fileInput.value = '';
  });
  clearBtn.addEventListener('click', () => {
    source = '';
    analyzedSource = '';
    overrides = {};
    textarea.value = '';
    store.setState({
      events: [], summaries: [], warnings: [], totalLines: 0, analyzed: false, present: ALL_PRESENT, columns: null,
      filters: EMPTY_FILTERS, page: 0, expanded: new Set(), tab: 'dossier', dossierAction: 'ALL', selectedIp: null,
    });
    collapsed = false;
    syncLayout();
    setStatus('Entrada, resultados, filtros e avisos foram limpos.');
  });

  const zone = h('div', { class: 'dropzone' },
    h('div', { class: 'dz-top' },
      h('span', { class: 'dz-icon' }, icon('upload', 22)),
      h('div', null,
        h('strong', null, 'Cole o resultado da consulta ou arraste arquivos aqui'),
        h('span', { class: 'dz-formats mono' }, '.csv  .tsv  .json  .jsonl  .log  .txt'))),
    textarea);
  zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('dragging'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragging'));
  zone.addEventListener('drop', (e) => {
    e.preventDefault();
    zone.classList.remove('dragging');
    if (e.dataTransfer?.files.length) void loadFiles(e.dataTransfer.files);
  });

  /* ---------- Janela temporal das queries ---------- */
  const periodSel = h('select', { id: 'q-period', class: 'compact-select', 'aria-label': 'Período das queries do Athena' },
    ...(Object.keys(PERIOD_LABEL) as QueryPeriod[]).map((k) => h('option', { value: k }, PERIOD_LABEL[k])));
  const fromIn = h('input', { id: 'q-from', type: 'datetime-local', class: 'compact-input-dt', 'aria-label': 'Início do período (fuso local)' });
  const toIn = h('input', { id: 'q-to', type: 'datetime-local', class: 'compact-input-dt', 'aria-label': 'Fim do período (fuso local)' });
  const rangeInfo = h('span', { class: 'range-info mono', 'aria-live': 'polite' });
  const customBox = h('span', { class: 'custom-range' }, fromIn, toIn);
  const win = (): ReturnType<Store['getState']>['queryWindow'] => store.getState().queryWindow;
  const syncWindow = (): void => {
    const w = win();
    periodSel.value = w.period;
    customBox.hidden = w.period !== 'custom';
    if (document.activeElement !== fromIn) fromIn.value = w.from;
    if (document.activeElement !== toIn) toIn.value = w.to;
    const r = resolveRange(w);
    rangeInfo.textContent = describeRange(r);
    rangeInfo.classList.toggle('invalid', typeof r === 'string');
  };
  periodSel.addEventListener('change', () => store.setState({ queryWindow: { ...win(), period: periodSel.value as QueryPeriod } }));
  fromIn.addEventListener('change', () => store.setState({ queryWindow: { ...win(), from: fromIn.value } }));
  toIn.addEventListener('change', () => store.setState({ queryWindow: { ...win(), to: toIn.value } }));

  const queryBtn = (label: string, build: (r: PartitionRange) => string | null): HTMLButtonElement => {
    const b = btn(label, 'btn ghost small');
    b.prepend(icon('copy', 13));
    b.addEventListener('click', () => {
      const r = resolveRange(win());
      const text = typeof r === 'string' ? null : build(r);
      const reset = (): void => b.replaceChildren(icon('copy', 13), label);
      if (text === null) {
        setStatus(typeof r === 'string' ? r : 'Não foi possível gerar a query.');
        b.replaceChildren(icon('copy', 13), 'Período inválido');
        window.setTimeout(reset, 2000);
        return;
      }
      void copyText(text).then((ok) => {
        b.replaceChildren(icon(ok ? 'check' : 'copy', 13), ok ? 'Query copiada' : 'Falha ao copiar');
        window.setTimeout(reset, 2000);
      });
    });
    return b;
  };
  const queryBtns = h('div', { class: 'query-tools' },
    h('div', { class: 'window-picker' },
      h('label', { for: 'q-period', class: 'window-label' }, 'Período'), periodSel, customBox, rangeInfo),
    h('div', { class: 'query-btns' },
      queryBtn('Copiar Query 1: Hunting (Top IPs)', (r) => huntingQuery(r)),
      queryBtn('Copiar Query 2: Investigar IP', (r) => investigateQuery(r))));

  const full = h('section', { class: 'panel', 'aria-labelledby': 'input-title' },
    sectionHead('upload', 'Importar logs', 'Resultado da Query 1 (ranking de IPs) ou da Query 2 (logs de um IP)', queryBtns, 'input-title', 'h2'),
    h('label', { for: 'log-input', class: 'sr-only' }, 'Logs do AWS WAF'),
    zone,
    h('div', { class: 'actions' }, analyzeBtn, sampleBtn, uploadBtn, clearBtn, collapseBtn, fileInput),
    h('details', { class: 'formats' },
      h('summary', null, 'Formatos aceitos e observações'),
      h('p', { class: 'hint' }, 'Nenhuma coluna é obrigatória: o CSV/TSV com cabeçalho é aceito com pelo menos uma coluna reconhecida (ip, timestamp/data_hora, uri, action, status, method, count e sinônimos; também args, user_agent, country, terminatingruleid, sub_regra, match_location, matched_data). Com coluna de contagem (count, total, qtd, hits...) cada linha vale esse número; sem ela, cada linha vale 1. Colunas com outro nome podem ser mapeadas manualmente após a análise. Sem action, o status HTTP define Block (403) e Allow (2xx/3xx). Sem cabeçalho: 9 colunas (data_hora, action, client_ip, country, method, uri, args, terminatingruleid, user_agent) ou 4 (data_hora, action, uri, terminatingruleid). Detecção automática: JSON/JSONL do AWS WAF, CSV do Athena (aspas duplas), tabela TSV copiada do console (com ou sem #) e resumo agregado por IP (Query 1: ip, pais, qtd_ataques_bloqueados, qtd_passou_allow, rotas_distintas, motivos_do_block, com motivos como [RegraA, RegraB] ou separados por vírgula, em CSV, TSV ou JSON). Datas sem fuso são lidas como UTC. Novo conteúdo substitui o atual. Nas queries, as datas seguem o período escolhido (partições em UTC). Ajuste o nome da tabela e, na Query 2, o IP alvo.')),
    status,
  );

  /* ---------- Mapeamento manual de colunas ---------- */
  const FIELDS = (Object.keys(FIELD_LABEL) as ColumnField[]);
  const mapBody = h('div', { class: 'colmap-grid' });
  const mapSummary = h('summary', null);
  const mapApply = btn('Reanalisar com este mapeamento', 'btn primary small');
  const mapBox = h('details', { class: 'panel colmap' },
    mapSummary,
    h('p', { class: 'hint' }, 'Indique o que cada coluna do CSV representa. Escolha "Ignorar" para colunas que não correspondem a nenhum campo.'),
    mapBody, h('div', { class: 'actions' }, mapApply));
  mapBox.hidden = true;
  const mapSelects: Array<{ key: string; sel: HTMLSelectElement }> = [];
  let mapFor: ColumnInfo | null = null;
  const renderMap = (): void => {
    const info = store.getState().columns;
    if (info === mapFor) return;
    mapFor = info;
    mapSelects.length = 0;
    mapBody.replaceChildren();
    const unknown = info ? info.columns.filter((c) => c.field === null && !(c.key in overrides)).length : 0;
    mapBox.hidden = !info || info.columns.length === 0 || (unknown === 0 && Object.keys(overrides).length === 0);
    if (!info || mapBox.hidden) return;
    mapBox.open = unknown > 0;
    mapSummary.textContent = unknown > 0
      ? `⚠ ${unknown} coluna(s) não reconhecida(s). Mapear colunas manualmente`
      : 'Mapear colunas manualmente';
    info.columns.forEach((c, i) => {
      const id = `colmap-${i}`;
      const sel = h('select', { id, class: 'compact-select' },
        h('option', { value: '' }, 'Ignorar'),
        ...FIELDS.map((f) => h('option', { value: f }, FIELD_LABEL[f])));
      sel.value = c.field ?? '';
      mapSelects.push({ key: c.key, sel });
      mapBody.append(h('div', { class: 'field' }, h('label', { for: id, class: 'mono' }, c.name), sel));
    });
  };
  mapApply.addEventListener('click', () => {
    const next: ColumnOverrides = {};
    for (const { key, sel } of mapSelects) next[key] = sel.value === '' ? null : (sel.value as ColumnField);
    overrides = next;
    mapFor = null;
    analyzedSource = source;
    analyze();
  });

  root.append(full, compact, mapBox);

  function syncLayout(): void {
    const st = store.getState();
    const loaded = st.analyzed && (st.events.length > 0 || st.summaries.length > 0);
    if (!loaded) collapsed = false;
    full.hidden = collapsed;
    compact.hidden = !collapsed;
    collapseBtn.hidden = !loaded;
    const n = st.summaries.length > 0 ? `${formatNumber(st.summaries.length)} IP(s) no resumo` : `${formatNumber(st.events.length)} evento(s) carregado(s)`;
    loadedInfo.textContent = `${n}${st.warnings.length ? ` · ${formatNumber(st.warnings.length)} aviso(s)` : ''}`;
  }
  newBtn.addEventListener('click', () => {
    collapsed = false;
    syncLayout();
    textarea.focus();
  });
  collapseBtn.addEventListener('click', () => {
    collapsed = true;
    syncLayout();
  });
  store.subscribe(() => { syncLayout(); syncWindow(); renderMap(); });
  syncLayout();
  syncWindow();
}

