# Design: Analisador de Logs AWS WAF

## Visão geral

SPA estática em Vite + TypeScript estrito, sem framework e sem bibliotecas de UI ou gráficos. O ponto de entrada é `src/main.ts`, que monta a interface em `#app`. A lógica de domínio (parser, filtros, métricas, amostras) é composta por funções puras, sem DOM. A camada de UI é separada e usa apenas APIs do DOM.

```
Entrada (texto/arquivos)
   └─> parseWafLogs(text) ──> { events: WafEvent[], warnings: ParseWarning[] }
            └─> estado (store)
                    └─> applyFilters(events, filters) ──> WafEvent[]
                            ├─> computeMetrics(filtered) ──> Dashboard
                            └─> sort + paginação ──> Tabela
```

## Estrutura de arquivos

```
index.html                 (lang="pt-BR", título em pt-BR)
src/
  main.ts                  bootstrap: cria store e monta componentes
  types.ts                 tipos de domínio
  parser.ts                parseWafLogs (puro)
  sample.ts                generateSampleLogs (puro)
  filters.ts               applyFilters, listDistinct (puro)
  metrics.ts               computeMetrics (puro)
  store.ts                 estado, subscribe/notify
  dom.ts                   helper h() para criar elementos com textContent
  format.ts                formatação de data/número pt-BR
  ui/
    inputPanel.ts          textarea, upload, drag-and-drop, botões
    warnings.ts            painel de avisos
    dashboard.ts           cards e rankings
    filtersBar.ts          controles de filtro
    eventTable.ts          tabela, expansão, ordenação, paginação
  styles/
    main.css               tokens, layout, componentes (CSS puro)
tsconfig.json              + "strict": true, "noUncheckedIndexedAccess": true
```

`index.html` hoje usa `lang="en"` e título `log-analyzer`. Ambos mudam, e o `<link rel="icon">` aponta para `/favicon.svg`. Será verificado se existe em `public/`, senão o link é removido.

## Modelo de dados (`types.ts`)

```ts
export type WafAction = 'ALLOW' | 'BLOCK' | 'COUNT' | (string & {});

export interface WafEvent {
  id: number;                 // índice sequencial, chave estável da linha
  timestamp: number;          // epoch ms
  action: WafAction;          // maiúsculas
  terminatingRuleId: string;  // '' se ausente
  clientIp: string;
  country: string;
  httpMethod: string;
  uri: string;
  args: string;
  userAgent: string;
  raw: unknown;               // objeto original, exibido na expansão
  searchText: string;         // clientIp + uri + args + userAgent em minúsculas, pré-calculado
}

export interface ParseWarning {
  line: number;               // 1-based; 0 para erros de documento inteiro
  kind: 'json' | 'schema' | 'extension';
  message: string;
  snippet: string;           // até 80 caracteres
}

export interface ParseResult {
  events: WafEvent[];
  warnings: ParseWarning[];
  totalLines: number;
}

export interface Filters {
  query: string;
  action: string;      // '' = todas
  ruleId: string;      // '' = todas
  country: string;     // '' = todos
  from: number | null; // epoch ms
  to: number | null;
}

export interface RankItem { value: string; count: number; blocked: number; }

export interface Metrics {
  total: number; allow: number; block: number; count: number; other: number;
  blockRate: number;                // 0..100
  topIpsActive: RankItem[];
  topIpsBlocked: RankItem[];
  topRules: RankItem[];
  topUris: RankItem[];
}
```

`searchText` evita recalcular `toLowerCase` a cada tecla, o que atende R6.5.

## Parser (`parser.ts`)

`parseWafLogs(text: string): ParseResult`

1. Remove BOM e faz `trim`. Se vazio, retorna resultado vazio.
2. **Detecção de formato:** se o primeiro caractere não branco for `[`, tenta `JSON.parse` do texto inteiro como array. Se falhar, cai para o modo linha a linha, para tolerar texto com várias linhas. Se for `{`, tenta primeiro `JSON.parse` do texto inteiro (objeto único, possivelmente multilinha/pretty-printed). Se falhar, usa o modo linha a linha (JSONL).
3. **Modo linha a linha:** divide por `\r?\n`, ignora linhas em branco, faz `JSON.parse` em `try/catch`. Em erro, registra `ParseWarning{kind:'json'}` e continua.
4. **Normalização** (`toWafEvent(value: unknown, id: number)`): type guards (`isRecord`, `asString`, `asNumber`) leem os campos. `headers` é um array de `{name, value}` no schema do AWS WAF. O parser procura `name.toLowerCase() === 'user-agent'`. Itens malformados são ignorados.
5. **Validade (R2.4):** `timestamp` número finito e `action` string. Senão, `ParseWarning{kind:'schema'}`.
6. Tipos auxiliares como `asString` aceitam apenas `string`. Números e objetos nos campos de texto viram `''`.

Limitação aceita: um arquivo pretty-printed com vários objetos concatenados (sem array) não é suportado, e cada linha inválida gera aviso. Isso é raro em logs do AWS WAF (formato nativo é JSONL).

Arquivos carregados são lidos com `File.text()` e concatenados com `\n` entre eles, o que mantém a numeração de linhas global. O aviso inclui o nome do arquivo apenas para extensões inválidas.

## Amostras (`sample.ts`)

`generateSampleLogs(now = Date.now(), count = 120): string` devolve JSONL. Usa um PRNG determinístico (mulberry32, semente fixa) para resultados reproduzíveis.

Cada evento segue o schema oficial: `timestamp`, `formatVersion: 1`, `webaclId`, `terminatingRuleId`, `terminatingRuleType`, `action`, `terminatingRuleMatchDetails`, `httpSourceName`, `httpSourceId`, `ruleGroupList`, `rateBasedRuleList`, `nonTerminatingMatchingRules`, `requestHeadersInserted`, `responseCodeSent`, `httpRequest` (`clientIp`, `country`, `headers[]`, `uri`, `args`, `httpVersion`, `httpMethod`, `requestId`) e `labels` quando aplicável.

Cenários (proporções aproximadas):

| Cenário | Ação | terminatingRuleId | terminatingRuleType |
|---|---|---|---|
| Tráfego legítimo (~60%) | ALLOW | `Default_Action` | `REGULAR` |
| XSS/bad bot em Common (~8%) | BLOCK | `AWSManagedRulesCommonRuleSet` | `MANAGED_RULE_GROUP` |
| SQL injection (~10%) | BLOCK | `AWSManagedRulesSQLiRuleSet` | `MANAGED_RULE_GROUP` |
| Log4Shell/exploits (~6%) | BLOCK | `AWSManagedRulesKnownBadInputsRuleSet` | `MANAGED_RULE_GROUP` |
| Flood de um IP (~8%) | BLOCK | `RateBasedRule` | `RATE_BASED` |
| Observação (~8%) | COUNT | regra Common/SQLi em modo Count, aparece em `nonTerminatingMatchingRules` e a requisição segue com `terminatingRuleId: Default_Action` | `REGULAR` |

Observação sobre COUNT: no schema real, uma regra em Count não é terminante. A requisição termina na ação padrão, e o COUNT aparece em `nonTerminatingMatchingRules`. Mas o requisito pede `action` = `COUNT` e filtro por ele. Decisão: nas amostras, eventos COUNT usam `action: "COUNT"` e `terminatingRuleId` da regra contada. Isso corresponde ao que o AWS WAF registra para regras em Count que terminam a avaliação via `ruleActionOverrides`/`excludedRules` em alguns grupos, e mantém o filtro útil. O parser lê o campo `action` como está.

Dados: ~12 IPs (um deles com alto volume para o RateBasedRule), países `BR, US, DE, CN, RU, IN, NL, FR`, URIs legítimas (`/`, `/api/v1/products`, `/login`, `/static/app.js`, `/api/v1/orders`) e maliciosas (`/search?q=' OR 1=1--`, `/api/user?id=1 UNION SELECT`, `/${jndi:ldap://...}`, `/wp-admin/`, `/../../etc/passwd`). User-Agents: Chrome, Firefox, Safari mobile, `curl/8.4.0`, `sqlmap/1.7`, `python-requests/2.31`, `Nikto`. Os timestamps cobrem as últimas 2 horas. Uma linha final inválida (`{"timestamp": 17000, "action": "BLOCK"` truncada) é adicionada.

## Filtros (`filters.ts`)

`applyFilters(events, f): WafEvent[]` faz uma única passagem com `Array.prototype.filter`. As condições, em curto-circuito: ação, regra, país, intervalo e, por último, substring em `searchText` (mais cara). O texto da busca é normalizado por `trim().toLowerCase()`.

`listDistinct(events, pick): string[]` retorna valores únicos ordenados, excluindo vazios. As opções são calculadas sobre todos os eventos (não os filtrados), para os selects não encolherem sozinhos. A ação padrão sempre lista `ALLOW`, `BLOCK`, `COUNT`.

Validação do intervalo: se `from > to`, `filtersBar` mostra o erro e envia `from/to = null` ao store.

## Métricas (`metrics.ts`)

`computeMetrics(events): Metrics` em uma passagem, com `Map<string, RankItem>` para IPs, regras e URIs. Em seguida, `topN(map, 5, key)` ordena por `count` (ou `blocked`) decrescente e, no empate, por `value` com `localeCompare`. `uri` no ranking exclui `args`. Regras vazias são agrupadas como `(sem regra)`. `blockRate = total ? block/total*100 : 0`.

As métricas são calculadas sobre os eventos filtrados. O card de total mostra "X de Y" quando `filtered.length !== all.length`.

## Estado (`store.ts`)

Store mínimo, tipado, com `getState()`, `setState(partial)` e `subscribe(fn)`.

```ts
interface AppState {
  inputText: string;
  events: WafEvent[];
  warnings: ParseWarning[];
  filters: Filters;
  ipRankMode: 'active' | 'blocked';
  sortDir: 'asc' | 'desc';
  page: number;
  expanded: ReadonlySet<number>;
  analyzed: boolean;
}
```

Valores derivados (`filtered`, `metrics`) são recalculados com memoização por referência (`events` + `filters`), em um seletor, para a tabela e o dashboard compartilharem o resultado. Mudar filtros reseta `page` para 0 e mantém `expanded`.

## UI

Renderização imperativa simples. Cada componente exporta `mount(root, store)` e se atualiza ao notificar. Para não perder o foco na busca, `filtersBar` não é recriado a cada atualização, apenas seus valores/opções são sincronizados. `eventTable` recria apenas o `<tbody>` da página atual.

`dom.ts` expõe `h(tag, props, ...children)`, em que filhos string viram nós de texto. Nunca é usado `innerHTML` com dados dos logs (R4.13).

Layout (de cima para baixo):
1. Cabeçalho com título "Analisador de Logs AWS WAF" e selo "100% local".
2. Painel de entrada: textarea, botões "Analisar", "Gerar Logs AWS WAF de Exemplo", "Carregar arquivo", "Limpar", zona de soltar arquivos.
3. Painel de avisos (`<details>`, discreto, com contagem, ex.: "2 linhas ignoradas").
4. Dashboard: grade de cards (Total, Bloqueios, Taxa de bloqueio, ALLOW, COUNT) e três cartões de ranking.
5. Barra de filtros.
6. Tabela de inspeção e paginação.

### Tabela

Cada evento é uma `<tr tabindex="0" role="button" aria-expanded>` seguida, se expandida, de uma `<tr class="detail">` com `<td colspan="8"><pre>JSON.stringify(raw, null, 2)</pre></td>`. Paginação de 100 linhas, `sortDir` por horário. Células longas (URI, UA) são truncadas via CSS (`text-overflow: ellipsis`) com `title` com o valor completo.

### Tema (`main.css`)

Tokens em `:root` (CSS custom properties):

```
--bg: #0d1117; --surface: #161b22; --surface-2: #1f2630; --border: #30363d;
--text: #e6edf3; --muted: #9aa4b2; --accent: #58a6ff;
--allow: #3fb950; --block: #f85149; --count: #d29922;
```

Fonte do sistema para o texto e `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace` para dados. Barras dos rankings são `div` com `width` em porcentagem (via `style.width`, valor numérico calculado). `color-scheme: dark`, `:focus-visible` com contorno de `--accent`, `@media (max-width: 720px)` para colapsar a grade. Gráficos são apenas barras em CSS.

## Segurança

- Dados do log somente por `textContent`/nós de texto.
- Sem `eval`, sem `innerHTML` para dados externos, sem rede.
- Limite defensivo de tamanho de entrada: acima de 50 MB, a análise é recusada com mensagem.
- Sem persistência de logs.

## Decisões e alternativas

| Decisão | Alternativa | Motivo |
|---|---|---|
| Sem framework, DOM imperativo | Web Components / lib de templates | A regra proíbe libs de UI. Poucos componentes tornam o DOM direto suficiente |
| Paginação de 100 linhas | Virtualização de lista | Mais simples, e o JSON expandido tem altura variável |
| `searchText` pré-calculado | Filtrar campo a campo | Menos alocações por tecla com 50 mil eventos |
| Análise na thread principal | Web Worker | Suficiente para o volume-alvo. Worker fica como evolução |
| Eventos COUNT com `terminatingRuleId` da regra | Seguir o schema estrito (Default_Action + nonTerminatingMatchingRules) | O pedido exige filtrar COUNT por regra. Uma nota na UI/README explica a simplificação |

## Mudanças em arquivos existentes

- `tsconfig.json`: adicionar `"strict": true` e `"noUncheckedIndexedAccess": true`.
- `index.html`: `lang="pt-BR"`, `<title>`, remover o link do favicon se `public/favicon.svg` não existir, link para o CSS via import em `main.ts`.
- `src/`: hoje vazio de código da aplicação, será criado conforme a estrutura acima.

## Revisão 2: Athena, triagem de timeline e resumo por IP

### Arquivos novos e alterados

- `src/classify.ts` (novo, puro): `isStaticAsset`, `serviceOf`, `detectRecon`, `pathOf`.
- `src/parser.ts` (reescrito): detecção por linha, `parseTimestamp`, CSV (RFC 4180 por linha), TSV, cabeçalho opcional, formato reduzido e resumo por IP. JSON e tabelas passam por `makeEvent`, que calcula `service`, `isStatic` e `recon` uma única vez.
- `src/sample.ts`: novo `generateAthenaSampleCsv`.
- `src/types.ts`: `WafEvent` ganha `service`, `isStatic`, `recon`. `Filters` ganha `method`, `service`, `hideStatic`. `Metrics` ganha `minTs`, `maxTs`, `topServices`. Novos `IpSummary` e `SummaryMetrics`.
- `src/ui/dashboard.ts`, `filtersBar.ts`, `eventTable.ts`, `inputPanel.ts`: ajustes dos requisitos R7 a R9. `src/ui/summaryTable.ts` (novo) para o modo resumo.

### Detecção de formato (por linha, após as checagens de documento JSON inteiro)

1. Começa com `{` ou `[`: JSON (JSONL).
2. Contém `data_hora` e `action`: cabeçalho. Guarda o mapeamento de colunas e segue (vale até o próximo cabeçalho, o que permite concatenar vários arquivos).
3. Começa com `#`: comentário, ignorada.
4. Casa com o padrão de resumo por IP (`IP país n n n [motivos]`): resumo.
5. Contém TAB: TSV. Senão, se começa com aspas ou com data/epoch seguido de vírgula: CSV.
6. Qualquer outra: aviso "Formato não reconhecido".

Para tabelas sem cabeçalho, o índice inicial (`#`) é removido quando a linha tem 5 ou 10 colunas, a primeira é um inteiro e a segunda é uma data válida. Depois disso, 9 colunas mapeiam o formato completo e 4 colunas o reduzido. Outras contagens geram aviso. Com cabeçalho, o mapeamento é por nome (`HEADER_KEYS`).

### Datas

`parseTimestamp` devolve epoch ms ou `NaN`. Sem fuso explícito usa UTC, porque o AWS WAF registra em UTC e o Athena devolve `from_unixtime` em UTC. Se a query usou `at_timezone`, o horário exibido ficará deslocado. O usuário pode incluir o fuso no valor (`-03:00`). A exibição e o filtro de horário usam o fuso do navegador.

### Triagem

- Assets: extensão do último segmento do caminho (sem query) dentro de um `Set`. O filtro `hideStatic` roda em `applyFilters`, então tabela e métricas refletem o interruptor. O interruptor é um `input[type=checkbox][role=switch]` estilizado em CSS, dentro de uma barra no topo do painel da tabela.
- Recon: segmentos do caminho em minúsculas, após `decodeURIComponent`. A tag aparece antes da URI na célula e a linha recebe uma borda âmbar (`tr.row.recon`).
- Serviço: ver R8.5. O ranking de serviços é calculado em `computeMetrics` com o mesmo mapa/ordenação dos demais rankings.

### Dashboard (modo eventos)

Linha de cards: total, bloqueios, taxa, distribuição por action (barra empilhada em CSS, com legenda) e janela temporal (mín/máx e duração, via `formatDuration`). Abaixo, quatro rankings: IPs (alternando ativos/bloqueados), regras, serviços e URIs.

### Decisões

| Decisão | Alternativa | Motivo |
|---|---|---|
| Detecção linha a linha | Detectar um formato por documento | Permite colar arquivos diferentes juntos e mantém avisos por linha |
| Campos ausentes como `N/A` | Deixar vazio | Pedido do usuário. IP `N/A` é excluído do ranking |
| UTC por padrão | Fuso local | Padrão do WAF/Athena. Documentado na interface |
| Quebra de linha dentro de aspas não suportada | Parser CSV de documento inteiro | Raro nesses logs, e mantém a numeração de linhas dos avisos |
| `service` e `isStatic` pré-calculados | Calcular a cada filtro | Filtragem em uma passagem barata (R6.5) |

## Revisão 3: layout em abas e dossiê visual

### Estrutura de telas

```
Entrada (completa | barra compacta)   inputPanel.ts
Avisos                                warnings.ts
Abas (modo eventos)                   tabs.ts
 ├─ Aba 1 (#panel-dossier)            ui/dossier.ts + ui/dashboard.ts ("Métricas gerais")
 └─ Aba 2 (#panel-events)             filtersBar.ts + eventTable.ts (+ summaryTable.ts no modo resumo)
```

`tabs.ts` controla a visibilidade dos dois painéis. Em modo resumo ou sem análise, não há barra de abas: o painel de métricas aparece sempre e o painel de eventos aparece só após a análise.

### Estado novo (`store.ts`)

`tab: 'dossier' | 'events'`, `dossierIp: 'auto' | 'all' | <ip>`. `Filters` ganha `ip`, `uri` (filtros exatos vindos do Dossiê) e `onlySuspicious`. `store.dossier()` memoiza `buildDossier(events, dossierIp)`.

### Lógica pura (`src/dossier.ts`)

- `buildDossier(events, selection)`: resolve o escopo de IP, agrega ações, países, User-Agents, regras, rotas (sem assets estáticos), req/min (média e pico por minuto) e a timeline. Calcula risco e motivos com as constantes do topo do arquivo.
- `buildTimeline`: escolhe o menor tamanho de intervalo de uma lista fixa (1 s a 1 dia) que gere no máximo ~60 barras, alinhado ao epoch.
- `buildTicketText(dossier, tz)`: texto do ticket, usando o fuso escolhido.
- `classifyRoute` (`classify.ts`) devolve `severity` (`critical | recon | normal`) e tags. Os eventos guardam `severity` e `recon` (tags), pré-calculados no parser.

### Interface do Dossiê (`ui/dossier.ts`)

- **Banner:** classes `risk-high|suspect|normal`. Chips por nível (`high`, `warn`, `info`).
- **Gráfico:** SVG com `viewBox` 1000×260 (escala proporcional, 100% da largura). Retângulos empilhados por action, um retângulo transparente por intervalo captura hover, foco e clique. Tooltip em `div` HTML posicionado sobre o gráfico. Tudo criado com `createElementNS`, sem bibliotecas.
- **Radar:** três colunas. O texto da rota usa `direction: rtl` com um filho `ltr` isolado para cortar o início e manter o endpoint final visível.
- **Reconstrução:** o Dossiê só é redesenhado quando mudam eventos, IP investigado, fuso ou modo (ele não depende dos filtros), preservando o foco do seletor.

### Entrada recolhível

`inputPanel.ts` mantém o estado `collapsed` localmente, sincronizado com o store (`syncLayout`). O texto do conteúdo continua só em memória.

### Decisões

| Decisão | Alternativa | Motivo |
|---|---|---|
| Dossiê independe dos filtros da aba 2 | Dossiê reage aos filtros | O diagnóstico não deve mudar ao filtrar a tabela, e o clique em barra ou rota não pode encolher o próprio dossiê |
| Filtros exatos de IP e URI | Reusar a busca textual | Permite combinar IP e rota e evita falsos positivos por substring |
| Radar sem assets estáticos | Incluí-los em "Normal" | Reduz ruído. A contagem omitida é exibida |
| Heurística de risco com constantes | Pontuação configurável | Simples e auditável. Os motivos aparecem como chips |

## Revisão 4: foco em um único IP alvo e visual sóbrio

- **Premissa:** a entrada é o resultado da consulta de um IP alvo. `buildDossier(events)` não recebe mais seleção de IP. Calcula `targetIp` (IP mais frequente) e `distinctIps`, usados apenas para uma nota discreta quando houver mais de um IP. O seletor de IP e o estado `dossierIp` foram removidos, assim como o filtro `ip`.
- **Sem classificação de risco:** `Risk`, `RISK_LABEL` e os limiares de risco foram removidos. O cabeçalho mostra fatos (`Fact` com nível `neutral` ou `amber`): bloqueios por regra (`shortRule` remove o prefixo gerenciado), padrões de sonda (críticos antes dos de atenção), ferramenta no User-Agent e pico de req/min a partir de 10 (`PEAK_TAG_MIN`).
- **Aba 1:** cabeçalho do alvo, timeline, "Endpoints acessados & padrões observados" e resumo do ticket. O dashboard (`ui/dashboard.ts`) agora só renderiza no modo resumo por IP e na mensagem de "nenhum evento válido".
- **Endpoints:** lista única em grade, neutra, com alternância Todos/Com padrões. A tag `padrão: X` usa o primeiro padrão da rota (críticos têm prioridade em `classifyRoute`).
- **Tabela:** sem coluna IP, nova coluna Args, coluna URI com no máximo uma tag. Rótulos de padrões passam a incluir a barra quando são caminhos (`/boaform`, `/actuator`).
- **Texto do ticket:** começa por "O IP <alvo> (<país>) realizou ..." e termina nos padrões observados, sem rótulo de classificação.

## Revisão 5: polimento da aba 1

- `format.ts`: `formatWindow` (janela compacta), `formatDurationShort` (`2h 10m`) e `formatInterval` (`5 min`).
- `dossier.ts`: `buildTimeline` aceita tamanho forçado. `Dossier` ganha `methods` e `topRules` passa a ter 8 itens (o ticket usa os 5 primeiros).
- `ui/dossier.ts`: a granularidade é estado local do componente (`granularity`, com cache da timeline recalculada). O SVG usa um `<g class="bucket">` por intervalo, com `<path>` para cada segmento (só o último, de cima, tem cantos arredondados), largura máxima de 26 unidades e uma `pill` de pico limitada à área do gráfico. O hover é feito só com CSS (`.chart:hover .bucket:not(:hover)`).
- `splitRoute` devolve `ellipsis`, `lead` e `tail`. Rotas com até 2 segmentos aparecem inteiras.

## Revisão 6: motor de detecção heurística

- `types.ts`: `PatternCategory` (10 categorias) e `Finding { category, indicator }`. `WafEvent` troca `recon` por `findings` e `patterns`. `severity` passa a ser derivada das categorias. `Filters` ganha `category`.
- `classify.ts`:
  - `analyzeRequest(uri, args, method)` aplica as listas do R15.1. Trabalha com o texto bruto e o decodificado (até 2 passagens, `+` vira espaço) e inspeciona o caminho por segmentos para Exposição e Exploit.
  - `applyBehaviors(events)` roda uma vez ao final de `parseWafLogs` e marca Brute Force (agrupando `POST` por caminho de autenticação) e IDOR (agrupando por modelo `{id}`, contando identificadores distintos). Constantes `BRUTE_MIN` e `IDOR_MIN` = 5.
  - `CATEGORY_LABEL`, `CATEGORY_ORDER` e `isStrong` dão rótulos, ordem do filtro e a distinção de cor.
- `dossier.ts`: `buildDossier` agrega `categories` (contagem e indicadores), `distinctRoutes`, `dispersion`, `highDispersion`, `uaTools`, `uaAbsent` e `distinctUas`. As rotas guardam `categories`, `indicators` e até 5 `args`. Os fatos viram chips (categorias fortes em âmbar, demais neutras) e o ticket cita dispersão, categorias e anomalias de User-Agent.
- UI: chips de categoria clicáveis (`gotoEvents({ category })`), badge de categoria nas rotas e na coluna URI, coluna `Args` condicional (calculada uma vez por carga) e seletor "Categoria de padrão" na barra de filtros.
- Exemplo Athena ampliado para ~50 linhas, para exercitar todas as categorias.

| Decisão | Alternativa | Motivo |
|---|---|---|
| Heurística por substring, sem regex complexas | Regras estilo OWASP CRS | Auditável e rápido. Falsos positivos são possíveis (ex.: 2 `%20` já contam como encoding) |
| Agregados marcam todos os eventos do grupo | Marcar só o N-ésimo | O filtro por categoria mostra o conjunto completo |
| Sem pontuação de risco | Score | Pedido de tom sóbrio. Os fatos falam por si |

## Revisão 7: redesign visual

- `styles/main.css` foi reescrito com tokens em `:root` (`--bg`, `--surface*`, `--border`, `--allow`, `--block`, `--count`, `--accent`, `--sans`, `--mono`) e sem nenhuma dependência externa.
- `dom.ts` ganha `icon(name)` (SVG de traço, 24×24, via `createElementNS`) e `sectionHead(icon, título, subtítulo, extra)`, usados em todos os cabeçalhos de seção.
- `clipboard.ts` concentra a cópia (Clipboard API com alternativa), usada pelo ticket e pelo botão da query do Athena. `sample.ts` exporta `ATHENA_QUERY`.
- Gráfico: `<defs>` com `linearGradient` (`g-allow`, `g-block`, `g-count`, `g-other`), referenciados por CSS (`fill: url(#g-allow)`). A largura da barra é `min(slot × 0,62, 28)`.
- Aba 1: `.hero` + gráfico + `.bento` (grade `5fr / 7fr`) + `.terminal`. A lista de endpoints deixa de ter "Ver todos": rola dentro do card (até 150 itens).
- Tabela: `.table-wrap` limita a altura (72vh) para o cabeçalho `sticky` com desfoque funcionar dentro do contêiner.
- Nenhuma lógica foi alterada.
