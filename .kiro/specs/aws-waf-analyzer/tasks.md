# Plano de implementação: Analisador de Logs AWS WAF

Sem tarefas de testes automatizados (regra do projeto). A validação de cada tarefa é `npx tsc` sem erros e, onde indicado, conferência manual no navegador via `npm run dev`.

- [x] 1. Preparar o projeto
  - [x] 1.1 Adicionar `"strict": true` e `"noUncheckedIndexedAccess": true` em `tsconfig.json` (R6.1)
  - [x] 1.2 Ajustar `index.html` (`lang="pt-BR"`, título, favicon) e conferir o conteúdo existente em `src/` e `public/`
  - [x] 1.3 Criar `src/types.ts` com os tipos do design (R2, R3, R4)

- [x] 2. Parser
  - [x] 2.1 Criar `src/parser.ts` com `parseWafLogs`: detecção de formato, linha a linha, normalização com type guards, extração do User-Agent (R2.1–R2.3, R2.8–R2.10)
  - [x] 2.2 Validação de schema e avisos com número da linha e trecho de 80 caracteres (R2.4–R2.6)

- [x] 3. Dados de exemplo
  - [x] 3.1 Criar `src/sample.ts` com PRNG determinístico e `generateSampleLogs` no schema oficial, com os cenários e regras do design (R1.4–R1.7)

- [x] 4. Lógica de filtros e métricas
  - [x] 4.1 Criar `src/filters.ts` com `applyFilters` e `listDistinct` (R4.1–R4.6)
  - [x] 4.2 Criar `src/metrics.ts` com `computeMetrics`, desempate e estado vazio (R3.1–R3.3, R3.6, R3.8)
  - [x] 4.3 Criar `src/format.ts` (datas e números pt-BR)

- [x] 5. Estado e utilitários de DOM
  - [x] 5.1 Criar `src/store.ts` com `getState`, `setState`, `subscribe` e seletores memoizados de `filtered` e `metrics`
  - [x] 5.2 Criar `src/dom.ts` com `h()` seguro (somente nós de texto) (R4.13)

- [x] 6. Estilos
  - [x] 6.1 Criar `src/styles/main.css` com tokens do tema escuro, layout, cards, barras de ranking, tabela, avisos e responsividade (R5)

- [x] 7. Componentes de UI
  - [x] 7.1 `ui/inputPanel.ts`: textarea, seletor de arquivos, arrastar e soltar, validação de extensão, limite de 50 MB, botões Analisar, Exemplo e Limpar (R1)
  - [x] 7.2 `ui/warnings.ts`: painel recolhível com contagens e lista de avisos (R2.7)
  - [x] 7.3 `ui/dashboard.ts`: cards, três rankings Top 5, alternância "Mais ativos/Mais bloqueados", clique para filtrar, estado vazio (R3)
  - [x] 7.4 `ui/filtersBar.ts`: busca com debounce, selects de ação/regra/país, intervalo de horário com validação, "Limpar filtros" (R4.1–R4.6, R4.11)
  - [x] 7.5 `ui/eventTable.ts`: colunas, cores de ação, expansão do JSON bruto com teclado e `aria-expanded`, ordenação por horário, paginação de 100, estado sem resultados (R4.7–R4.10, R4.12)

- [x] 8. Integração
  - [x] 8.1 Criar `src/main.ts`: montar componentes, ligar ao store e importar o CSS
  - [x] 8.2 Remover arquivos de template não usados em `src/` e `public/`, se existirem, após conferência

- [x] 9. Validação final
  - [x] 9.1 Rodar `npx tsc` e `npm run build` sem erros ou avisos
  - [ ] 9.2 Conferência manual no navegador (pendente, feita por você): exemplo, filtros combinados, JSON expandido, ordenação e paginação
  - [x] 9.3 Conferir a ausência de `any`, `innerHTML` com dados de logs e chamadas de rede (R4.13, R6.2–R6.4)

## Revisão 2: Athena, triagem de timeline e resumo por IP

- [x] 10. Parser multi-formato
  - [x] 10.1 `src/classify.ts`: `isStaticAsset`, `serviceOf`, `detectRecon` (R8)
  - [x] 10.2 `src/parser.ts`: CSV/TSV do Athena, cabeçalho, formato reduzido com `N/A`, `parseTimestamp`, resumo por IP (R7, R10)
  - [x] 10.3 `generateAthenaSampleCsv` em `src/sample.ts` (R7.10)
- [x] 11. Filtros e métricas
  - [x] 11.1 Filtros de método, serviço e `hideStatic` em `filters.ts` (R8.1, R9.3)
  - [x] 11.2 `minTs`, `maxTs` e `topServices` em `metrics.ts`, `formatDuration` em `format.ts` (R9.1, R9.2)
- [x] 12. Interface
  - [x] 12.1 Dashboard: distribuição por action, janela temporal, ranking de serviços (R9)
  - [x] 12.2 Barra de filtros com método e serviço (R9.3)
  - [x] 12.3 Tabela: interruptor "Ocultar assets estáticos" e tags de recon (R8)
  - [x] 12.4 Entrada: extensões `.csv`/`.tsv`, botão "Gerar Exemplo Query Athena (CSV)" e dica de formatos (R1.2, R7.10)
  - [x] 12.5 Modo resumo por IP: `summaryTable.ts` e dashboard (R10)
- [x] 13. Validação
  - [x] 13.1 `npx tsc` e `npm run build` sem erros
  - [x] 13.2 Parser verificado fora do navegador com TSV completo, TSV reduzido, CSV de exemplo e JSONL
  - [ ] 13.3 Conferência manual no navegador (a cargo do usuário)

## Revisão 3: layout em abas e dossiê visual

- [x] 14. Lógica
  - [x] 14.1 `classifyRoute` com severidade crítica/recon/normal e `severity` nos eventos (R13.5)
  - [x] 14.2 `src/dossier.ts`: escopo de IP, métricas, risco e motivos, timeline, rotas e texto do ticket (R13.1 a R13.3, R13.7)
  - [x] 14.3 Filtros `ip`, `uri` e `onlySuspicious`; estado `tab` e `dossierIp` no store (R12, R14)
- [x] 15. Interface
  - [x] 15.1 Entrada recolhível com barra compacta e botões "Novo / Colar outros logs" e "Recolher" (R11)
  - [x] 15.2 `ui/tabs.ts`: abas acessíveis e visibilidade dos painéis (R12)
  - [x] 15.3 `ui/dossier.ts`: banner, gráfico SVG, radar de rotas e card de ticket com cópia (R13)
  - [x] 15.4 Dashboard: rankings abrem a aba 2 com filtros exatos de IP e URI (R12.3, R9.4)
  - [x] 15.5 Aba 2: interruptor "Apenas rotas suspeitas/críticas", chips de IP e rota, coluna URI ampla (R14)
- [x] 16. Validação
  - [x] 16.1 `npx tsc` e `npm run build` sem erros
  - [x] 16.2 `buildDossier` e `buildTicketText` verificados fora do navegador com os dois exemplos
  - [ ] 16.3 Conferência manual no navegador (a cargo do usuário)

## Revisão 4: foco em um único IP alvo e visual sóbrio

- [x] 17. Dados e lógica
  - [x] 17.1 `buildDossier` sem seleção de IP, com `targetIp`, `facts` e `probeTags`. Remoção da classificação de risco (R13.1 a R13.3)
  - [x] 17.2 Texto do ticket neutro, citando o IP alvo (R13.6)
  - [x] 17.3 Remoção do filtro `ip` e do estado `dossierIp`
- [x] 18. Interface
  - [x] 18.1 Cabeçalho técnico do alvo, sem seletor de IP (R13.1, R13.2)
  - [x] 18.2 "Endpoints acessados & padrões observados" em estilo neutro, com tag sutil e alternância Todos/Com padrões (R13.5)
  - [x] 18.3 Remoção de "Métricas gerais" e "Top 5 IPs" da aba 1 no modo eventos (R13.7)
  - [x] 18.4 Tabela sem coluna IP, com coluna Args e no máximo uma tag na URI (R14.3)
  - [x] 18.5 Textos da entrada refletindo a consulta de um único IP alvo
- [x] 19. Validação
  - [x] 19.1 `npx tsc` e `npm run build` sem erros
  - [x] 19.2 `buildDossier` e `buildTicketText` verificados fora do navegador
  - [ ] 19.3 Conferência manual no navegador (a cargo do usuário)

## Revisão 5: polimento da aba 1

- [x] 20. Janela compacta (`formatWindow`, nowrap) (R13.7)
- [x] 21. Timeline: seletor de granularidade, barras arredondadas, grade tracejada, hover e pill de pico (R13.8)
- [x] 22. Seção "Regras WAF & métodos HTTP" e chips de endpoints com os 2 últimos segmentos (R13.9, R13.10)
- [x] 23. Validação: `npx tsc`, `npm run build` e `formatWindow` verificado fora do navegador
- [ ] 24. Conferência visual no navegador (a cargo do usuário)

## Revisão 6: motor de detecção heurística

- [x] 25. Detecção
  - [x] 25.1 `analyzeRequest` com as categorias por requisição (R15.1) e `applyBehaviors` para Brute Force e IDOR (R15.2, R15.3)
  - [x] 25.2 Eventos com `findings`, `patterns` e `severity` derivada. Filtro `category` (R15.4)
  - [x] 25.3 `buildDossier`: categorias, dispersão e anomalias de User-Agent (R13.3, R13.3a, R15.8, R15.9)
- [x] 26. Interface
  - [x] 26.1 Cabeçalho: "Rotas distintas" e chips de categoria clicáveis (R13.3, R13.3a)
  - [x] 26.2 Endpoints: badge de categoria e `args` no tooltip (R13.5)
  - [x] 26.3 Aba 2: coluna Args condicional, badge na URI e filtro "Categoria de padrão" (R14)
  - [x] 26.4 Ticket com dispersão, categorias e anomalias de User-Agent (R13.6)
  - [x] 26.5 Exemplo Athena ampliado (R7.10)
- [x] 27. Validação: `npx tsc`, `npm run build` e motor verificado fora do navegador com o exemplo
- [ ] 28. Conferência visual no navegador (a cargo do usuário)

## Revisão 7: redesign visual

- [x] 29. Sistema visual: tokens, superfícies, tipografia e componentes base em `main.css` (R16.1, R16.2, R16.7)
- [x] 30. `icon`/`sectionHead` e cabeçalhos com ícone e subtítulo (R16.3)
- [x] 31. Aba 1 em bento grid: hero, gráfico com gradientes, regras/métodos e endpoints em 2 colunas, terminal e botão com feedback (R16.4)
- [x] 32. Importação com dropzone, ícone e botão "Copiar query padrão do Athena" (R16.5)
- [x] 33. Tabela com cabeçalho fixo e desfocado, hover e pills (R16.6)
- [x] 34. Validação: `npx tsc` e `npm run build` sem erros
- [ ] 35. Conferência visual no navegador (a cargo do usuário)
