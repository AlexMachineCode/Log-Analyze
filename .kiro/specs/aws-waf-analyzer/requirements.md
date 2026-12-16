# Requisitos: Analisador de Logs AWS WAF

## Introdução

Aplicação web client-side para triagem e análise de logs do AWS WAF (JSON e JSON Lines no schema nativo). Todo o processamento ocorre no navegador. Nenhum dado é enviado a servidores. A interface é em pt-BR, com tema escuro voltado a SOC/WAF.

Restrições técnicas (de `.kiro/steering/tech.md`):
- TypeScript estrito e CSS puro, sem bibliotecas externas de UI ou gráficos.
- Análise e persistência 100% client-side (`localStorage` quando houver persistência).
- Sem arquivos de testes automatizados.

## Glossário

- **Evento WAF**: um objeto de log do AWS WAF.
- **Ação**: valor de `action` (`ALLOW`, `BLOCK`, `COUNT`). Outros valores (ex.: `CAPTCHA`, `CHALLENGE`) são tratados em R2.5.
- **Regra**: valor de `terminatingRuleId`.

## Requisitos

### R1. Entrada de logs

**História:** Como analista, quero fornecer logs por colagem ou arquivo para iniciar a análise rapidamente.

Critérios de aceitação:
1. A interface DEVE oferecer uma área de texto para colar logs JSON ou JSONL.
2. A interface DEVE permitir carregar um ou mais arquivos com extensões `.json`, `.jsonl`, `.log`, `.txt`, `.csv` e `.tsv`, por seletor de arquivo e por arrastar e soltar.
3. Arquivos com outras extensões DEVEM ser ignorados, com aviso discreto informando o nome do arquivo.
4. A interface DEVE ter o botão "Gerar Logs AWS WAF de Exemplo", que preenche a entrada com eventos realistas no schema oficial do AWS WAF.
5. Os exemplos DEVEM misturar requisições `ALLOW`, `BLOCK` e `COUNT`, e DEVEM incluir as regras `AWSManagedRulesCommonRuleSet`, `AWSManagedRulesSQLiRuleSet`, `AWSManagedRulesKnownBadInputsRuleSet` e `RateBasedRule`, além de `Default_Action` para requisições legítimas.
6. Os exemplos DEVEM incluir vários IPs e países, vários User-Agents (navegadores, `curl`, scanners como `sqlmap`) e timestamps distribuídos em uma janela de tempo.
7. Os exemplos DEVEM incluir ao menos uma linha JSON intencionalmente inválida, para demonstrar o aviso do R2.6.
8. A interface DEVE ter um botão "Analisar" e um botão "Limpar". "Limpar" zera entrada, resultados, filtros e avisos.
9. Colar ou carregar arquivos substitui o conteúdo atual, e a interface DEVE informar isso. Não há mesclagem implícita.

### R2. Parser de logs AWS WAF

**História:** Como analista, quero que o sistema normalize os eventos e tolere linhas inválidas.

Critérios de aceitação:
1. O parser DEVE aceitar três formatos: JSONL (um objeto por linha), um array JSON de eventos e um único objeto JSON. A detecção é automática.
2. Para cada evento, o parser DEVE extrair: `timestamp` (epoch em milissegundos, convertido para data), `action`, `terminatingRuleId`, `httpRequest.clientIp`, `httpRequest.country`, `httpRequest.httpMethod`, `httpRequest.uri`, `httpRequest.args` e o valor do header `User-Agent` em `httpRequest.headers` (nome comparado sem diferenciar maiúsculas de minúsculas).
3. Campos ausentes DEVEM resultar em valor vazio ou "—" na exibição, sem lançar erro.
4. Um evento DEVE ser considerado válido se for um objeto com `timestamp` numérico finito e `action` string. Caso contrário, DEVE ser reportado como aviso de schema.
5. Valores de `action` DEVEM ser normalizados para maiúsculas. Ações diferentes de `ALLOW`, `BLOCK` e `COUNT` DEVEM ser preservadas, contadas no total, e exibidas como estão no filtro de ação.
6. Linhas JSON inválidas NÃO DEVEM interromper a análise. O parser DEVE continuar com as demais linhas e produzir um aviso com o número da linha e um trecho curto (até 80 caracteres) do conteúdo.
7. A interface DEVE exibir os avisos em um painel discreto e recolhível, com a contagem de eventos válidos e de linhas ignoradas.
8. Linhas em branco DEVEM ser ignoradas sem aviso.
9. O parser DEVE preservar o objeto bruto original de cada evento para exibição (R4.8).
10. O parser DEVE ser uma função pura, sem acesso ao DOM.

### R3. Dashboard de métricas

**História:** Como analista, quero ver um resumo do tráfego para identificar anomalias.

Critérios de aceitação:
1. O dashboard DEVE exibir cards no topo com: total de requisições, total de bloqueios (`BLOCK`) e taxa de bloqueio em porcentagem (BLOCK ÷ total, com uma casa decimal).
2. O dashboard DEVE exibir também a contagem de `ALLOW` e de `COUNT`, para comparar BLOCK com ALLOW/COUNT.
3. O dashboard DEVE exibir três rankings Top 5: IPs mais ativos (com a contagem de bloqueios de cada um), regras disparadas (`terminatingRuleId`) e URIs mais visadas.
4. O ranking de IPs DEVE poder alternar entre "Mais ativos" (total de requisições) e "Mais bloqueados" (total de `BLOCK`).
5. Cada item de ranking DEVE mostrar o valor, a contagem e uma barra proporcional feita em CSS puro.
6. Em empates, a ordenação DEVE ser decrescente por contagem e, depois, alfabética pelo valor.
7. As métricas DEVEM refletir os filtros ativos (R4), exceto o card de total geral, que também mostra "X de Y" quando houver filtro.
8. Com zero eventos, o dashboard DEVE mostrar um estado vazio em pt-BR, sem erro nem divisão por zero (taxa = 0,0%).
9. Clicar em um item de ranking DEVE aplicar o respectivo filtro (modo eventos: IP e URI em filtros exatos, regra no filtro de regra, serviço no filtro de serviço, e abre a aba Timeline & Eventos; modo resumo: IP na busca).

### R4. Filtros combinados e tabela de inspeção

**História:** Como analista, quero filtrar e inspecionar eventos individuais.

Critérios de aceitação:
1. A busca textual DEVE filtrar em tempo real (com debounce de até 150 ms) por IP, URI ou User-Agent, sem diferenciar maiúsculas de minúsculas, por correspondência de substring.
2. O filtro de ação DEVE listar `ALLOW`, `BLOCK` e `COUNT` (e outras ações encontradas nos logs), e DEVE permitir "Todas".
3. O filtro de regra DEVE listar os valores distintos de `terminatingRuleId` encontrados, com "Todas".
4. O filtro de país DEVE listar os valores distintos de `country` encontrados, com "Todos".
5. O filtro de intervalo de horário DEVE aceitar data/hora inicial e final (`datetime-local`), ambas opcionais, interpretadas no fuso horário local do navegador e inclusivas. Se início > fim, a interface DEVE mostrar uma mensagem de erro e não aplicar o filtro de horário.
6. Todos os filtros DEVEM combinar com E lógico.
7. A tabela DEVE exibir as colunas: horário, ação, regra, IP, país, método, URI (com `args`) e User-Agent. A ação DEVE ter destaque de cor (BLOCK vermelho, COUNT âmbar, ALLOW verde).
8. Clicar em uma linha DEVE expandir, logo abaixo, o JSON bruto completo do evento, formatado com indentação de 2 espaços. Clicar de novo ou usar o teclado (Enter/Espaço) DEVE recolher. Várias linhas podem estar expandidas ao mesmo tempo.
9. A tabela DEVE ordenar por horário decrescente por padrão e permitir alternar a ordenação clicando no cabeçalho "Horário".
10. A tabela DEVE paginar em páginas de 100 linhas, para manter a interface responsiva com milhares de eventos, e mostrar "Exibindo X–Y de Z".
11. Um botão "Limpar filtros" DEVE restaurar todos os filtros.
12. Sem resultados, a tabela DEVE exibir uma mensagem "Nenhum evento corresponde aos filtros".
13. Conteúdo de logs (URI, User-Agent, JSON) DEVE ser inserido no DOM como texto (`textContent`), nunca como HTML, para evitar XSS por logs maliciosos.

### R5. Interface e acessibilidade

Critérios de aceitação:
1. Todos os textos visíveis DEVEM estar em pt-BR, e datas formatadas com `pt-BR`.
2. O tema DEVE ser escuro, com contraste mínimo adequado (WCAG AA para textos), e usar fonte monoespaçada para IPs, URIs e JSON.
3. O layout DEVE ser responsivo, utilizável de 360 px a telas largas, com a tabela rolável horizontalmente em telas pequenas.
4. Controles DEVEM ser acessíveis por teclado, com foco visível, rótulos (`label`) e `aria-expanded` nas linhas expansíveis.
5. A página NÃO DEVE carregar recursos externos (fontes, CDNs, scripts).

### R6. Restrições técnicas e desempenho

Critérios de aceitação:
1. `tsconfig.json` DEVE ter `"strict": true`. Hoje ele não o define, e a spec inclui essa alteração. Também DEVE ter `noUncheckedIndexedAccess`.
2. Não DEVE haver `any` implícito ou explícito. Dados externos entram como `unknown` e são validados por type guards.
3. Nenhuma dependência de runtime DEVE ser adicionada. O `package.json` mantém apenas as devDependencies existentes (TypeScript e Vite).
4. Nenhum dado DEVE sair do navegador (sem `fetch`, `XMLHttpRequest` ou beacons).
5. A análise de 50.000 eventos DEVE completar em poucos segundos e sem travar a interface por tempo perceptível. A filtragem DEVE calcular em uma passagem sobre os dados.
6. Não DEVEM ser criados arquivos de testes automatizados.

### R7. Formatos de entrada do AWS Athena (detecção automática)

**História:** Como analista, quero colar ou carregar o resultado da minha query de investigação no Athena e ter a análise sem configurar o formato.

Critérios de aceitação:
1. O parser DEVE detectar automaticamente, linha a linha, entre: JSON/JSONL nativo do AWS WAF, CSV do Athena, TSV/tabela copiada do console do Athena e resumo por IP (R10). Não há seletor de formato.
2. **CSV do Athena:** separado por vírgula, valores entre aspas duplas (com `""` como aspas escapadas), colunas `data_hora,action,client_ip,country,method,uri,args,terminatingruleid,user_agent`, com ou sem linha de cabeçalho.
3. **TSV do console:** separado por TAB, com ou sem a coluna inicial de numeração (`#`), com ou sem cabeçalho (inclusive um cabeçalho que comece com `#`).
4. **Versão reduzida:** 4 colunas (`data_hora, action, uri, terminatingruleid`), ou 5 com o índice inicial. Os campos ausentes (`client_ip`, `country`, `method`, `args`, `user_agent`) DEVEM ser preenchidos com `N/A`.
5. Quando houver cabeçalho, as colunas DEVEM ser mapeadas pelo nome (sem diferenciar maiúsculas de minúsculas), tolerando subconjuntos e ordem diferente. Colunas ausentes viram `N/A`. Sem cabeçalho, o mapeamento é posicional (9 ou 4 colunas, após remover o índice).
6. `data_hora` DEVE aceitar `YYYY-MM-DD HH:mm:ss[.fff]`, ISO 8601 (`T`, `Z` ou deslocamento `±hh:mm`), `dd/MM/yyyy HH:mm[:ss]` e epoch em segundos ou milissegundos. Sem fuso explícito, o valor é interpretado como UTC (como o AWS WAF registra), e a interface informa isso. Exibição no fuso do navegador.
7. `action` DEVE ser normalizada para maiúsculas (R2.5).
8. Linhas com número de colunas inesperado, `data_hora` inválida ou `action` vazia DEVEM gerar aviso (R2.6) e não interromper a análise.
9. O JSON bruto exibido na expansão (R4.8) para eventos tabulares DEVE ser um objeto com os nomes das colunas do Athena.
10. (Removido da interface; o gerador `generateAthenaSampleCsv` permanece no código, sem botão.) O exemplo CSV do Athena gerava ~50 linhas realistas, de um único IP navegando por serviços internos, misturando chamadas de API, downloads em lote de CSV, acesso a Swagger/Actuator/api-docs/.git, URI com barra dupla, assets estáticos e exemplos de cada categoria do R15 (traversal, SQLi, SSRF, sonda, encoding, método incomum, brute force e IDOR), com ações ALLOW, BLOCK e COUNT. O botão do exemplo JSON do AWS WAF (R1.4) permanece.

### R8. Triagem de timeline

**História:** Como analista, quero reduzir o ruído e destacar reconhecimento para reconstruir a navegação de um IP.

Critérios de aceitação:
1. Acima da tabela DEVE haver um interruptor bem visível "Ocultar assets estáticos". Ligado, oculta eventos cuja URI (sem query) termine em `.css`, `.js`, `.png`, `.jpg`, `.svg`, `.ico`, `.woff`, `.woff2` ou `.map`. A interface mostra a quantidade de assets no log.
2. O interruptor é um filtro como os demais: afeta tabela e dashboard, combina com E lógico e é restaurado por "Limpar filtros".
3. Requisições a endpoints sensíveis ou de enumeração DEVEM ganhar uma tag discreta na linha (e destaque na borda) com o motivo: segmento iniciado por `swagger` (ex.: `/swagger-ui`), `api-docs`, `actuator`, `env` ou `.env`, `.git`, e URI com barra dupla (`//`). A correspondência é por segmento de caminho, sem diferenciar maiúsculas, após decodificar percent-encoding.
4. Uma URI pode ter várias tags (ex.: `/actuator/env` tem `actuator` e `env`).
5. O serviço de uma requisição DEVE ser o primeiro segmento da URI (ex.: `/renajud-service`). URI raiz ou com um único segmento contendo `.` (ex.: `/favicon.ico`) pertence a `(raiz)`. URI ausente pertence a `(sem URI)`.

### R9. Dashboard e filtros para eventos (revisão do R3 e R4)

> Revisão 4: os cards e rankings do item 1 e 2 deixam de existir no modo eventos, pois o cabeçalho do alvo e os endpoints da aba 1 (R13) cobrem esses dados. Os filtros do item 3 continuam valendo.

Critérios de aceitação:
1. O dashboard DEVE mostrar cards de: total de eventos, bloqueios, taxa de bloqueio, distribuição por action (ALLOW/BLOCK/COUNT, com barra proporcional e porcentagens) e janela temporal da amostra (primeiro e último evento, mais a duração).
2. O dashboard DEVE mostrar rankings Top 5 de IPs, regras (`terminatingruleid`), serviços (prefixo da URI) e URIs. Itens `N/A` não entram no ranking de IPs.
3. Os filtros combinados em tempo real DEVEM ser: busca textual (URI, args, IP ou User-Agent), action, `terminatingruleid`, método HTTP, serviço (prefixo), país, intervalo de horário e o interruptor do R8.1.
4. Clicar em um item do ranking de serviços DEVE aplicar o filtro de serviço.

### R10. Resumo por IP

Critérios de aceitação:
1. O parser DEVE aceitar linhas `[#] ip país bloqueados allow rotas_distintas [motivos, ...]`, ignorando linhas iniciadas por `#` que não sejam cabeçalho do Athena.
2. Com apenas essas linhas, a interface entra no modo resumo: cards de totais e taxa, rankings de IPs, regras (nº de IPs que as citam) e países, e uma tabela ordenável com paginação. Filtros de ação, método, serviço e horário ficam desabilitados.
3. Se a entrada misturar eventos e resumos, só os eventos são analisados e um aviso é exibido.

### R11. Entrada recolhível

Critérios de aceitação:
1. Após uma análise com eventos (ou resumo por IP) válidos, a área de entrada DEVE recolher automaticamente em uma barra compacta no topo, com o resumo da carga (ex.: "52 evento(s) carregado(s) · 1 aviso(s)") e o botão "Novo / Colar outros logs".
2. O botão DEVE expandir a entrada e focar o textarea. Com a entrada expandida e logs carregados, um botão "Recolher" DEVE voltar à barra compacta.
3. Se a análise não produzir nenhum evento válido, a entrada DEVE permanecer expandida, exibindo o status e os avisos. "Limpar" também expande.
4. Cada nova análise reinicia a aba ativa (Dossiê), o IP investigado (automático) e os filtros.

### R12. Navegação em duas abas (modo eventos)

Critérios de aceitação:
1. Com eventos carregados, a interface DEVE ter duas abas (`role="tablist"`, navegação por setas): "Dossiê & Diagnóstico Visual" e "Timeline & Eventos". A barra de abas fica fixa no topo ao rolar e mostra "X de Y eventos na tabela".
2. Ambas as abas operam sobre os mesmos dados carregados. O Dossiê usa todos os eventos carregados e NÃO é afetado pelos filtros da aba 2.
3. Ações do Dossiê que aplicam filtro (clique em barra da timeline ou em endpoint) DEVEM abrir a aba 2 já filtrada. Remover um filtro não troca de aba.
4. No modo resumo por IP (R10) e antes de qualquer análise não há abas.

### R13. Aba 1: Dossiê & Diagnóstico Visual

O relatório assume que a entrada é o resultado de uma consulta focada em um único IP alvo, com as colunas `data_hora, action, client_ip, country, method, uri, args, terminatingruleid, user_agent`. O tom visual é técnico e sóbrio: sem classificação de risco, sem fundos ou bordas vermelhas de alerta.

Critérios de aceitação:
1. **Cabeçalho técnico do alvo:** card escuro neutro com "IP Investigado" em destaque (IP e país, ex.: `201.175.60.235 • BR`). Não há seletor de IP. O IP exibido é o mais frequente do log. Se o log tiver mais de um IP, uma nota discreta informa isso, e os indicadores consideram todos os eventos.
2. **Indicadores objetivos:** total de eventos, proporção ALLOW vs BLOCK (barra e porcentagens, com COUNT quando houver), pico máximo (req/min), média (req/min), janela temporal (no fuso escolhido) e User-Agent(s) utilizados.
3. **Tags de fatos observados** (neutras ou âmbar suave), sem juízo de risco: bloqueios por regra (ex.: "41 bloqueios UnixRuleSet", até 3 regras, sem o prefixo `AWS-`/`AWSManagedRules`), uma tag por categoria técnica ou comportamental detectada (R15), indicadores de User-Agent (R15.9), "Alta dispersão de rotas (possível enumeração)" e pico de req/min a partir de 10. Tags de categoria são clicáveis e abrem a aba 2 filtrada por ela.
3a. **Rotas distintas / dispersão:** o cabeçalho mostra o número de URIs únicas e o percentual em relação ao total de eventos (ex.: `Rotas distintas: 6 (11,5%)`). Acima de 60% em amostras com mais de 15 eventos, acrescenta `• alta dispersão`.
4. **Gráfico de picos na timeline:** SVG em largura total, barras empilhadas ALLOW (verde), BLOCK (vermelho), COUNT (âmbar) e outras (cinza), com intervalo escolhido automaticamente (~60 barras), eixos, marcação do pico, tooltip (horário, total e por action) e clique/Enter que abre a aba 2 filtrada pelo intervalo.
5. **Endpoints acessados & padrões observados:** lista neutra, por URI, sem assets estáticos, ordenada por hits. O endpoint final (último segmento) aparece em destaque e o prefixo esmaecido, com contagem de hits. Rotas com padrões detectados (R15) recebem uma badge discreta com a categoria (e `+N` se houver mais de uma), em âmbar, ou vermelho discreto para Path Traversal, Injection, SSRF e Exploit. O `title` mostra a URI completa, hits e bloqueios, categorias, indicadores e os `args` relevantes (até 5 valores distintos). Uma alternância "Todos | Com padrões" filtra a lista. Mostra 12 itens, com "Ver todos". Clicar em um endpoint abre a aba 2 filtrada pela URI exata.
6. **Resumo para triagem / ticket:** parágrafo técnico e direto que cita o IP alvo (ex.: "O IP 201.175.60.235 (BR) realizou 120 requisição(ões)..."), com janela, média e pico, resultado (bloqueadas, permitidas, contadas), rotas distintas e dispersão, User-Agent(s), regras, endpoints mais acessados, todas as categorias técnicas e comportamentais detectadas (com indicadores) e anomalias de User-Agent, sem classificação nem linguagem dramática. Botão "Copiar resumo" (Clipboard API, com alternativa por `execCommand`) com confirmação "Copiado!".
7. **Janela temporal compacta** (`white-space: nowrap`): mesmo dia, `14/12/2026 • 10:01:02 → 12:12:01 (2h 10m)`. Dias diferentes, `14/12 10:01 → 15/12 12:12 (26h 11m)`. Duração em horas e minutos, no fuso escolhido.
8. **Gráfico:** seletor de granularidade "1 min | 5 min | 15 min | Auto" (opções que gerariam mais de 500 barras ficam desabilitadas), barras com cantos superiores arredondados e largura máxima, grade horizontal tracejada sutil, destaque da barra ativa no hover e marcador de pico em pill centralizada acima da barra mais alta, sem colidir com o eixo Y.
9. **Regras WAF & métodos HTTP:** seção com duas colunas lado a lado, com contagem e porcentagem por `terminatingruleid` (até 8) e por método HTTP, cada uma com barra de proporção e a fração de BLOCK em vermelho. Clicar em um item abre a aba 2 filtrada por regra ou método. Métodos `N/A` não entram.
10. **Chips de endpoints:** rotas com mais de 2 segmentos são encurtadas para os 2 últimos (`.../admin/formSysCmd`), com o último segmento em negrito e a URI completa no `title`.
11. A aba 1 NÃO contém a seção "Métricas gerais" nem o ranking "Top 5 IPs" no modo eventos (os rankings do R3/R9 valem apenas para o modo resumo por IP, R10).

### R14. Aba 2: Timeline & Eventos

Critérios de aceitação:
1. A aba DEVE conter todos os filtros combinados (R9.3) e os interruptores "Ocultar assets estáticos", "Apenas rotas suspeitas/críticas" (severidade crítica ou recon) e "Horário: Local (BRT) | UTC".
2. O filtro de URI exata vindo do Dossiê DEVE aparecer como chip removível na barra de filtros e serem restaurados por "Limpar filtros".
4. A coluna `Args` só aparece quando algum evento da amostra tem parâmetros. O filtro "Categoria de padrão" (Todos e as categorias do R15, com contagem) combina com os demais filtros.
3. A tabela NÃO tem coluna IP (o alvo está no cabeçalho da aba 1). As colunas são horário, ação, regra, país, método, URI, Args e User-Agent, com URI e Args amplas (quebra de linha em vez de truncar). A coluna URI mostra no máximo uma badge discreta com a categoria do R15 (`+N` se houver mais, com os indicadores no tooltip).

### R15. Motor de detecção heurística

**História:** Como analista, quero que a aplicação aponte padrões técnicos e comportamentais para triagem rápida, sem emitir veredito de risco.

Critérios de aceitação:
1. **Padrões por requisição**, avaliando `uri` + `args` (texto bruto e decodificado até 2 vezes, sem diferenciar maiúsculas):
   - **Path Traversal / LFI:** `../`, `..\`, `%2e%2e`, `/etc/passwd`, `win.ini`, `/proc/self`.
   - **URL Encoding / Ofuscação:** 2 ou mais sequências `%[0-9a-fA-F]{2}` na mesma requisição, ou duplo encoding (`%25`).
   - **SQLi / Injection:** `union select`, `' or `, `1=1`, `<script`, `${jndi:`, `eval(`, `base64_`.
   - **SSRF / Metadata:** `169.254.169.254`, `127.0.0.1`, `localhost`, `file://`, `gopher://`, ou parâmetros `url=http`, `redirect=http`, `next=http`, `dest=http`.
   - **Exposição / Config:** segmentos `/env`, `.env`, `.git*`, arquivos `.sql` e `.bak`, `/actuator`, `/swagger*`, `/api-docs`.
   - **Exploit / Sonda:** `/boaform`, `formSysCmd`, `formSaveConfig`, `wp-admin`, `phpmyadmin`, `xmlrpc.php`.
   - **Barra dupla //:** `//` no caminho da URI (os `args` não contam).
   - **Método Incomum:** `OPTIONS`, `TRACE`, `TRACK`, `PROPFIND` ou `CONNECT`.
2. **Auth / Brute Force (agregado):** 5 ou mais `POST` na mesma rota que contenha `/login`, `/auth`, `/token`, `/signin`, `/session` ou `/password`. Todos os `POST` da rota são marcados.
3. **IDOR / Scraping (agregado):** o mesmo modelo de rota, com segmento numérico ou UUID trocado por `{id}`, acessado com 5 ou mais identificadores diferentes. Todos os eventos do modelo são marcados. Assets estáticos não entram.
4. Cada evento guarda os achados (categoria e indicador) e a lista de categorias. A gravidade usada em "Apenas rotas suspeitas/críticas" e nas cores é derivada: categorias fortes (Traversal, Injection, SSRF, Exploit) em vermelho discreto, as demais em âmbar.
5. Os achados dependem só dos dados informados e são indícios, não conclusão. A interface não emite classificação de risco.
6. A detecção roda no parser (por requisição) e em uma passada final sobre a amostra (agregados), sem acesso ao DOM.
7. Assets estáticos não entram na contagem de categorias do cabeçalho nem no radar de endpoints.
8. **Dispersão de rotas:** URIs únicas ÷ total de eventos. É "alta" acima de 60% em amostras com mais de 15 eventos.
9. **Anomalias de User-Agent** (tags discretas no cabeçalho): ferramenta de scan/CLI (`sqlmap`, `nikto`, `nuclei`, `ffuf`, `gobuster`, `dirbuster`, `curl`, `python-requests`, `go-http-client`, `wget`, `zgrab`, `masscan`), User-Agent ausente (`N/A` ou vazio) e "Rotação de User-Agent (N distintos)" com 3 ou mais distintos. Quando nenhum evento traz User-Agent (formato sem a coluna), mostra apenas "User-Agent não informado nos dados".

### R16. Redesign visual (dashboard de observabilidade)

A lógica e os requisitos funcionais permanecem. Esta seção define só a apresentação.

Critérios de aceitação:
1. **Camadas e cores:** fundo `#090a0f`, cards `#11131a` com gradiente vertical sutil, borda `1px solid rgba(255,255,255,.08)` e sombra `0 8px 24px rgba(0,0,0,.35)`, superfícies elevadas (mini-cards) em `#161923`. ALLOW em esmeralda (`#10b981`), BLOCK em rosa/coral (`#f43f5e`) e COUNT em âmbar, com degradês suaves em barras e indicadores. Tudo via variáveis CSS.
2. **Tipografia:** Inter, system-ui, sans-serif para textos, e `JetBrains Mono`, `Fira Code` ou monoespaçada do sistema, com `font-variant-numeric: tabular-nums`, para IP, horários, contadores, URIs e métricas. Nenhuma fonte é carregada de fora.
3. **Cabeçalhos de seção** com ícone SVG minimalista (traço), título e subtítulo discreto, no lugar de títulos em caixa-alta apagada.
4. **Aba 1 em bento grid:** card hero do IP investigado (IP em destaque, badge do país, métricas em mini-cards elevados e chips espaçados), gráfico de picos com barras proporcionais, grade ultra-sutil, cantos arredondados e preenchimento em gradiente vertical, e, abaixo, duas colunas assimétricas (5/7): "Regras WAF & métodos HTTP" à esquerda e "Endpoints acessados & padrões" à direita, ambas com rolagem interna discreta. Em telas com menos de 1000 px, as colunas empilham. O rodapé traz o resumo para ticket em um bloco estilo terminal e o botão "Copiar resumo", que muda para "Copiado ✓" com animação breve.
5. **Importação:** área de dropzone com ícone, instruções e formatos aceitos, e botão discreto "Copiar query padrão do Athena", que copia a consulta padrão definida em `ATHENA_QUERY` (tabela `waf_exemplo`, filtro por `date`, IP `x.x.x.x`, `ORDER BY timestamp DESC LIMIT 500`, a ajustar). A barra de ações da importação tem apenas "Analisar", "Gerar Logs AWS WAF de Exemplo", "Carregar arquivo" e "Limpar" (mais "Recolher" quando há logs carregados). As observações de formato ficam em um bloco recolhível.
6. **Tabela da aba 2:** mais espaçamento interno, hover suave nas linhas, cabeçalho fixo com `backdrop-filter: blur(8px)` e rolagem dentro do contêiner da tabela, e pills minimalistas para ALLOW, BLOCK e COUNT.
7. A barra de abas é fixa no topo, com desfoque de fundo. O CSS respeita `prefers-reduced-motion`.

## Fora de escopo

- Blacklist de IPs e outras persistências em `localStorage` (ver "Questões em aberto").
- Mesclagem de múltiplas cargas de logs, exportação de relatórios, gráficos de séries temporais, geolocalização e consultas a serviços externos.
- Logs em formatos diferentes do AWS WAF ou da query do Athena descrita no R7 (ex.: CloudFront, ALB).
- Campos CSV com quebra de linha dentro das aspas (cada linha física é um registro).

## Questões em aberto

1. **Blacklist de IPs.** O steering menciona persistência de blacklist em `localStorage`, mas o pedido não a inclui. Proposta: não implementar agora. Se quiser, entra como requisito adicional (botão "Bloquear IP" nos rankings e na tabela, lista persistida com exportação).
2. **Persistência da última análise.** Proposta: não persistir os logs colados (podem ser grandes e sensíveis).
