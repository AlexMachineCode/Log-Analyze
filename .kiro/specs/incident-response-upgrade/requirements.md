# Requisitos: Produtividade e resposta a incidentes

Complementa `aws-waf-analyzer`. Restrições de `.kiro/steering/tech.md` valem aqui: TypeScript estrito, CSS puro, 100% client-side, interface em pt-BR, sem testes automatizados.

## R1. Janela temporal das queries do Athena

**História:** Como analista, quero escolher o período uma vez e ter todas as queries copiadas já com as datas certas.

1. O cabeçalho do card de importação DEVE ter um seletor com "Hoje", "Últimas 24h", "Últimos 7 dias" e "Personalizado". O padrão é "Últimas 24h".
2. "Personalizado" DEVE mostrar inputs de data/hora de início e fim. Valores vazios, inválidos ou com início maior que o fim DEVEM bloquear a cópia e mostrar mensagem.
3. O período DEVE virar partições no formato `YYYY/MM/DD/HH` em UTC (partição do Firehose/WAF). "Hoje" começa à 00:00 do dia local do navegador. Entradas personalizadas são lidas no fuso local.
4. As partições DEVEM substituir `date >= '...'` e `date <= '...'` na Query 1, na Query 2 e no botão "Copiar Query do IP" da tabela de Hunting.
5. O cálculo DEVE ocorrer no clique, para que "Últimas 24h" use o instante atual.
6. O seletor DEVE mostrar o intervalo resultante e o fuso (UTC).

## R2. Diagnóstico & Ação Sugerida (Dossiê, Query 2)

1. O Dossiê DEVE exibir um card compacto com badge de risco (`Crítico`, `Alto`, `Médio`, `Baixo / Provável Legítimo`), justificativa de 1 a 2 frases e recomendação.
2. O risco DEVE ser calculado por pontuação objetiva sobre: bloqueios, dispersão de rotas, pico de req/min e categorias ofensivas (`Exploit / Sonda`, `Path Traversal / LFI`, `SQLi / Injection`, `SSRF / Metadata`, `Exposição / Config`, `Auth / Brute Force`).
3. Sem nenhuma categoria ofensiva, o risco NÃO PODE passar de `Médio`.
4. Recomendações: Crítico e Alto → blacklist do WAF; Médio → monitorar / rate-limit; Baixo → provável tráfego legítimo / avaliar exceção de regra.
5. O botão "Copiar Encaminhamento" DEVE copiar bloco com Alvo, Janela, Risco, Ação sugerida, Evidências principais e Regras acionadas.
6. O diagnóstico NÃO DEVE mudar com o filtro de ação (R3): considera todos os eventos.

## R3. Filtro rápido por ação no Dossiê

1. O topo do Dossiê DEVE ter seletor segmentado "Todos os eventos", "Apenas BLOCK" e "Apenas ALLOW", com contagens.
2. O filtro DEVE afetar a timeline, regras/métodos e endpoints. NÃO afeta o cabeçalho do alvo, o diagnóstico nem o resumo para ticket.
3. Cliques que levam à aba Timeline & Eventos DEVEM carregar a ação escolhida como filtro.
4. Visão sem eventos DEVE mostrar estado vazio, sem erro.
