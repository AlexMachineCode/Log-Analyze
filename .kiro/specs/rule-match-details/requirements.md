# Requisitos: Motivo real do bloqueio (sub-regra e dados do match)

Restrições de `.kiro/steering/tech.md` valem aqui. Complementa `incident-response-upgrade`.

## R1. Query 2
1. A Query 2 (botão da importação e botão por linha do Hunting) DEVE incluir `sub_regra`, `match_location` e `matched_data` no SELECT, extraídos em SQL de `rulegrouplist` e `terminatingrulematchdetails`.

## R2. Parser
1. Colunas opcionais `sub_regra`, `match_location` e `matched_data` em CSV/TSV (por cabeçalho) e no JSON (chaves com o mesmo nome ou, no JSON nativo do WAF, `ruleGroupList[].terminatingRule.ruleId` e `terminatingRuleMatchDetails[0]`).
2. Entradas sem essas colunas DEVEM continuar funcionando sem mudança.
3. Com `sub_regra` preenchida, o rótulo da regra DEVE ser `terminatingruleid > sub_regra`. O `terminatingRuleId` original é preservado.

## R3. Interface
1. Dossiê: card de regras mostra `Grupo > Sub-regra` e lista os principais exemplos de `match_location` + `matched_data`.
2. Timeline & Eventos: coluna Regra mostra `Grupo > Sub-regra` e, com `matched_data` não vazio, uma linha `Local: <local> | Match: <dado>`.
3. Filtro de regra aceita tanto o grupo (todas as sub-regras) quanto o rótulo completo.
4. Encaminhamento: usa o rótulo `Grupo > Sub-regra` e cita uma amostra de match nas evidências.
