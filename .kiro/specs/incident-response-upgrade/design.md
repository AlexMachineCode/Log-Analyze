# Design: Produtividade e resposta a incidentes

## Módulos

- `src/athena.ts` (novo): `QueryWindow`, `resolveRange(win, now)` → `{from, to, label}` ou `{error}`, `huntingQuery(range)`, `investigateQuery(range, ip?)`. Substitui as constantes de query de `sample.ts`.
- `src/risk.ts` (novo): `assessRisk(d: Dossier)` → `{level, score, factors, rationale, recommendation}` e `buildReferral(d, risk, tz)` → texto do encaminhamento.
- `store.ts`: novos campos `queryWindow` e `dossierAction` (`ALL | BLOCK | ALLOW`).
- `ui/inputPanel.ts`: seletor de janela; botões de query chamam `athena.ts` no clique.
- `ui/summaryTable.ts`: botão por linha usa `store.queryWindow`.
- `ui/dossier.ts`: seletor de ação, card de diagnóstico, e visão filtrada (`buildDossier` sobre eventos filtrados, com cache por `events` + ação).

## Pontuação de risco

| Sinal | Pontos |
|---|---|
| Bloqueios ≥ 10 / ≥ 30 / ≥ 100 | 1 / 2 / 3 |
| Alta dispersão de rotas (`highDispersion`) | 1 |
| Pico ≥ 30 / ≥ 100 req/min | 1 / 2 |
| Categoria ofensiva forte (LFI, SQLi, SSRF, Exploit) | 2 cada |
| Categoria ofensiva (Exposição, Brute Force) | 1 cada |
| Teto da soma de categorias | 6 |

Níveis: ≥ 8 Crítico, ≥ 5 Alto, ≥ 2 Médio, senão Baixo. Sem categoria ofensiva o nível máximo é Médio, para que volume ou pico isolados não gerem recomendação de blacklist.

## Segurança

O IP inserido na Query 2 continua validado por regex de caracteres de endereço. As datas vêm de `Date` e são formatadas numericamente, sem texto livre no SQL.
