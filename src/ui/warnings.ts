import { h, replaceChildren } from '../dom.ts';
import { formatNumber } from '../format.ts';
import type { Store } from '../store.ts';

const MAX_SHOWN = 200;

export function mountWarnings(root: HTMLElement, store: Store): void {
  const details = h('details', { class: 'warnings' });
  root.append(details);

  const render = (): void => {
    const { warnings, events, summaries, analyzed } = store.getState();
    details.hidden = !analyzed || warnings.length === 0;
    if (details.hidden) return;
    const items = warnings.slice(0, MAX_SHOWN).map((w) =>
      h('li', null,
        h('strong', null, w.line > 0 ? `Linha ${w.line}: ` : ''),
        w.message, ' ',
        h('code', null, w.snippet),
      ),
    );
    replaceChildren(
      details,
      h('summary', null,
        `⚠ ${formatNumber(warnings.length)} linha(s) ignorada(s) · ${summaries.length > 0 ? `${formatNumber(summaries.length)} IP(s) no resumo` : `${formatNumber(events.length)} evento(s) válido(s)`}`),
      h('ul', null, ...items),
      warnings.length > MAX_SHOWN && h('p', { class: 'hint' }, `Mostrando os primeiros ${MAX_SHOWN} avisos.`),
    );
  };
  store.subscribe(render);
  render();
}
