import './styles/main.css';
import { h, icon } from './dom.ts';
import { createStore } from './store.ts';
import { mountDashboard } from './ui/dashboard.ts';
import { mountDossier } from './ui/dossier.ts';
import { mountTabs } from './ui/tabs.ts';
import { mountEventTable } from './ui/eventTable.ts';
import { mountSummaryTable } from './ui/summaryTable.ts';
import { mountFiltersBar } from './ui/filtersBar.ts';
import { mountInputPanel } from './ui/inputPanel.ts';
import { mountWarnings } from './ui/warnings.ts';

const app = document.getElementById('app');
if (!app) throw new Error('Elemento #app não encontrado');

const store = createStore();

app.append(
  h('header', { class: 'app-header' },
    h('span', { class: 'logo' }, icon('shield', 20)),
    h('div', { class: 'brand' }, h('h1', null, 'Analisador de Logs AWS WAF'), h('span', { class: 'brand-sub' }, 'Triagem de tráfego por IP alvo')),
    h('span', { class: 'pill', title: 'Nenhum dado sai do navegador' }, h('i', { class: 'status-dot ok' }), '100% local'),
  ),
);
const main = h('main');
app.append(main);

const slot = (parent: HTMLElement = main): HTMLElement => parent.appendChild(h('div'));
mountInputPanel(slot(), store);
mountWarnings(slot(), store);

const tabsSlot = slot();
const dossierPanel = slot();
const eventsPanel = slot();
mountDossier(dossierPanel, store);
mountDashboard(slot(dossierPanel), store);
mountFiltersBar(slot(eventsPanel), store);
mountEventTable(slot(eventsPanel), store);
mountSummaryTable(slot(eventsPanel), store);
mountTabs(tabsSlot, store, { dossier: dossierPanel, events: eventsPanel });
