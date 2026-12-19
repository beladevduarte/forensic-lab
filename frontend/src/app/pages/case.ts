import { ChangeDetectionStrategy, Component, effect, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { Api, problem } from '../core/api';
import { utc } from '../core/format';
import { Case } from '../core/models';
import { CustodyTab } from './case/custody';
import { EvidenceTab } from './case/evidence';
import { FindingsTab } from './case/findings';
import { ReportTab } from './case/report';
import { TimelineTab } from './case/timeline';

type Tab = 'evidencias' | 'linha' | 'achados' | 'custodia' | 'relatorio';

@Component({
  selector: 'app-case',
  imports: [RouterLink, FormsModule, EvidenceTab, TimelineTab, FindingsTab, CustodyTab, ReportTab],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (c(); as c) {
      <a routerLink="/casos" class="back">Casos</a>
      <div class="head">
        <div>
          <div class="number">Caso {{ c.number }}
            <span class="status" [class]="c.status === 'Open' ? 'warn' : 'neutral'">{{ c.status === 'Open' ? 'em andamento' : 'encerrado em ' + utc(c.closedAt, false) }}</span>
          </div>
          <h1>{{ c.title }}</h1>
          <p class="muted">Responsável: {{ c.leadInvestigator }} · aberto em {{ utc(c.createdAt, false) }} UTC</p>
          @if (c.description) { <p class="scope">{{ c.description }}</p> }
        </div>
        <dl>
          <div><dt>Evidências</dt><dd>{{ c.evidenceCount }}</dd></div>
          <div><dt>Eventos</dt><dd>{{ c.eventCount }}</dd></div>
          <div><dt>Achados</dt><dd>{{ c.findingCount }}</dd></div>
        </dl>
      </div>

      <nav role="tablist">
        @for (t of tabs; track t.id) {
          <button role="tab" [attr.aria-selected]="tab() === t.id" [class.on]="tab() === t.id" (click)="tab.set(t.id)">{{ t.label }}</button>
        }
      </nav>

      @switch (tab()) {
        @case ('evidencias') { <app-evidence-tab [caseId]="c.id" [closed]="c.status === 'Closed'" (changed)="reload()" /> }
        @case ('linha') { <app-timeline-tab [caseId]="c.id" [refs]="refs()" (clearRefs)="refs.set([])" /> }
        @case ('achados') { <app-findings-tab [caseId]="c.id" (showEvents)="showEvents($event)" (imported)="reload()" /> }
        @case ('custodia') { <app-custody-tab [caseId]="c.id" /> }
        @case ('relatorio') { <app-report-tab [case]="c" (changed)="c$.set($event)" /> }
      }
    } @else if (error()) {
      <p class="error">{{ error() }}</p>
    }
  `,
  styles: `
    .back { font-size: 0.85rem; color: var(--ink-3); text-decoration: none; }
    .back::before { content: '← '; }
    .head { display: flex; justify-content: space-between; gap: 2rem; margin: 0.6rem 0 1.4rem; }
    .number { font: 500 0.85rem var(--mono); color: var(--ink-2); display: flex; gap: 0.7rem; align-items: center; margin-bottom: 0.2rem; }
    .scope { max-width: 70ch; margin-top: 0.6rem; }
    dl { display: flex; gap: 1.6rem; margin: 0; }
    dt { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--ink-3); }
    dd { margin: 0; font: 600 1.6rem var(--cond); }
    nav { display: flex; gap: 0.2rem; border-bottom: 1px solid var(--rule); margin-bottom: 1.2rem; }
    nav button { background: none; border: 0; border-bottom: 2px solid transparent; padding: 0.55rem 0.9rem; font: 500 0.9rem var(--sans); color: var(--ink-2); cursor: pointer; margin-bottom: -1px; }
    nav button.on { color: var(--ink); border-bottom-color: var(--ink); }
    @media (max-width: 720px) {
      .head { flex-direction: column; gap: 1rem; }
      nav { overflow-x: auto; }
      nav button { white-space: nowrap; margin-bottom: 0; }
    }
  `,
})
export class CasePage {
  private readonly api = inject(Api);
  readonly id = input.required<string>();
  protected readonly utc = utc;
  protected readonly c$ = signal<Case | null>(null);
  protected readonly c = this.c$.asReadonly();
  protected readonly error = signal('');
  protected readonly tab = signal<Tab>('evidencias');
  protected readonly refs = signal<string[]>([]);
  protected readonly tabs: { id: Tab; label: string }[] = [
    { id: 'evidencias', label: 'Evidências' },
    { id: 'linha', label: 'Linha do tempo' },
    { id: 'achados', label: 'Achados' },
    { id: 'custodia', label: 'Cadeia de custódia' },
    { id: 'relatorio', label: 'Conclusão e relatório' },
  ];

  constructor() {
    effect(() => {
      this.id();
      this.reload();
    });
  }

  reload(): void {
    this.api.case(Number(this.id())).subscribe({
      next: (c) => this.c$.set(c),
      error: (e) => this.error.set(problem(e)),
    });
  }

  showEvents(refs: string[]): void {
    this.refs.set(refs);
    this.tab.set('linha');
  }
}
