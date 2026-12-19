import { ChangeDetectionStrategy, Component, computed, effect, inject, input, output, signal, untracked } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Api } from '../../core/api';
import { fromUtcInput, toUtcInput, utc } from '../../core/format';
import { Finding, TimelineEvent, TimelineFilter, TimelineSummary } from '../../core/models';
import { Histogram } from '../../shared/histogram';

const PAGE = 200;

@Component({
  selector: 'app-timeline-tab',
  imports: [FormsModule, Histogram],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (summary(); as s) {
      @if (s.total) {
        <div class="panel">
          <div class="row spread">
            <h2>{{ s.total }} eventos</h2>
            <span class="muted small mono">{{ utc(s.first) }} → {{ utc(s.last) }} UTC</span>
          </div>
          <app-histogram [data]="s.histogram ?? []" [step]="s.bucketSeconds ?? 3600" [marks]="marks()" (pick)="zoom($event, s.bucketSeconds ?? 3600)" />
          <p class="muted small legend">Em vermelho, os períodos com achados. Clique numa barra para filtrar o período.</p>
        </div>

        <form class="panel filters" (submit)="apply($event)">
          <div><label for="from">De (UTC)</label><input id="from" name="from" type="datetime-local" step="1" [(ngModel)]="f.from" /></div>
          <div><label for="to">Até (UTC)</label><input id="to" name="to" type="datetime-local" step="1" [(ngModel)]="f.to" /></div>
          <div>
            <label for="src">Fonte</label>
            <select id="src" name="source" [(ngModel)]="f.source">
              <option value="">todas</option>
              @for (k of keys(s.sources); track k) { <option [value]="k">{{ k }} ({{ s.sources![k] }})</option> }
            </select>
          </div>
          <div>
            <label for="kind">Tipo</label>
            <select id="kind" name="kind" [(ngModel)]="f.kind">
              <option value="">todos</option>
              @for (k of keys(s.kinds); track k) { <option [value]="k">{{ k }} ({{ s.kinds![k] }})</option> }
            </select>
          </div>
          <div><label for="ip">IP</label><input id="ip" name="ip" class="mono" [(ngModel)]="f.ip" /></div>
          <div><label for="user">Usuário</label><input id="user" name="user" [(ngModel)]="f.user" /></div>
          <div class="wide"><label for="q">Texto</label><input id="q" name="q" [(ngModel)]="f.q" placeholder="trecho da mensagem" /></div>
          <div class="actions">
            <button class="btn">Filtrar</button>
            <button type="button" class="btn ghost" (click)="reset()">Limpar</button>
          </div>
        </form>

        @if (refs().length) {
          <p class="notice small">
            Mostrando os {{ refs().length }} eventos citados no achado selecionado.
            <button class="btn ghost small" (click)="clearRefs.emit()">Ver todos</button>
          </p>
        }

        <div class="panel table">
          <table>
            <thead><tr><th>Horário (UTC)</th><th>Fonte</th><th>Tipo</th><th>Host</th><th>Usuário</th><th>IP</th><th>Evento</th></tr></thead>
            <tbody>
              @for (e of items(); track e.id) {
                <tr [class.flag]="flagged().has(e.ref)" (click)="open.set(open() === e.id ? null : e.id)">
                  <td class="mono nowrap">{{ utc(e.timestamp) }}</td>
                  <td class="mono small">{{ e.ref }}</td>
                  <td><span class="kind">{{ e.kind }}</span></td>
                  <td class="small">{{ e.host }}</td>
                  <td>{{ e.user }}</td>
                  <td class="mono small">
                    @if (e.ip) { <button class="ip" (click)="byIp(e.ip, $event)" title="Filtrar por este IP">{{ e.ip }}</button> }
                  </td>
                  <td>{{ e.message }}</td>
                </tr>
                @if (open() === e.id && e.raw) {
                  <tr class="raw"><td colspan="7"><pre>{{ e.raw }}</pre></td></tr>
                }
              } @empty {
                <tr><td colspan="7" class="empty">Nenhum evento com esses filtros.</td></tr>
              }
            </tbody>
          </table>
          @if (total() > items().length) {
            <div class="more">
              <span class="muted small">{{ items().length }} de {{ total() }}</span>
              <button class="btn ghost small" (click)="more()">Carregar mais</button>
            </div>
          }
        </div>
      } @else {
        <div class="panel">
          <p class="empty">Nenhum evento importado. Rode o analisador nos logs do caso e importe o resultado na aba Achados.</p>
        </div>
      }
    }
  `,
  styles: `
    .legend { margin: 0.4rem 0 0; }
    .filters { display: grid; grid-template-columns: repeat(6, 1fr); gap: 0.7rem; margin-top: 1rem; }
    .filters .wide { grid-column: span 4; }
    .filters .actions { grid-column: span 2; display: flex; gap: 0.5rem; align-items: flex-end; }
    .notice { margin: 1rem 0 0; display: flex; justify-content: space-between; align-items: center; }
    .table { padding: 0.3rem 0.4rem; margin-top: 1rem; }
    td { font-size: 0.86rem; }
    tbody tr { cursor: pointer; }
    tbody tr:hover td { background: #fafaf7; }
    tr.flag td:first-child { box-shadow: inset 3px 0 0 var(--bad); }
    .nowrap { white-space: nowrap; }
    .kind { font: 0.74rem var(--mono); background: var(--rule-2); padding: 0.05rem 0.35rem; border-radius: 2px; }
    .ip { background: none; border: 0; padding: 0; font: inherit; color: inherit; text-decoration: underline dotted; cursor: pointer; }
    .raw td { background: #f7f7f4; }
    pre { margin: 0; font: 0.78rem/1.45 var(--mono); white-space: pre-wrap; word-break: break-all; }
    .more { display: flex; justify-content: space-between; align-items: center; padding: 0.6rem; }
    @media (max-width: 900px) { .filters { grid-template-columns: repeat(2, minmax(0, 1fr)); } .filters .wide, .filters .actions { grid-column: span 2; } }
  `,
})
export class TimelineTab {
  private readonly api = inject(Api);
  readonly caseId = input.required<number>();
  readonly refs = input<string[]>([]);
  readonly clearRefs = output<void>();

  protected readonly utc = utc;
  protected readonly summary = signal<TimelineSummary | null>(null);
  protected readonly items = signal<TimelineEvent[]>([]);
  protected readonly total = signal(0);
  protected readonly open = signal<number | null>(null);
  private readonly findings = signal<Finding[]>([]);
  protected readonly marks = computed(() => this.findings().map((f) => ({ from: f.firstSeen, to: f.lastSeen })));
  protected readonly flagged = computed(() => new Set(this.findings().flatMap((f) => f.eventRefs)));
  protected f: { from: string; to: string; source: string; kind: string; ip: string; user: string; q: string } = this.blank();

  constructor() {
    effect(() => {
      const id = this.caseId();
      untracked(() => {
        this.api.summary(id).subscribe((s) => this.summary.set(s));
        this.api.findings(id).subscribe((f) => this.findings.set(f));
      });
    });
    effect(() => {
      this.refs();
      untracked(() => this.query());
    });
  }

  protected keys(o?: Record<string, number>): string[] {
    return o ? Object.keys(o) : [];
  }

  private blank() {
    return { from: '', to: '', source: '', kind: '', ip: '', user: '', q: '' };
  }

  private filter(offset = 0): TimelineFilter {
    const refs = this.refs();
    if (refs.length) return { refs: refs.join(','), offset };
    return { ...this.f, from: fromUtcInput(this.f.from), to: fromUtcInput(this.f.to), offset };
  }

  query(): void {
    this.api.timeline(this.caseId(), this.filter(), PAGE).subscribe((r) => {
      this.items.set(r.items);
      this.total.set(r.total);
    });
  }

  more(): void {
    this.api.timeline(this.caseId(), this.filter(this.items().length), PAGE).subscribe((r) => {
      this.items.update((list) => [...list, ...r.items]);
    });
  }

  apply(e: Event): void {
    e.preventDefault();
    if (this.refs().length) this.clearRefs.emit();
    else this.query();
  }

  reset(): void {
    this.f = this.blank();
    this.apply(new Event('submit'));
  }

  zoom(at: string, stepSeconds: number): void {
    const start = new Date(at);
    const end = new Date(start.getTime() + stepSeconds * 1000 - 1000);
    this.f = { ...this.f, from: toUtcInput(start.toISOString()), to: toUtcInput(end.toISOString()) };
    this.apply(new Event('submit'));
  }

  byIp(ip: string, e: Event): void {
    e.stopPropagation();
    this.f = { ...this.blank(), ip };
    this.apply(new Event('submit'));
  }
}
