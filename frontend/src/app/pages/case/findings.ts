import { ChangeDetectionStrategy, Component, computed, inject, input, output, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Api, Session, problem } from '../../core/api';
import { utc } from '../../core/format';
import { Evidence, Finding, Severity } from '../../core/models';
import { SeverityBadge } from '../../shared/tag';

@Component({
  selector: 'app-findings-tab',
  imports: [FormsModule, SeverityBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="layout">
      <section>
        @if (items().length) {
          <div class="counts">
            @for (s of order; track s) {
              @if (count()[s]) { <span><app-severity [value]="s" /> {{ count()[s] }}</span> }
            }
          </div>
          <ol class="panel">
            @for (f of items(); track f.id) {
              <li>
                <div class="line">
                  <app-severity [value]="f.severity" />
                  <h3>{{ f.title }}</h3>
                </div>
                <p>{{ f.summary }}</p>
                <div class="meta small">
                  <span class="mono">{{ utc(f.firstSeen) }}{{ f.lastSeen !== f.firstSeen ? ' → ' + utc(f.lastSeen).slice(11) : '' }}</span>
                  @if (f.technique) {
                    <a [href]="attackUrl(f.technique)" target="_blank" rel="noopener" class="mono">{{ f.technique }}</a>
                  }
                  <span class="mono muted">{{ f.ruleId }}</span>
                  <button class="btn ghost small" (click)="showEvents.emit(f.eventRefs)" [disabled]="!f.eventRefs.length">
                    Ver {{ f.eventRefs.length }} evento(s)
                  </button>
                </div>
              </li>
            }
          </ol>
        } @else {
          <div class="panel"><p class="empty">Nenhum achado ainda.</p></div>
        }
      </section>

      <aside class="panel stack">
        <h2>Importar análise</h2>
        <p class="small muted">Rode o analisador sobre os logs do caso e envie o JSON gerado. O hash do lote entra na cadeia de custódia.</p>
        <pre class="cmd">forensic-analyzer analyze auth.log access.log \\
  --year 2026 --tz=-03:00 -o analise.json</pre>
        <div>
          <label for="ev">Evidência de origem</label>
          <select id="ev" name="ev" [(ngModel)]="evidenceId">
            <option [ngValue]="null">várias ou nenhuma</option>
            @for (e of evidence(); track e.id) { <option [ngValue]="e.id">{{ e.label }} {{ e.originalName }}</option> }
          </select>
        </div>
        <div>
          <label for="json">Arquivo da análise</label>
          <input id="json" type="file" accept=".json,application/json" (change)="read($event)" />
        </div>
        @if (preview(); as p) {
          <p class="small">{{ p.events }} eventos e {{ p.findings }} achados de {{ p.analyzer }}.</p>
        }
        <button class="btn" (click)="send()" [disabled]="!payload() || busy() || !session.investigator()">Importar</button>
        @if (message()) { <p class="small" [class.error]="failed()">{{ message() }}</p> }
      </aside>
    </div>
  `,
  styles: `
    .layout { display: grid; grid-template-columns: minmax(0, 1fr) 320px; gap: 1rem; align-items: start; }
    .counts { display: flex; gap: 1rem; margin-bottom: 0.7rem; font: 600 0.9rem var(--mono); }
    .counts span { display: flex; gap: 0.4rem; align-items: center; }
    ol { list-style: none; margin: 0; padding: 0; }
    li { padding: 1rem 1.3rem; border-bottom: 1px solid var(--rule-2); }
    li:last-child { border-bottom: 0; }
    .line { display: flex; gap: 0.8rem; align-items: center; }
    li p { margin: 0.45rem 0 0.5rem; max-width: 80ch; color: var(--ink-2); }
    .meta { display: flex; gap: 1rem; align-items: center; flex-wrap: wrap; }
    .cmd { font: 0.74rem/1.5 var(--mono); background: var(--ink); color: #e6e6e1; padding: 0.6rem 0.7rem; border-radius: 2px; overflow-x: auto; margin: 0; }
    @media (max-width: 960px) { .layout { grid-template-columns: minmax(0, 1fr); } }
  `,
})
export class FindingsTab {
  private readonly api = inject(Api);
  protected readonly session = inject(Session);
  readonly caseId = input.required<number>();
  readonly showEvents = output<string[]>();
  readonly imported = output<void>();

  protected readonly utc = utc;
  protected readonly order: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
  protected readonly items = signal<Finding[]>([]);
  protected readonly evidence = signal<Evidence[]>([]);
  protected readonly payload = signal<{ analyzer: string; events: unknown[]; findings: unknown[] } | null>(null);
  protected readonly preview = computed(() => {
    const p = this.payload();
    return p ? { analyzer: p.analyzer, events: p.events.length, findings: p.findings.length } : null;
  });
  protected readonly count = computed(() => {
    const c: Partial<Record<Severity, number>> = {};
    for (const f of this.items()) c[f.severity] = (c[f.severity] ?? 0) + 1;
    return c;
  });
  protected readonly busy = signal(false);
  protected readonly message = signal('');
  protected readonly failed = signal(false);
  protected evidenceId: number | null = null;

  ngOnInit(): void {
    this.load();
    this.api.evidence(this.caseId()).subscribe((e) => this.evidence.set(e));
  }

  load(): void {
    this.api.findings(this.caseId()).subscribe((f) => this.items.set(f));
  }

  attackUrl(t: string): string {
    return `https://attack.mitre.org/techniques/${t.replace('.', '/')}/`;
  }

  async read(e: Event): Promise<void> {
    const f = (e.target as HTMLInputElement).files?.[0];
    this.payload.set(null);
    this.message.set('');
    if (!f) return;
    try {
      const data = JSON.parse(await f.text());
      if (!Array.isArray(data.events) || !Array.isArray(data.findings)) throw new Error();
      this.payload.set({ analyzer: data.analyzer ?? 'analisador', events: data.events, findings: data.findings });
    } catch {
      this.failed.set(true);
      this.message.set('Arquivo não é uma análise do forensic-analyzer.');
    }
  }

  send(): void {
    const p = this.payload();
    if (!p) return;
    this.busy.set(true);
    this.api.importAnalysis(this.caseId(), { ...p, evidenceId: this.evidenceId }).subscribe({
      next: (r) => {
        this.busy.set(false);
        this.failed.set(false);
        this.message.set(`Importados ${r.events} eventos e ${r.findings} achados. Lote ${r.sha256.slice(0, 16)}… registrado na custódia.`);
        this.payload.set(null);
        (document.getElementById('json') as HTMLInputElement).value = '';
        this.load();
        this.imported.emit();
      },
      error: (err) => {
        this.busy.set(false);
        this.failed.set(true);
        this.message.set(problem(err));
      },
    });
  }
}
