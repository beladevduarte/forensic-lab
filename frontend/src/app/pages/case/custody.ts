import { ChangeDetectionStrategy, Component, computed, inject, input, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Api, Session, problem, saveBlob } from '../../core/api';
import { shortHash, utc } from '../../core/format';
import { ChainCheck, CustodyEvent, Evidence } from '../../core/models';
import { Tag } from '../../shared/tag';

const MANUAL = ['transferida', 'lacrada', 'deslacrada', 'copiada', 'analisada externamente', 'devolvida', 'observação'];

@Component({
  selector: 'app-custody-tab',
  imports: [FormsModule, Tag],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="panel check" [class.ok]="check()?.valid" [class.bad]="check() && !check()!.valid">
      @if (check(); as c) {
        @if (c.valid) {
          <div>
            <strong>Cadeia íntegra.</strong> {{ c.events }} registros encadeados por SHA-256.
            <div class="small">Último hash <span class="hash">{{ c.headHash }}</span></div>
          </div>
        } @else {
          <div><strong>Cadeia quebrada no registro {{ c.brokenAtSeq }}:</strong> {{ c.reason }}. Os registros a partir dele não são confiáveis.</div>
        }
      }
      <div class="row">
        <button class="btn ghost small" (click)="verify()">Verificar de novo</button>
        <button class="btn ghost small" (click)="export()" title="Para conferir fora do sistema com forensic-analyzer verify-chain">Exportar JSON</button>
      </div>
    </div>

    <form class="panel add" (submit)="add($event)">
      <div>
        <label for="act">Registrar</label>
        <select id="act" name="action" [(ngModel)]="action">
          @for (a of manual; track a) { <option [value]="a">{{ a }}</option> }
        </select>
      </div>
      <div>
        <label for="evd">Evidência</label>
        <select id="evd" name="evidence" [(ngModel)]="evidenceId">
          <option [ngValue]="null">o caso todo</option>
          @for (e of evidence(); track e.id) { <option [ngValue]="e.id">{{ e.label }} {{ e.originalName }}</option> }
        </select>
      </div>
      <div class="grow">
        <label for="det">Detalhe</label>
        <input id="det" name="details" [(ngModel)]="details" placeholder="Ex.: entregue a fulano, lacre 004512, cofre 2" />
      </div>
      <button class="btn" [disabled]="!details.trim() || !session.investigator()">Registrar</button>
      @if (error()) { <p class="error small">{{ error() }}</p> }
    </form>

    <div class="panel log">
      <table>
        <thead><tr><th>#</th><th>Quando (UTC)</th><th>Ação</th><th>Evidência</th><th>Responsável</th><th>Detalhe</th><th>Hash</th></tr></thead>
        <tbody>
          @for (e of events(); track e.id) {
            <tr [class.broken]="check()?.brokenAtSeq !== null && e.seq >= (check()?.brokenAtSeq ?? Infinity)">
              <td class="mono">{{ e.seq }}</td>
              <td class="mono nowrap">{{ utc(e.at) }}</td>
              <td>{{ e.action }}</td>
              <td>@if (labels().get(e.evidenceId ?? -1); as l) { <app-tag [label]="l" /> }</td>
              <td>{{ e.actor }}</td>
              <td class="detail">{{ e.details }}</td>
              <td class="hash nowrap" [title]="'anterior ' + e.prevHash + '\\natual ' + e.hash">{{ shortHash(e.hash, 6) }}</td>
            </tr>
          }
        </tbody>
      </table>
    </div>
  `,
  styles: `
    .check { display: flex; justify-content: space-between; gap: 1rem; align-items: center; border-left-width: 4px; }
    .check.ok { border-left-color: var(--ok); }
    .check.bad { border-left-color: var(--bad); background: var(--bad-bg); }
    .add { display: flex; gap: 0.8rem; align-items: flex-end; flex-wrap: wrap; }
    .add > div { min-width: 11rem; }
    .add .grow { flex: 1; }
    .log { padding: 0.3rem 0.4rem; }
    td { font-size: 0.86rem; }
    .nowrap { white-space: nowrap; }
    .detail { word-break: break-word; max-width: 46ch; }
    tr.broken td { background: var(--bad-bg); }
  `,
})
export class CustodyTab {
  private readonly api = inject(Api);
  protected readonly session = inject(Session);
  readonly caseId = input.required<number>();
  protected readonly utc = utc;
  protected readonly shortHash = shortHash;
  protected readonly manual = MANUAL;
  protected readonly Infinity = Infinity;
  protected readonly events = signal<CustodyEvent[]>([]);
  protected readonly evidence = signal<Evidence[]>([]);
  protected readonly check = signal<ChainCheck | null>(null);
  protected readonly labels = computed(() => new Map(this.evidence().map((e) => [e.id, e.label])));
  protected readonly error = signal('');
  protected action = 'transferida';
  protected details = '';
  protected evidenceId: number | null = null;

  ngOnInit(): void {
    this.load();
    this.api.evidence(this.caseId()).subscribe((e) => this.evidence.set(e));
  }

  load(): void {
    this.api.custody(this.caseId()).subscribe((e) => this.events.set(e));
    this.verify();
  }

  verify(): void {
    this.api.verifyChain(this.caseId()).subscribe((c) => this.check.set(c));
  }

  add(e: Event): void {
    e.preventDefault();
    this.error.set('');
    this.api.addCustody(this.caseId(), { action: this.action, details: this.details, evidenceId: this.evidenceId }).subscribe({
      next: () => { this.details = ''; this.load(); },
      error: (err) => this.error.set(problem(err)),
    });
  }

  export(): void {
    saveBlob(`custodia-caso-${this.caseId()}.json`, new Blob([JSON.stringify(this.events(), null, 2)], { type: 'application/json' }));
  }
}
