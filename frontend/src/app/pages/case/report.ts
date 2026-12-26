import { ChangeDetectionStrategy, Component, effect, inject, input, output, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Api, Session, problem, saveBlob } from '../../core/api';
import { Case } from '../../core/models';

@Component({
  selector: 'app-report-tab',
  imports: [FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="layout">
      <form class="panel stack" (submit)="save($event)">
        <h2>Conclusão</h2>
        <p class="small muted">O caso só pode ser encerrado com a conclusão registrada. Encerrado, não recebe novas evidências.</p>
        <textarea name="conclusion" [(ngModel)]="conclusion" rows="9"
          placeholder="O que aconteceu, como foi confirmado, qual o impacto e o que foi feito para conter."></textarea>
        <div class="row">
          <button class="btn ghost" [disabled]="busy() || case().status === 'Closed'">Salvar conclusão</button>
          @if (case().status === 'Open') {
            <button type="button" class="btn" (click)="close()" [disabled]="busy() || !conclusion.trim() || !session.investigator()">Encerrar caso</button>
          } @else {
            <button type="button" class="btn ghost" (click)="reopen()" [disabled]="busy()">Reabrir caso</button>
          }
          @if (error()) { <span class="error small">{{ error() }}</span> }
        </div>
      </form>

      <div class="panel stack">
        <h2>Relatório técnico</h2>
        <p class="small muted">Evidências com hashes, achados, eventos citados, registro de custódia e estado da cadeia. Cada emissão
          entra na custódia com o SHA-256 do documento, então qualquer cópia pode ser conferida depois.</p>
        <div class="row">
          <button class="btn" (click)="open()">Abrir para imprimir</button>
          <button class="btn ghost" (click)="markdown()">Baixar Markdown</button>
        </div>
        @if (issued(); as r) {
          <p class="notice ok small">Emitido. SHA-256 do documento <span class="hash">{{ r }}</span></p>
        }
      </div>
    </div>
  `,
  styles: `
    .layout { display: grid; grid-template-columns: 1.3fr 1fr; gap: 1rem; align-items: start; }
    .panel + .panel { margin-top: 0; }
    @media (max-width: 960px) { .layout { grid-template-columns: minmax(0, 1fr); } }
  `,
})
export class ReportTab {
  private readonly api = inject(Api);
  protected readonly session = inject(Session);
  readonly case = input.required<Case>();
  readonly changed = output<Case>();
  protected conclusion = '';
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected readonly issued = signal('');

  constructor() {
    effect(() => (this.conclusion = this.case().conclusion));
  }

  private patch(body: Partial<Pick<Case, 'conclusion' | 'status'>>): void {
    this.busy.set(true);
    this.error.set('');
    this.api.patchCase(this.case().id, body).subscribe({
      next: (c) => { this.busy.set(false); this.changed.emit(c); },
      error: (e) => { this.busy.set(false); this.error.set(problem(e)); },
    });
  }

  save(e: Event): void {
    e.preventDefault();
    this.patch({ conclusion: this.conclusion });
  }

  close(): void {
    this.patch({ conclusion: this.conclusion, status: 'Closed' });
  }

  reopen(): void {
    this.patch({ status: 'Open' });
  }

  open(): void {
    // Abre a janela antes da requisição: depois dela o navegador trata como pop-up.
    const win = window.open('', '_blank');
    this.api.report(this.case().id, 'html').subscribe({
      next: (r) => {
        this.issued.set(r.sha256);
        const url = URL.createObjectURL(new Blob([r.text], { type: 'text/html' }));
        if (win) win.location.href = url;
        setTimeout(() => URL.revokeObjectURL(url), 60_000);
      },
      error: (e) => { win?.close(); this.error.set(problem(e)); },
    });
  }

  markdown(): void {
    this.api.report(this.case().id, 'md').subscribe({
      next: (r) => {
        this.issued.set(r.sha256);
        saveBlob(`caso-${this.case().number}.md`, new Blob([r.text], { type: 'text/markdown' }));
      },
      error: (e) => this.error.set(problem(e)),
    });
  }
}
