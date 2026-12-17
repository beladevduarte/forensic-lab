import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Api, Session, problem } from '../core/api';
import { utc } from '../core/format';
import { Case } from '../core/models';

@Component({
  selector: 'app-cases',
  imports: [RouterLink, FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="row spread head">
      <div>
        <h1>Casos</h1>
        <p class="muted">Cada caso guarda as evidências, a cadeia de custódia, a linha do tempo e o relatório da investigação.</p>
      </div>
      <button class="btn" (click)="creating.set(!creating())" [disabled]="!session.investigator()">Abrir caso</button>
    </div>

    @if (creating()) {
      <form class="panel stack" (submit)="create($event)">
        <div>
          <label for="t">Título</label>
          <input id="t" name="title" [(ngModel)]="title" placeholder="Ex.: Acesso indevido ao servidor web" required minlength="3" />
        </div>
        <div>
          <label for="d">Escopo e contexto</label>
          <textarea id="d" name="description" [(ngModel)]="description"
            placeholder="O que motivou a investigação, quais sistemas estão em escopo, quem autorizou."></textarea>
        </div>
        <div class="row">
          <button class="btn" [disabled]="title.trim().length < 3 || busy()">Abrir</button>
          <button type="button" class="btn ghost" (click)="creating.set(false)">Cancelar</button>
          @if (error()) { <span class="error">{{ error() }}</span> }
        </div>
      </form>
    }

    <div class="panel list">
      @if (cases().length) {
        <table>
          <thead><tr><th>Número</th><th>Título</th><th>Responsável</th><th>Evidências</th><th>Eventos</th><th>Achados</th><th>Aberto em</th><th>Situação</th></tr></thead>
          <tbody>
            @for (c of cases(); track c.id) {
              <tr>
                <td class="mono"><a [routerLink]="['/casos', c.id]">{{ c.number }}</a></td>
                <td><a [routerLink]="['/casos', c.id]" class="title">{{ c.title }}</a></td>
                <td>{{ c.leadInvestigator }}</td>
                <td class="num">{{ c.evidenceCount }}</td>
                <td class="num">{{ c.eventCount }}</td>
                <td class="num">{{ c.findingCount }}</td>
                <td class="mono">{{ utc(c.createdAt, false) }}</td>
                <td><span class="status" [class]="c.status === 'Open' ? 'warn' : 'neutral'">{{ c.status === 'Open' ? 'em andamento' : 'encerrado' }}</span></td>
              </tr>
            }
          </tbody>
        </table>
      } @else if (loaded()) {
        <p class="empty">Nenhum caso ainda. {{ loadError() || 'Abra o primeiro para registrar evidências.' }}</p>
      }
    </div>
  `,
  styles: `
    .head { margin-bottom: 1.2rem; align-items: flex-end; }
    .head p { margin: 0.3rem 0 0; }
    form { margin-bottom: 1rem; }
    .list { padding: 0.4rem 0.6rem; }
    .title { text-decoration: none; font-weight: 500; }
    .title:hover { text-decoration: underline; }
    .num { font-family: var(--mono); text-align: right; width: 5rem; }
  `,
})
export class CasesPage {
  private readonly api = inject(Api);
  private readonly router = inject(Router);
  protected readonly session = inject(Session);
  protected readonly utc = utc;
  protected readonly cases = signal<Case[]>([]);
  protected readonly loaded = signal(false);
  protected readonly loadError = signal('');
  protected readonly creating = signal(false);
  protected readonly busy = signal(false);
  protected readonly error = signal('');
  protected title = '';
  protected description = '';

  constructor() {
    this.api.cases().subscribe({
      next: (c) => { this.cases.set(c); this.loaded.set(true); },
      error: (e) => { this.loadError.set(problem(e)); this.loaded.set(true); },
    });
  }

  create(e: Event): void {
    e.preventDefault();
    this.busy.set(true);
    this.api.createCase({ title: this.title, description: this.description }).subscribe({
      next: (c) => this.router.navigate(['/casos', c.id]),
      error: (err) => { this.error.set(problem(err)); this.busy.set(false); },
    });
  }
}
