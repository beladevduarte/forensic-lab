import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink, RouterOutlet } from '@angular/router';
import { Session } from './core/api';
import { DEMO } from './demo/demo-mode';

@Component({
  selector: 'app-shell',
  imports: [RouterOutlet, RouterLink, FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <header>
      <a routerLink="/casos" class="brand">
        <img src="favicon.svg" alt="" width="24" height="24" />
        Forensic Lab
      </a>
      <span class="clock">horários em UTC</span>
      <div class="who">
        @if (editing() || !session.investigator()) {
          <form (submit)="save($event)" class="row">
            <input name="who" [(ngModel)]="who" placeholder="Seu nome, para a custódia" aria-label="Nome de quem está agindo" required />
            <input name="key" type="password" [(ngModel)]="key" placeholder="X-Api-Key (se houver)" aria-label="Chave da API" />
            <button class="btn small" [disabled]="!who.trim()">Salvar</button>
          </form>
        } @else {
          <button class="link" (click)="editing.set(true)" title="Trocar">
            Agindo como <strong>{{ session.investigator() }}</strong>
          </button>
        }
      </div>
    </header>
    @if (!session.investigator()) {
      <p class="warn">Informe seu nome antes de registrar qualquer coisa: cada ação entra na cadeia de custódia com o nome de quem agiu.</p>
    }
    @if (demo) {
      <p class="demo">Demonstração com um caso fictício gravado da API. Hash e custódia são calculados no seu navegador; o que for registrado some ao recarregar. <a href="https://github.com/beladevduarte/forensic-lab" target="_blank" rel="noopener">Código no GitHub</a></p>
    }
    <main><router-outlet /></main>
  `,
  styles: `
    .demo { margin: 0; padding: 0.55rem 2rem; background: #e9eaec; color: #3a3e47; font-size: 0.85rem; }
    header { display: flex; align-items: center; gap: 1.5rem; padding: 0.7rem 2rem; background: var(--ink); color: #f3f3f0; position: sticky; top: 0; z-index: 10; }
    .brand { display: flex; align-items: center; gap: 0.6rem; font: 600 1.1rem var(--cond); text-decoration: none; color: #fff; letter-spacing: 0.02em; }
    .clock { font: 0.75rem var(--mono); color: #9aa0aa; flex: 1; }
    .who input { width: 13rem; background: #23262d; border-color: #3a3e47; color: #fff; padding: 0.3rem 0.5rem; }
    .who .row { gap: 0.4rem; flex-wrap: nowrap; }
    .who .btn { background: var(--tag); color: var(--tag-ink); border-color: var(--tag); }
    .link { background: none; border: 0; color: #c9cdd4; font: inherit; cursor: pointer; }
    .link strong { color: #fff; font-weight: 500; }
    .warn { margin: 0; padding: 0.6rem 2rem; background: var(--warn-bg); color: var(--warn); border-bottom: 1px solid #efdcae; }
    main { max-width: 1280px; margin: 0 auto; padding: 1.8rem 2rem 4rem; }
  `,
})
export class Shell {
  protected readonly demo = DEMO;
  protected readonly session = inject(Session);
  protected readonly editing = signal(false);
  protected who = this.session.investigator();
  protected key = this.session.apiKey();

  save(e: Event): void {
    e.preventDefault();
    if (!this.who.trim()) return;
    this.session.save(this.who, this.key);
    this.editing.set(false);
  }
}
