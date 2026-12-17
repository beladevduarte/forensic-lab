import { HttpEventType } from '@angular/common/http';
import { ChangeDetectionStrategy, Component, inject, input, output, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { Api, Session, problem, saveBlob } from '../../core/api';
import { KIND, bytes, fromUtcInput, utc } from '../../core/format';
import { Evidence, EvidenceKind } from '../../core/models';
import { BROWSER_HASH_LIMIT, isSha256, sha256 } from '../../core/sha256';
import { Tag, VerificationBadge } from '../../shared/tag';

@Component({
  selector: 'app-evidence-tab',
  imports: [FormsModule, Tag, VerificationBadge],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (!closed()) {
      <form class="panel intake" (submit)="submit($event)">
        <h2>Registrar evidência</h2>
        <p class="muted small">O arquivo é guardado pelo próprio SHA-256, em modo somente leitura. Se o hash anotado na aquisição for informado,
          o servidor recusa um arquivo diferente e registra a recusa.</p>
        <div class="grid-2">
          <div>
            <label for="f">Arquivo</label>
            <input id="f" type="file" (change)="pick($event)" required />
          </div>
          <div>
            <label for="k">Tipo</label>
            <select id="k" name="kind" [(ngModel)]="kind">
              @for (k of kinds; track k) { <option [value]="k">{{ KIND[k] }}</option> }
            </select>
          </div>
          <div>
            <label for="d">Descrição</label>
            <input id="d" name="description" [(ngModel)]="description" placeholder="Ex.: auth.log do srv-web-01" />
          </div>
          <div>
            <label for="s">Origem</label>
            <input id="s" name="source" [(ngModel)]="source" placeholder="Onde e como foi coletada" />
          </div>
          <div>
            <label for="a">Adquirida em (UTC)</label>
            <input id="a" name="acquiredAt" type="datetime-local" step="1" [(ngModel)]="acquiredAt" />
          </div>
          <div>
            <label for="h">SHA-256 da aquisição</label>
            <input id="h" name="expected" class="mono" [(ngModel)]="expected" placeholder="opcional" />
          </div>
        </div>
        @if (file(); as f) {
          <p class="hashline small">
            {{ f.name }} · {{ bytes(f.size) }}
            @if (hashing()) { · calculando SHA-256 no navegador… }
            @else if (localHash()) { · SHA-256 local <span class="hash">{{ localHash() }}</span> }
            @else if (f.size > limit) { · grande demais para calcular aqui; use <code>forensic-analyzer hash</code> e cole acima }
          </p>
        }
        <div class="row">
          <button class="btn" [disabled]="!file() || busy() || !session.investigator() || (expected && !isSha256(expected))">
            {{ busy() ? 'Enviando ' + progress() + '%' : 'Registrar' }}
          </button>
          @if (expected && !isSha256(expected)) { <span class="error small">SHA-256 tem 64 caracteres hexadecimais.</span> }
          @if (error()) { <span class="error">{{ error() }}</span> }
        </div>
      </form>
    }

    <div class="panel list">
      @for (e of items(); track e.id) {
        <article [class.bad]="e.lastVerification === 'Mismatch' || e.lastVerification === 'Missing'">
          <div class="top">
            <app-tag [label]="e.label" />
            <strong>{{ e.description || e.originalName }}</strong>
            <span class="muted small">{{ KIND[e.kind] }} · {{ bytes(e.size) }}</span>
            <span class="grow"></span>
            <app-verification [value]="e.lastVerification" />
            @if (e.stored) {
              <button class="btn ghost small" (click)="verify(e)" [disabled]="working() === e.id">Verificar integridade</button>
              <button class="btn ghost small" (click)="download(e)">Baixar cópia</button>
            }
          </div>
          <dl>
            <dt>SHA-256</dt><dd class="hash">{{ e.sha256 }}</dd>
            @if (e.sha1) { <dt>SHA-1</dt><dd class="hash">{{ e.sha1 }}</dd> }
            @if (e.md5) { <dt>MD5</dt><dd class="hash">{{ e.md5 }}</dd> }
            <dt>Arquivo</dt><dd class="mono">{{ e.originalName }}</dd>
            <dt>Aquisição</dt><dd>{{ utc(e.acquiredAt) }} por {{ e.acquiredBy }}{{ e.source ? ' · ' + e.source : '' }}</dd>
            @if (e.lastVerifiedAt) { <dt>Última verificação</dt><dd>{{ utc(e.lastVerifiedAt) }}</dd> }
          </dl>
          @if (e.lastVerification === 'Mismatch') {
            <p class="notice bad small">O arquivo guardado não tem mais o hash registrado. Não use esta cópia; a divergência ficou registrada na cadeia de custódia.</p>
          }
        </article>
      } @empty {
        <p class="empty">Nenhuma evidência registrada.</p>
      }
    </div>
  `,
  styles: `
    .intake { margin-bottom: 1rem; }
    .intake h2 { margin-bottom: 0.2rem; }
    .intake .grid-2 { margin: 0.9rem 0; }
    .hashline { color: var(--ink-2); }
    .list { padding: 0; }
    article { padding: 1rem 1.3rem; border-bottom: 1px solid var(--rule-2); }
    article:last-child { border-bottom: 0; }
    article.bad { background: #fff8f7; }
    .top { display: flex; align-items: center; gap: 0.7rem; flex-wrap: wrap; }
    .grow { flex: 1; }
    dl { display: grid; grid-template-columns: 9rem 1fr; gap: 0.2rem 1rem; margin: 0.7rem 0 0; font-size: 0.86rem; }
    dt { color: var(--ink-3); }
    dd { margin: 0; }
    .notice { margin: 0.7rem 0 0; }
  `,
})
export class EvidenceTab {
  private readonly api = inject(Api);
  protected readonly session = inject(Session);
  readonly caseId = input.required<number>();
  readonly closed = input(false);
  readonly changed = output<void>();

  protected readonly KIND = KIND;
  protected readonly bytes = bytes;
  protected readonly utc = utc;
  protected readonly isSha256 = isSha256;
  protected readonly limit = BROWSER_HASH_LIMIT;
  protected readonly kinds: EvidenceKind[] = ['Log', 'DiskImage', 'Memory', 'File', 'Network', 'Other'];

  protected readonly items = signal<Evidence[]>([]);
  protected readonly file = signal<File | null>(null);
  protected readonly localHash = signal('');
  protected readonly hashing = signal(false);
  protected readonly busy = signal(false);
  protected readonly progress = signal(0);
  protected readonly error = signal('');
  protected readonly working = signal<number | null>(null);
  protected kind: EvidenceKind = 'Log';
  protected description = '';
  protected source = '';
  protected acquiredAt = '';
  protected expected = '';

  ngOnInit(): void {
    this.load();
  }

  load(): void {
    this.api.evidence(this.caseId()).subscribe((e) => this.items.set(e));
  }

  async pick(e: Event): Promise<void> {
    const f = (e.target as HTMLInputElement).files?.[0] ?? null;
    this.file.set(f);
    this.localHash.set('');
    if (!f || f.size > this.limit) return;
    this.hashing.set(true);
    try {
      this.localHash.set(await sha256(f));
    } finally {
      this.hashing.set(false);
    }
  }

  submit(e: Event): void {
    e.preventDefault();
    const file = this.file();
    if (!file) return;
    // Hash da aquisição tem prioridade; sem ele, o calculado aqui protege ao menos o envio.
    const expected = (this.expected.trim() || this.localHash()).toLowerCase();
    this.busy.set(true);
    this.error.set('');
    this.api
      .upload(this.caseId(), {
        file, description: this.description, kind: this.kind, source: this.source,
        acquiredAt: fromUtcInput(this.acquiredAt), expectedSha256: expected,
      })
      .subscribe({
        next: (ev) => {
          if (ev.type === HttpEventType.UploadProgress && ev.total) this.progress.set(Math.round((100 * ev.loaded) / ev.total));
          if (ev.type === HttpEventType.Response) {
            this.busy.set(false);
            this.file.set(null);
            this.description = this.source = this.expected = this.acquiredAt = '';
            this.localHash.set('');
            (document.getElementById('f') as HTMLInputElement).value = '';
            this.load();
            this.changed.emit();
          }
        },
        error: (err) => { this.busy.set(false); this.error.set(problem(err)); },
      });
  }

  verify(e: Evidence): void {
    this.working.set(e.id);
    this.api.verify(e.id).subscribe({
      next: (r) => {
        this.items.update((list) => list.map((x) => (x.id === e.id ? r.evidence : x)));
        this.working.set(null);
      },
      error: (err) => { this.working.set(null); this.error.set(problem(err)); },
    });
  }

  download(e: Evidence): void {
    this.api.download(e.id).subscribe((blob) => saveBlob(`${e.label}-${e.originalName}`, blob));
  }
}
