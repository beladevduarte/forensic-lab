import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { SEVERITY, VERIFICATION } from '../core/format';
import { Severity, Verification } from '../core/models';

/** Rótulo de evidência no estilo da etiqueta física de lacre. */
@Component({
  selector: 'app-tag',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `{{ label() }}`,
  styles: `
    :host { display: inline-block; font: 600 0.78rem var(--mono); background: var(--tag); color: var(--tag-ink);
      padding: 0.1rem 0.45rem 0.1rem 0.6rem; border-radius: 1px; position: relative; letter-spacing: 0.02em; }
    :host::before { content: ''; position: absolute; left: 0.2rem; top: 50%; width: 0.22rem; height: 0.22rem; margin-top: -0.11rem;
      border-radius: 50%; background: var(--tag-ink); opacity: 0.55; }
  `,
})
export class Tag {
  readonly label = input.required<string>();
}

@Component({
  selector: 'app-verification',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<span class="status" [class]="info().tone">{{ info().text }}</span>`,
})
export class VerificationBadge {
  readonly value = input.required<Verification>();
  protected readonly info = computed(() => VERIFICATION[this.value()]);
}

@Component({
  selector: 'app-severity',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `{{ text() }}`,
  host: { '[class]': 'value()' },
  styles: `
    :host { display: inline-block; min-width: 5.2rem; text-align: center; font: 600 0.7rem var(--sans); text-transform: uppercase;
      letter-spacing: 0.06em; padding: 0.15rem 0.4rem; border-radius: 2px; border: 1px solid currentColor; }
    :host(.critical) { color: #fff; background: var(--bad); border-color: var(--bad); }
    :host(.high) { color: var(--bad); }
    :host(.medium) { color: var(--warn); }
    :host(.low), :host(.info) { color: var(--ink-3); }
  `,
})
export class SeverityBadge {
  readonly value = input.required<Severity>();
  protected readonly text = computed(() => SEVERITY[this.value()]);
}
