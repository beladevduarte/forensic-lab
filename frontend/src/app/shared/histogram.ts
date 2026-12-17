import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';
import { utc } from '../core/format';

export interface Bar {
  x: number;
  y: number;
  w: number;
  h: number;
  at: string;
  count: number;
  marked: boolean;
}

export interface Range {
  from: string;
  to: string;
}

/**
 * Barras na escala de tempo real: intervalos sem evento ficam como espaço vazio, e é
 * justamente esse silêncio que costuma chamar atenção numa linha do tempo.
 */
export function layout(
  data: { at: string; count: number }[],
  stepSeconds: number,
  width: number,
  height: number,
  marks: Range[] = [],
): Bar[] {
  if (!data.length) return [];
  const step = stepSeconds * 1000;
  const start = Date.parse(data[0].at);
  const slots = Math.round((Date.parse(data[data.length - 1].at) - start) / step) + 1;
  const w = width / slots;
  const max = Math.max(...data.map((d) => d.count));
  const marked = (t: number) => marks.some((r) => t + step > Date.parse(r.from) && t <= Date.parse(r.to));
  return data.map((d) => {
    const t = Date.parse(d.at);
    const slot = Math.round((t - start) / step);
    const h = Math.max(2, (d.count / max) * height);
    return { x: slot * w, y: height - h, w: Math.max(1, w - 1), h, at: d.at, count: d.count, marked: marked(t) };
  });
}

/** Rótulo do intervalo: com hora quando a barra é menor que um dia. */
export function bucketLabel(at: string, stepSeconds: number): string {
  return stepSeconds < 86_400 ? utc(at, false) : utc(at).slice(0, 10);
}

@Component({
  selector: 'app-histogram',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <svg [attr.viewBox]="'0 0 ' + width + ' ' + (height + 18)" preserveAspectRatio="none" role="img"
         aria-label="Eventos ao longo do tempo">
      @for (b of bars(); track b.at) {
        <rect [attr.x]="b.x" [attr.y]="b.y" [attr.width]="b.w" [attr.height]="b.h" [class.marked]="b.marked" (click)="pick.emit(b.at)">
          <title>{{ label(b.at) }}: {{ b.count }} evento(s)</title>
        </rect>
      }
      <line x1="0" [attr.y1]="height + 0.5" [attr.x2]="width" [attr.y2]="height + 0.5" />
    </svg>
    <div class="axis"><span>{{ label(first()) }}</span><span>{{ label(last()) }}</span></div>
  `,
  styles: `
    svg { width: 100%; height: 96px; display: block; }
    rect { fill: #9aa0aa; cursor: pointer; }
    rect:hover { fill: var(--ink); }
    rect.marked { fill: var(--bad); }
    line { stroke: var(--rule); }
    .axis { display: flex; justify-content: space-between; font: 0.72rem var(--mono); color: var(--ink-3); margin-top: -12px; }
  `,
})
export class Histogram {
  readonly data = input.required<{ at: string; count: number }[]>();
  readonly step = input(3600);
  readonly marks = input<Range[]>([]);
  readonly pick = output<string>();
  protected readonly width = 1000;
  protected readonly height = 78;
  protected readonly bars = computed(() => layout(this.data(), this.step(), this.width, this.height, this.marks()));
  protected readonly first = computed(() => this.data()[0]?.at ?? '');
  protected readonly last = computed(() => this.data().at(-1)?.at ?? '');
  protected label(at: string) {
    return bucketLabel(at, this.step());
  }
}
