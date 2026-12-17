import { Severity, Verification } from './models';

const pad = (n: number) => String(n).padStart(2, '0');

/** Data em UTC, sempre: numa perícia o fuso do navegador não pode mudar o que o laudo diz. */
export function utc(iso: string | null | undefined, seconds = true): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const date = `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
  const time = `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}` + (seconds ? `:${pad(d.getUTCSeconds())}` : '');
  return `${date} ${time}`;
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ['KiB', 'MiB', 'GiB', 'TiB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0).replace('.', ',')} ${units[i]}`;
}

export const SEVERITY: Record<Severity, string> = {
  critical: 'crítica',
  high: 'alta',
  medium: 'média',
  low: 'baixa',
  info: 'informativa',
};

export const VERIFICATION: Record<Verification, { text: string; tone: 'ok' | 'bad' | 'warn' | 'neutral' }> = {
  Intact: { text: 'íntegra', tone: 'ok' },
  Mismatch: { text: 'alterada', tone: 'bad' },
  Missing: { text: 'ausente', tone: 'bad' },
  NotVerified: { text: 'não verificada', tone: 'warn' },
  External: { text: 'externa', tone: 'neutral' },
};

export const KIND: Record<string, string> = {
  Log: 'Log',
  DiskImage: 'Imagem de disco',
  Memory: 'Memória',
  File: 'Arquivo',
  Network: 'Captura de rede',
  Other: 'Outro',
};

/** Encurta o hash mantendo começo e fim, que é como se confere de olho. */
export function shortHash(h: string, size = 10): string {
  return h.length <= size * 2 ? h : `${h.slice(0, size)}…${h.slice(-size)}`;
}

/** Valor para input datetime-local interpretado como UTC. */
export function toUtcInput(iso: string): string {
  return utc(iso).replace(' ', 'T');
}

export function fromUtcInput(value: string): string {
  return value ? `${value.length === 16 ? value + ':00' : value}Z` : '';
}
