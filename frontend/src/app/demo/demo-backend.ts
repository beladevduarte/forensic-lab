import { HttpParams } from '@angular/common/http';
import { Case, ChainCheck, CustodyEvent, Evidence, Finding, TimelineEvent, TimelineSummary } from '../core/models';
import { sha256 } from '../core/sha256';

interface Report {
  text: string;
  sha256: string;
}

export interface Snapshot {
  case: Case;
  evidence: Evidence[];
  custody: CustodyEvent[];
  timeline: TimelineEvent[];
  summary: TimelineSummary;
  findings: Finding[];
  reports: Record<'html' | 'md', Report>;
}

export interface DemoReply {
  body: unknown;
  headers?: Record<string, string>;
}

export class DemoError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

interface NewEntry {
  action: string;
  details: string;
  evidenceId: number | null;
}

type ReadFile = (name: string) => Promise<Blob>;

const GENESIS = '0'.repeat(64);
const SEP = '\u001f';

/** Data com 7 casas decimais, como a API serializa antes do hash. */
function ticks(at: string): string {
  const [seconds, fraction = ''] = at.replace('Z', '').split('.');
  return `${seconds}.${fraction.padEnd(7, '0')}Z`;
}

/** Mesma conta da API em C# e do verificador em Python. */
export function eventHash(e: Omit<CustodyEvent, 'id' | 'hash'>): Promise<string> {
  const canonical = [e.seq, e.caseId, e.evidenceId ?? '', e.action, e.actor, ticks(e.at), e.details, e.prevHash].join(SEP);
  return sha256(new Blob([canonical]));
}

export async function verifyChain(events: CustodyEvent[]): Promise<ChainCheck> {
  const broken = (seq: number, reason: string): ChainCheck => ({
    valid: false,
    events: events.length,
    brokenAtSeq: seq,
    reason,
    headHash: null,
  });
  let prev = GENESIS;
  for (const [i, e] of events.entries()) {
    if (e.seq !== i + 1) return broken(e.seq, 'a sequência pulou: registro removido');
    if (e.prevHash !== prev) return broken(e.seq, 'o elo com o registro anterior não confere');
    if ((await eventHash(e)) !== e.hash) return broken(e.seq, 'o conteúdo do registro foi alterado');
    prev = e.hash;
  }
  return { valid: true, events: events.length, brokenAtSeq: null, reason: '', headHash: prev };
}

const fromSite: ReadFile = async (name) =>
  (await fetch(new URL(`demo-data/evidencias/${encodeURIComponent(name)}`, document.baseURI))).blob();

/**
 * Faz o papel da API no navegador, sobre um caso gravado dela. Hash e cadeia de custódia são
 * calculados de verdade; o que for registrado fica só em memória.
 */
export class DemoBackend {
  private readonly data: Snapshot;

  constructor(
    text: string,
    private readonly readFile: ReadFile = fromSite,
  ) {
    this.data = JSON.parse(text);
  }

  async handle(method: string, path: string, params: HttpParams, body: unknown): Promise<DemoReply> {
    const [, resource, id, sub, action] = path.split('/');
    if (resource === 'evidence') return this.onEvidence(Number(id), sub);
    if (resource !== 'cases') throw new DemoError(404, 'não encontrado');
    if (!id) {
      if (method === 'GET') return { body: [this.data.case] };
      throw new DemoError(403, 'Na demonstração há só o caso gravado. Para abrir outros, rode o projeto com Docker.');
    }
    if (Number(id) !== this.data.case.id) throw new DemoError(404, 'caso não encontrado');
    if (method === 'POST' && sub === 'custody') return { body: await this.record(body as NewEntry) };
    if (method !== 'GET') throw new DemoError(403, 'Desligado na demonstração. Para usar, rode o projeto com Docker.');
    switch (sub) {
      case undefined:
        return { body: this.data.case };
      case 'evidence':
        return { body: this.data.evidence };
      case 'findings':
        return { body: this.data.findings };
      case 'custody':
        return { body: action === 'verify' ? await verifyChain(this.data.custody) : [...this.data.custody] };
      case 'timeline':
        return { body: action === 'summary' ? this.data.summary : this.timeline(params) };
      case 'report': {
        const report = this.data.reports[params.get('format') === 'md' ? 'md' : 'html'];
        return { body: report.text, headers: { 'X-Report-Sha256': report.sha256 } };
      }
    }
    throw new DemoError(404, 'não encontrado');
  }

  private async onEvidence(id: number, action: string): Promise<DemoReply> {
    const evidence = this.data.evidence.find((e) => e.id === id);
    if (!evidence) throw new DemoError(404, 'evidência não encontrada');
    const file = await this.readFile(evidence.originalName);
    const current = await sha256(file);
    if (action === 'download') {
      await this.record({ action: 'cópia retirada', details: `SHA-256 ${current}`, evidenceId: id });
      return { body: file };
    }
    const intact = current === evidence.sha256;
    evidence.lastVerification = intact ? 'Intact' : 'Mismatch';
    evidence.lastVerifiedAt = new Date().toISOString();
    const details = intact ? `SHA-256 confere: ${current}` : `SHA-256 atual ${current}, registrado ${evidence.sha256}`;
    await this.record({ action: 'integridade verificada', details, evidenceId: id });
    return { body: { evidence: { ...evidence }, current, intact } };
  }

  private async record(entry: NewEntry): Promise<CustodyEvent> {
    const last = this.data.custody.at(-1);
    const base = {
      caseId: this.data.case.id,
      evidenceId: entry.evidenceId,
      seq: (last?.seq ?? 0) + 1,
      action: entry.action,
      actor: localStorage.getItem('forensic.investigator') || 'Visitante',
      at: new Date().toISOString(),
      details: entry.details,
      prevHash: last?.hash ?? GENESIS,
    };
    const event: CustodyEvent = { ...base, id: base.seq, hash: await eventHash(base) };
    this.data.custody.push(event);
    return event;
  }

  private timeline(params: HttpParams): { total: number; items: TimelineEvent[] } {
    const p = (k: string) => params.get(k) ?? '';
    const refs = p('refs').split(',').map((r) => r.trim()).filter(Boolean);
    const text = p('q').toLowerCase();
    const from = p('from') ? Date.parse(p('from')) : -Infinity;
    const to = p('to') ? Date.parse(p('to')) : Infinity;
    const all = this.data.timeline
      .filter((t) => Date.parse(t.timestamp) >= from && Date.parse(t.timestamp) <= to)
      .filter((t) => !p('source') || t.source === p('source'))
      .filter((t) => !p('kind') || t.kind === p('kind'))
      .filter((t) => !p('ip') || t.ip === p('ip'))
      .filter((t) => !p('user') || t.user === p('user'))
      .filter((t) => !text || t.message.toLowerCase().includes(text))
      .filter((t) => !refs.length || refs.includes(t.ref));
    const offset = Number(p('offset')) || 0;
    return { total: all.length, items: all.slice(offset, offset + (Number(p('limit')) || 200)) };
  }
}
