import { HttpClient, HttpHeaders, HttpParams } from '@angular/common/http';
import { Injectable, inject, signal } from '@angular/core';
import { map } from 'rxjs';
import {
  Case,
  ChainCheck,
  CustodyEvent,
  Evidence,
  EvidenceKind,
  Finding,
  TimelineEvent,
  TimelineFilter,
  TimelineSummary,
} from './models';
import { DEMO } from '../demo/demo-mode';

const WHO = 'forensic.investigator';
const KEY = 'forensic.key';

/**
 * Quem está usando o painel. O nome vai em toda requisição e entra na cadeia de custódia;
 * a chave da API fica só na aba aberta.
 */
@Injectable({ providedIn: 'root' })
export class Session {
  readonly investigator = signal(localStorage.getItem(WHO) ?? (DEMO ? 'Visitante' : ''));
  readonly apiKey = signal(sessionStorage.getItem(KEY) ?? '');

  save(investigator: string, apiKey: string): void {
    localStorage.setItem(WHO, investigator.trim());
    sessionStorage.setItem(KEY, apiKey);
    this.investigator.set(investigator.trim());
    this.apiKey.set(apiKey);
  }

  headers(): HttpHeaders {
    let h = new HttpHeaders();
    // Cabeçalho só aceita ASCII: o nome vai em percent-encoding e a API decodifica.
    if (this.investigator()) h = h.set('X-Investigator', encodeURIComponent(this.investigator()));
    if (this.apiKey()) h = h.set('X-Api-Key', this.apiKey());
    return h;
  }
}

export interface UploadForm {
  file: File;
  description: string;
  kind: EvidenceKind;
  source: string;
  acquiredAt: string;
  expectedSha256: string;
}

@Injectable({ providedIn: 'root' })
export class Api {
  private readonly http = inject(HttpClient);
  private readonly session = inject(Session);
  private readonly base = '/api/v1';

  private get<T>(path: string, params: object = {}) {
    let p = new HttpParams();
    for (const [k, v] of Object.entries(params)) if (v !== '' && v !== undefined && v !== null) p = p.set(k, String(v));
    return this.http.get<T>(this.base + path, { params: p, headers: this.session.headers() });
  }

  private send<T>(method: 'POST' | 'PATCH', path: string, body: unknown = {}) {
    return this.http.request<T>(method, this.base + path, { body, headers: this.session.headers() });
  }

  cases() { return this.get<Case[]>('/cases'); }
  case(id: number) { return this.get<Case>(`/cases/${id}`); }
  createCase(body: { title: string; description: string }) { return this.send<Case>('POST', '/cases', body); }
  patchCase(id: number, body: Partial<Pick<Case, 'title' | 'description' | 'conclusion' | 'status'>>) {
    return this.send<Case>('PATCH', `/cases/${id}`, body);
  }

  evidence(caseId: number) { return this.get<Evidence[]>(`/cases/${caseId}/evidence`); }
  upload(caseId: number, f: UploadForm) {
    const form = new FormData();
    form.append('file', f.file, f.file.name);
    form.append('description', f.description);
    form.append('kind', f.kind);
    form.append('source', f.source);
    if (f.acquiredAt) form.append('acquiredAt', new Date(f.acquiredAt).toISOString());
    if (f.expectedSha256) form.append('expectedSha256', f.expectedSha256);
    return this.http.post<Evidence>(`${this.base}/cases/${caseId}/evidence`, form, {
      headers: this.session.headers(),
      reportProgress: true,
      observe: 'events',
    });
  }
  verify(evidenceId: number) {
    return this.send<{ evidence: Evidence; current: string | null; intact: boolean }>('POST', `/evidence/${evidenceId}/verify`);
  }
  download(evidenceId: number) {
    return this.http.get(`${this.base}/evidence/${evidenceId}/download`, { headers: this.session.headers(), responseType: 'blob' });
  }

  custody(caseId: number) { return this.get<CustodyEvent[]>(`/cases/${caseId}/custody`); }
  verifyChain(caseId: number) { return this.get<ChainCheck>(`/cases/${caseId}/custody/verify`); }
  addCustody(caseId: number, body: { action: string; details: string; evidenceId: number | null }) {
    return this.send<CustodyEvent>('POST', `/cases/${caseId}/custody`, body);
  }

  timeline(caseId: number, f: TimelineFilter, limit = 200) {
    return this.get<{ total: number; items: TimelineEvent[] }>(`/cases/${caseId}/timeline`, { ...f, limit });
  }
  summary(caseId: number) { return this.get<TimelineSummary>(`/cases/${caseId}/timeline/summary`); }
  findings(caseId: number) { return this.get<Finding[]>(`/cases/${caseId}/findings`); }
  importAnalysis(caseId: number, body: unknown) {
    return this.send<{ events: number; findings: number; sha256: string }>('POST', `/cases/${caseId}/analysis`, body);
  }

  report(caseId: number, format: 'html' | 'md') {
    return this.http
      .get(`${this.base}/cases/${caseId}/report`, {
        params: { format },
        headers: this.session.headers(),
        responseType: 'text',
        observe: 'response',
      })
      .pipe(map((r) => ({ text: r.body ?? '', sha256: r.headers.get('X-Report-Sha256') ?? '' })));
  }
}

export function saveBlob(name: string, blob: Blob): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function problem(err: unknown): string {
  const e = err as { status?: number; error?: { detail?: string; title?: string; errors?: Record<string, string[]> } };
  if (e?.error?.errors) return Object.values(e.error.errors).flat().join(' ');
  if (e?.error?.detail) return e.error.detail;
  if (e?.status === 0) return 'API fora do ar.';
  if (e?.status === 401) return 'Chave da API ausente ou inválida.';
  return e?.error?.title ?? 'Falha na requisição.';
}
