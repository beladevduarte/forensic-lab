export type EvidenceKind = 'Log' | 'DiskImage' | 'Memory' | 'File' | 'Network' | 'Other';
export type Verification = 'NotVerified' | 'Intact' | 'Mismatch' | 'Missing' | 'External';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface Case {
  id: number;
  number: string;
  title: string;
  description: string;
  leadInvestigator: string;
  status: 'Open' | 'Closed';
  conclusion: string;
  createdAt: string;
  closedAt: string | null;
  evidenceCount: number;
  eventCount: number;
  findingCount: number;
}

export interface Evidence {
  id: number;
  caseId: number;
  label: string;
  description: string;
  kind: EvidenceKind;
  originalName: string;
  size: number;
  md5: string;
  sha1: string;
  sha256: string;
  stored: boolean;
  source: string;
  acquiredBy: string;
  acquiredAt: string;
  registeredAt: string;
  lastVerification: Verification;
  lastVerifiedAt: string | null;
}

export interface CustodyEvent {
  id: number;
  caseId: number;
  evidenceId: number | null;
  seq: number;
  action: string;
  actor: string;
  at: string;
  details: string;
  prevHash: string;
  hash: string;
}

export interface ChainCheck {
  valid: boolean;
  events: number;
  brokenAtSeq: number | null;
  reason: string;
  headHash: string | null;
}

export interface TimelineEvent {
  id: number;
  evidenceId: number | null;
  timestamp: string;
  source: string;
  kind: string;
  host: string;
  user: string;
  ip: string;
  message: string;
  raw: string;
  ref: string;
}

export interface TimelineSummary {
  total: number;
  first?: string;
  last?: string;
  bucketSeconds?: number;
  histogram?: { at: string; count: number }[];
  sources?: Record<string, number>;
  kinds?: Record<string, number>;
}

export interface Finding {
  id: number;
  ruleId: string;
  title: string;
  severity: Severity;
  technique: string;
  summary: string;
  firstSeen: string;
  lastSeen: string;
  eventRefs: string[];
}

export interface TimelineFilter {
  from?: string;
  to?: string;
  source?: string;
  kind?: string;
  q?: string;
  ip?: string;
  user?: string;
  refs?: string;
  offset?: number;
}
