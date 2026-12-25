/** Contract between dataset/evidence.json (written by scripts/build-public-dashboard.py) and the interface. */
export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type Platform = 'windows' | 'linux' | 'network';
export type Result = 'PASS' | 'PARTIAL' | 'NOT APPLICABLE';
export type RuleGroup = 'core' | 'web' | 'ids';
/** captured: fields transcribed from a published event picture. traced: known from the trace in a test report. */
export type Basis = 'captured' | 'traced';
export type EventCategory = 'windows-security' | 'windows-system' | 'sysmon' | 'powershell' | 'iis' | 'linux-auth' | 'linux-system' | 'network';

export type Block =
  | { type: 'text'; text: string } | { type: 'heading'; text: string } | { type: 'code'; text: string }
  | { type: 'list'; items: string[] }
  | TableBlock;
export interface TableBlock { type: 'table'; head: string[]; rows: string[][] }

export interface Run {
  id: string; folder: string; full: boolean; started: string; generated: string;
  exercised: number; pass: number; partial: number; fail: number; alerts: number; traced: number; report: string;
}
export interface Endpoint { id: string; os: string; role: string; address: string; platform: Platform }

export interface Rule {
  id: string; name: string; group: RuleGroup; file: string; severity: Severity; riskScore: number; type: string;
  platform: Platform; category: EventCategory; techniques: { id: string; name: string; tactic: string }[];
  description: string; query: string; threshold: string | null; source: string; condition: string; expected: string; test: string;
  falsePositives: string[]; limitations: string[];
  result: Result; resultRun: string | null; resultNote: string;
  storedEvents: number;
  /** Scheduled alerts stored in the SIEM. checkedAlerts of them were examined, tracedAlerts belong to a documented test. */
  storedAlerts: number; checkedAlerts: number; tracedAlerts: number;
  attributionBasis: 'stored' | 'reports'; currentVersion: { alerts: number; traced: number } | null;
  testRan: boolean; evidenceId: string | null; similarEvidence: string | null;
  open: { implemented: string; live: string; needed: string } | null;
}

export interface Alert {
  id: string; ruleId: string; timestamp: string; eventTime: string; traced: boolean; scenario: string | null; alertRef: string | null;
  sourceEvents: number | null; endpointId: string | null; sourceIp: string | null; destinationIp: string | null;
  runs: string[]; tracedIn: string[]; evidenceId: string | null;
  /** Workflow status, known only for alerts with a published picture. */
  status: 'open' | 'acknowledged' | 'closed' | null;
}
/** A test that imitates an attacker, from the catalogue of the campaign program. */
export interface Attack { id: string; title: string; activity: string; byHand: boolean; ruleIds: string[]; cleanup: string }
/** changedLater: the rule was changed after this test, so the report does not count the result. */
export interface Outcome { ruleId: string; eventStored: boolean; events: number; alerts: number; changedLater: boolean }
/** One attack in one test run. noted: done by hand, times noted by the operator. operatorMachine: what the link to Kali rests on; null for every other machine. targetBasis: named by the alerts, or only by the test description. */
export interface Execution {
  id: string; scenario: string; runId: string; status: 'done' | 'noted' | 'blocked'; step: string; sharedWith: string[]; start: string | null; end: string | null;
  source: string; operatorMachine: 'verified' | 'note' | 'planned' | null; targets: string[]; targetNote: string | null; targetBasis: 'alert' | 'description'; cleanup: string | null; outcomes: Outcome[]; alertIds: string[];
}
/** A machine of the simulation and the tests that started on it. */
export interface SimulationMachine { id: string; role: string; tests: string[]; address: string }
/** Why a tested rule raised no alert, and the later run in which it did. */
export interface Miss { runId: string; scenario: string; ruleId: string; kind: string; reported: string; cause: string; correction: string; alertedIn: string }
export interface TelemetryEvent {
  id: string; basis: Basis; category: EventCategory; timestamp: string; endpointId: string | null; count: number;
  ruleId: string; alertId: string; evidenceId: string | null; fields: Record<string, string>;
}
export interface Volume { dataset: string; category: EventCategory; events: number; p50: number; p95: number; late: number }
export interface Investigation {
  id: string; title: string; document: string; outcome: string; ruleIds: string[]; endpointIds: string[]; runId: string | null; runIds: string[]; content: Block[];
}
export interface Picture { label: string; file: string; width: number; height: number }
export interface EvidenceItem {
  id: string; kind: 'overview' | 'detection'; title: string; captured: string; images: Picture[]; text: string; limit: string; validation: string;
  ruleId: string | null; runId: string | null; scenario: string | null; alertRef: string | null; alertId: string | null;
}

/** An original alert document, reduced to the fields that explain the detection. */
export interface AlertRecord {
  id: string; evidenceId: string; ruleId: string; alertId: string; runId: string; scenario: string; severity: Severity; timestamp: string; eventTime: string;
  trigger: string; fields: Record<string, string | number>; shown: number; original: number;
}

export interface Dataset {
  meta: {
    schemaVersion: number; classification: 'evidence'; resultsDate: string; contentHash: string;
    alertsSince: string; alertsUntil: string; coreTracedAt: string; coreCurrentSince: string;
  };
  runs: Run[]; scenarios: Record<string, string>; endpoints: Endpoint[]; rules: Rule[]; alerts: Alert[]; events: TelemetryEvent[]; volume: Volume[];
  attacks: Attack[]; executions: Execution[]; simulationGaps: { title: string; text: string }[];
  machines: SimulationMachine[]; operatorFacts: { fact: string; status: string; basis: string }[]; misses: Miss[];
  investigations: Investigation[]; evidence: EvidenceItem[]; records: AlertRecord[];
  /** Rules that no longer belong to the catalogue. They are never counted. */
  retired: { name: string; file: string; date: string; reason: string; last: string; replacedBy: string }[];
  detectionContent: { name: string; implemented: string; tested: string; live: string; limits: string }[];
  trust: TableBlock; sources: TableBlock; limitations: { title: string; content: Block[] }[];
}
