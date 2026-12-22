// worker/src/types.ts

export interface Env {
  DB: D1Database;
  ADMIN_TOKEN: string;
  ALLOWED_ORIGIN?: string;
  PIN_TTL_MINUTES?: string;
  FRONTEND_URL?: string;
}

export type FindingSection =
  | 'cheats'
  | 'indications'
  | 'suspicious'
  | 'defender'
  | 'devices'
  | 'system'
  | 'accounts';

export type FindingSeverity = 'detection' | 'warning' | 'info';

export type RuleType = 'string' | 'amcache_hash' | 'yara' | 'mft';

export interface IncomingFinding {
  section?: FindingSection | string;
  category?: string;
  severity?: FindingSeverity | string | number;
  title: string;
  detail?: string;
  docSlug?: string;
  sha256?: string;
  deviceId?: string;
  eventTime?: string;
  timestamp?: string | null;
}

export interface NormalizedFinding {
  id: string;
  section: FindingSection;
  severity: FindingSeverity;
  title: string;
  detail: string;
  docSlug: string;
  sha256: string;
  deviceId: string;
  eventTime: string;
}

export interface CreateSessionRequest {
  game?: string;
  scanMode?: 'quick' | 'deep';
  playerTag?: string;
}

export interface VerifyPinRequest {
  pin: string;
  scannerVersion?: string;
  machineName?: string;
}

export interface ScanBaselineInput {
  isAdmin?: boolean;
  windowsVersion?: string;
  windowsBuild?: string;
  windowsInstalled?: string;
  pcStartTime?: string;
  userLogonTime?: string;
  explorerStartTime?: string;
  serialNumber?: string;
  proxyVpn?: string;
  machineName?: string;
  userName?: string;
}

export interface ProgressUpdateRequest {
  percent: number;
  status: string;
  stage?: string;
  baseline?: ScanBaselineInput | null;
  findings?: IncomingFinding[];
}

export interface CompleteScanRequest {
  game?: string;
  scanMode?: 'quick' | 'deep';
  startedAtUtc?: string;
  completedAtUtc?: string;
  durationMs?: number;
  isAdmin?: boolean;
  windowsVersion?: string;
  windowsBuild?: string;
  installDate?: string | null;
  windowsInstalled?: string;
  bootTime?: string;
  pcStartTime?: string;
  userLogonTime?: string;
  serialNumber?: string;
  proxyVpn?: string;
  machineName?: string;
  userName?: string;
  testSigningEnabled?: boolean;
  kernelDebugEnabled?: boolean;
  secureBootEnabled?: boolean;
  coreIsolationEnabled?: boolean;
  findings?: IncomingFinding[];
  services?: Array<{
    name: string;
    status: string;
    startType?: string;
    processId?: number;
    processStartTime?: string | null;
    isSuspicious?: boolean;
    note?: string;
  }>;
  warnings?: string[];
  meta?: Record<string, unknown>;
}

export interface CustomRuleInput {
  ruleType: RuleType;
  name: string;
  targetProcess?: string;
  game?: string;
  pattern: string;
  severity?: 'detection' | 'warning';
}

export interface UpdateRuleInput {
  enabled?: boolean | number;
  name?: string;
  pattern?: string;
  severity?: 'detection' | 'warning';
  ruleType?: RuleType;
  targetProcess?: string;
  game?: string;
}

export interface RateLimitRow {
  key: string;
  attempts: number;
  window_start: number;
  updated_at: string;
}

export interface ExportFindingRow {
  id: string;
  section: string;
  severity: string;
  title: string;
  detail: string;
  docSlug: string;
  sha256: string;
  deviceId: string;
  eventTime: string;
}
