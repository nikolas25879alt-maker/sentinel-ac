// worker/src/types.ts

export interface Env {
  DB: D1Database;
  ADMIN_TOKEN: string;
  ALLOWED_ORIGIN?: string;
  PIN_TTL_MINUTES?: string;
  FRONTEND_URL?: string;
  DISCORD_CLIENT_ID?: string;
  DISCORD_CLIENT_SECRET?: string;
  ADMIN_DISCORD_IDS?: string;
}

export type UserRole = 'admin' | 'staff' | 'viewer';

export interface AuthActor {
  kind: 'master_token' | 'discord';
  userId: string;
  discordId?: string;
  username: string;
  globalName?: string;
  avatarUrl?: string;
  role: UserRole;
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

export interface CreateSessionRequest {
  game?: string;
  scanMode?: 'quick' | 'deep';
  playerTag?: string;
  createdBy?: string;
}

export interface VerifyPinRequest {
  pin: string;
  scannerVersion?: string;
  machineName?: string;
}

export interface ProgressUpdateRequest {
  percent: number;
  status: string;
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
  ruleType: 'string' | 'amcache_hash' | 'yara' | 'mft';
  name: string;
  targetProcess?: string;
  game?: string;
  pattern: string;
  severity?: 'detection' | 'warning';
}
