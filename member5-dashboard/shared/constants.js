// Shared constants used by the backend, the SQL schema docs and the dashboard.
// Keep values in sync with supabase/migrations/001_schema.sql enums.

export const ROLES = ['ADMIN', 'ANALYST', 'VIEWER'];
export const ROLE_LABELS = { ADMIN: 'Administrator', ANALYST: 'Security Analyst', VIEWER: 'Viewer' };

export const ATTACK_TYPES = ['PORT_SCAN', 'BRUTE_FORCE', 'DOS', 'SUSPICIOUS'];
export const ATTACK_LABELS = {
  PORT_SCAN: 'Port Scan',
  BRUTE_FORCE: 'Brute Force',
  DOS: 'DoS / High-Volume',
  SUSPICIOUS: 'Suspicious Activity',
};

export const STATUSES = ['NEW', 'INVESTIGATING', 'CONTAINED', 'RESOLVED', 'FALSE_POSITIVE'];
export const STATUS_LABELS = {
  NEW: 'New',
  INVESTIGATING: 'Investigating',
  CONTAINED: 'Contained',
  RESOLVED: 'Resolved',
  FALSE_POSITIVE: 'False Positive',
};
export const OPEN_STATUSES = ['NEW', 'INVESTIGATING', 'CONTAINED'];

// Allowed incident lifecycle transitions (proposal section 15).
export const TRANSITIONS = {
  NEW: ['INVESTIGATING', 'CONTAINED', 'FALSE_POSITIVE'],
  INVESTIGATING: ['CONTAINED', 'RESOLVED', 'FALSE_POSITIVE'],
  CONTAINED: ['INVESTIGATING', 'RESOLVED'],
  RESOLVED: ['INVESTIGATING'],        // re-open
  FALSE_POSITIVE: ['INVESTIGATING'],  // re-open
};

export const SEVERITIES = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
// Risk scale from proposal section 14.
export function severityFor(score) {
  if (score >= 81) return 'CRITICAL';
  if (score >= 61) return 'HIGH';
  if (score >= 31) return 'MEDIUM';
  return 'LOW';
}

export const RESPONSE_ACTIONS = ['BLOCK_IP', 'UNBLOCK_IP', 'MARK_SUSPICIOUS', 'STATUS_UPDATE'];

// Audit actions (proposal section 20).
export const AUDIT_ACTIONS = [
  'USER_LOGIN', 'USER_LOGIN_FAILED', 'USER_LOGOUT', 'USER_CREATED', 'USER_ROLE_CHANGED',
  'PASSWORD_RESET_REQUESTED', 'PASSWORD_RESET', 'PASSWORD_RESET_FAILED', 'USER_LOGIN_LOCKED',
  'INCIDENT_CREATED', 'INCIDENT_VIEWED', 'INCIDENT_STATUS_CHANGED', 'EVIDENCE_VIEWED',
  'IP_BLOCKED', 'IP_UNBLOCKED', 'IP_MARKED_SUSPICIOUS',
  'RULE_MODIFIED', 'REPORT_GENERATED', 'ACCESS_DENIED',
];
