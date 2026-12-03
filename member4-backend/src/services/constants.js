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

// Where an alert came from: the network sensor (Members 1-2, TShark) or a Wazuh agent
// on a test host (Member 2). An incident lists every source among its alerts.
export const ALERT_SOURCES = ['network', 'wazuh'];
export const SOURCE_LABELS = { network: 'Network', wazuh: 'Wazuh' };
// How an incident was detected, for Member 3's network-only / Wazuh-only / hybrid comparison.
export const DETECTION_MODES = ['NETWORK', 'WAZUH', 'HYBRID'];
export const DETECTION_LABELS = { NETWORK: 'Network sensor only', WAZUH: 'Wazuh only', HYBRID: 'Both (correlated)' };
export function detectionModeOf(sources = []) {
  const n = sources.includes('network');
  const w = sources.includes('wazuh');
  return n && w ? 'HYBRID' : w ? 'WAZUH' : 'NETWORK';
}
export const WAZUH_AGENT_STATUSES = ['ACTIVE', 'DISCONNECTED', 'NEVER_CONNECTED'];
// Wazuh rule levels run 0-15. Bands follow Wazuh's own guidance.
export function wazuhLevelBand(level) {
  if (level >= 12) return 'critical';
  if (level >= 10) return 'high';
  if (level >= 7) return 'medium';
  return 'low';
}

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
  'USER_LOGIN', 'USER_LOGIN_FAILED', 'USER_LOGOUT', 'USER_CREATED', 'USER_INVITE_SENT', 'USER_ROLE_CHANGED',
  'PASSWORD_RESET_REQUESTED', 'PASSWORD_RESET', 'PASSWORD_RESET_FAILED', 'USER_LOGIN_LOCKED',
  'INCIDENT_CREATED', 'INCIDENT_VIEWED', 'INCIDENT_STATUS_CHANGED', 'EVIDENCE_VIEWED',
  'IP_BLOCKED', 'IP_UNBLOCKED', 'IP_MARKED_SUSPICIOUS',
  'RULE_MODIFIED', 'REPORT_GENERATED', 'ACCESS_DENIED',
];
