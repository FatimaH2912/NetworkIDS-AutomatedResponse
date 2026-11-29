// Role-based access control (proposal section 19).
// The backend enforces these with requirePermission(); the dashboard only uses
// them to hide controls — hiding is never the security boundary.

export const PERMISSIONS = {
  'dashboard:view':        ['ADMIN', 'ANALYST', 'VIEWER'],
  'stats:view':            ['ADMIN', 'ANALYST', 'VIEWER'],
  'incidents:view':        ['ADMIN', 'ANALYST', 'VIEWER'], // viewers get redacted records
  'incidents:view_full':   ['ADMIN', 'ANALYST'],
  'incidents:update':      ['ADMIN', 'ANALYST'],
  'evidence:view':         ['ADMIN', 'ANALYST'],
  'reports:generate':      ['ADMIN', 'ANALYST'],
  'responses:view':        ['ADMIN', 'ANALYST'],
  'responses:perform':     ['ADMIN'],
  'wazuh:view':            ['ADMIN', 'ANALYST'], // agents, host alerts and active responses
  'rules:view':            ['ADMIN', 'ANALYST'],
  'rules:configure':       ['ADMIN'],
  'users:manage':          ['ADMIN'],
  'audit:view':            ['ADMIN'],
};

export function can(role, permission) {
  const allowed = PERMISSIONS[permission];
  if (!allowed) throw new Error(`Unknown permission: ${permission}`);
  return allowed.includes(role);
}

export function permissionsFor(role) {
  return Object.keys(PERMISSIONS).filter((p) => PERMISSIONS[p].includes(role));
}
