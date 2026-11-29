// Small IPv4 helpers.

export function ipToInt(ip) {
  return ip.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
}

export function inCidr(ip, cidr) {
  const [base, bitsStr] = cidr.split('/');
  const bits = Number(bitsStr ?? 32);
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipToInt(ip) & mask) === (ipToInt(base) & mask);
}

export const inAnyCidr = (ip, cidrs) => cidrs.some((c) => inCidr(ip, c));

// Viewers see partially masked IPs: 192.168.56.101 -> 192.168.56.x
export const maskIp = (ip) => (ip ? ip.replace(/\.\d+$/, '.x') : ip);
