import { isIP, BlockList } from 'node:net';

/** An address in its usual form, or '' for none, this same machine, or something that is no address. */
export function cleanIp(value) {
  let s = String(value ?? '').trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (s.startsWith('::ffff:') && s.includes('.')) s = s.slice(7);
  s = s.replace(/%.*$/, '');
  if (!isIP(s) || s === '::1' || s === '::' || s === '0.0.0.0' || s.startsWith('127.')) return '';
  return s;
}

const INSIDE = new BlockList();
for (const [net, bits] of [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['169.254.0.0', 16], ['100.64.0.0', 10]]) INSIDE.addSubnet(net, bits, 'ipv4');
for (const [net, bits] of [['fc00::', 7], ['fe80::', 10]]) INSIDE.addSubnet(net, bits, 'ipv6');
const family = (ip) => (isIP(ip) === 6 ? 'ipv6' : 'ipv4');

/** Whether an address belongs to an internal network, and so to a machine that is already inside. */
export const isInside = (ip) => Boolean(ip) && INSIDE.check(ip, family(ip));
export const isOutside = (ip) => Boolean(ip) && !isInside(ip);

/** Reads "203.0.113.4" or "203.0.113.0/24". Returns a test for addresses, or null when it is neither. */
export function ipRange(text) {
  const [net, bits, extra] = String(text ?? '').trim().split('/');
  const kind = isIP(net);
  const most = kind === 6 ? 128 : 32;
  if (!kind || extra !== undefined || (bits !== undefined && (!/^\d{1,3}$/.test(bits) || Number(bits) > most))) return null;
  const list = new BlockList();
  list.addSubnet(net, bits === undefined ? most : Number(bits), family(net));
  return Object.assign((ip) => isIP(ip) === kind && list.check(ip, family(ip)), { bits: bits === undefined ? most : Number(bits), kind });
}
