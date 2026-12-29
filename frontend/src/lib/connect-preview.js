// Describe the stored profile. The rendered lines are translated by the caller.
import { parseDnsEntries } from './dns-mode.js';

function tableOff(detail) {
  return String(detail.interface?.table || '').trim().toLowerCase() === 'off';
}

function previewRanges(detail) {
  if (tableOff(detail)) return [];
  const ranges = new Set();
  for (const peer of detail.peers || []) {
    for (const entry of peer.allowed_ips || []) {
      const cidr = String(entry).trim();
      if (cidr) ranges.add(cidr);
    }
  }
  return [...ranges];
}

// Both probes use the displayed snapshot. A failed lookup is unknown, never
// evidence that a platform supports split DNS or the LAN has no overlap.
export async function previewInputs(service, detail) {
  const ranges = previewRanges(detail);
  const split = parseDnsEntries(detail.interface?.dns).match.length > 0;
  const [lan, dns] = await Promise.allSettled([
    ranges.length ? Promise.resolve().then(() => service.GetLANOverlaps(ranges)) : [],
    split ? Promise.resolve().then(() => service.SplitDNSSupported()) : null,
  ]);
  return {
    overlaps: lan.status === 'fulfilled' && Array.isArray(lan.value) ? lan.value : null,
    splitSupported: dns.status === 'fulfilled' && typeof dns.value === 'boolean' ? dns.value : null,
  };
}

function dnsLines(detail, { platform = '', splitSupported }) {
  const dns = parseDnsEntries(detail.interface?.dns);
  const servers = dns.servers.join(', ');
  if (dns.match.length) {
    // Plain search domains also route queries to the per-link resolver.
    const domains = [...dns.match.map((d) => '~' + d), ...dns.search].join(', ');
    if (splitSupported === false) {
      return [{ key: 'preview.dns_split_unsupported', params: { domains }, tone: 'error' }];
    }
    if (splitSupported !== true) {
      return [{ key: 'preview.dns_split_unknown', params: { domains }, tone: 'warn' }];
    }
    const key = /Linux/i.test(platform) ? 'preview.dns_split_linux' : 'preview.dns_split';
    return [{ key, params: { servers, domains }, tone: 'info' }];
  }

  const out = [];
  if (dns.servers.length) {
    const key = /Mac/i.test(platform) ? 'preview.dns_global_mac' : 'preview.dns_global';
    out.push({ key, params: { servers }, tone: 'info' });
  }
  if (dns.search.length && !/^Win/i.test(platform)) {
    out.push({ key: 'preview.dns_search', params: { domains: dns.search.join(', ') }, tone: 'info' });
  }
  if (!out.length) out.push({ key: 'preview.dns_none', params: {}, tone: 'info' });
  return out;
}

// Describe peer coverage separately from the routes the OS tries to install.
// A default in one family says nothing about peer coverage in the other.
export function connectPreview(detail, overlaps, opts = {}) {
  if (!detail) return [];
  const out = dnsLines(detail, opts);
  if (tableOff(detail)) {
    out.push({ key: 'preview.routes_none', params: {}, tone: 'info' });
    return out;
  }
  const ranges = previewRanges(detail);
  const defaults = ranges.filter((r) => r.endsWith('/0'));
  const v4 = defaults.some((r) => !r.includes(':')) ||
    (ranges.includes('0.0.0.0/1') && ranges.includes('128.0.0.0/1'));
  const v6 = defaults.some((r) => r.includes(':')) ||
    (ranges.includes('::/1') && ranges.includes('8000::/1'));
  if (v4 && v6) {
    out.push({ key: 'preview.routes_full', params: {}, tone: 'info' });
  } else {
    if (v4 || v6) {
      out.push({ key: 'preview.routes_family', params: { family: v4 ? 'IPv4' : 'IPv6' }, tone: 'info' });
    }
    const other = ranges.filter((r) => r.includes(':') ? !v6 : !v4);
    if (other.length) {
      out.push({ key: 'preview.routes_split', params: { ranges: other.join(', ') }, tone: 'info' });
    }
    if (defaults.length && /^(Win|Linux)/i.test(opts.platform || '')) {
      out.push({ key: 'preview.routes_both_attempted', params: {}, tone: 'warn' });
    }
  }
  if (overlaps === null && ranges.length) {
    out.push({ key: 'preview.routes_unknown', params: {}, tone: 'warn' });
  }
  for (const { range, network } of overlaps || []) {
    out.push({ key: 'preview.routes_overlap', params: { range, network }, tone: 'warn' });
  }
  return out;
}
