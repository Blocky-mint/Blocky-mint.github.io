const MIN_TOKEN_LEN = 32;
const MAX_TOKEN_LEN = 1024;
const MIN_DNS_BYTES = 12;
const MAX_DNS_BYTES = 4096;
const MAX_RESP_BYTES = 65535;

const TOTAL_BUDGET_MS = 2800;
const PRIMARY_TIMEOUT_MS = 2400;
const HELPER_TIMEOUT_MS = 1200;

const STRICT_POST_ONLY = false;
const STRICT_TLS13_ONLY = true;
const DOH_PATH = '/dns-query';
const BOOTSTRAP_PATH = '/bootstrap';

// Optional top-level toggles (or override dynamically via env vars/secrets)
const ENABLE_META_ECH = false;
const ENABLE_ESA_ECH = false;
const ENABLE_DEFLECT_ECH = false;
const ENABLE_BOOTSTRAP_DEFAULT = true; // Auth-gated by env.AUTH_TOKEN / env.ALLOWED_COUNTRIES; set env.ENABLE_BOOTSTRAP_ENDPOINT="false" to disable

const UPSTREAM_DOH = 'https://cloudflare-dns.com/dns-query';
// Backup DoH endpoints are used strictly for fetching public generic ECH donors, never user queries.
const ECH_DOH_UPSTREAMS = [
  UPSTREAM_DOH,
  'https://mozilla.cloudflare-dns.com/dns-query',
  'https://dns.google/dns-query'
];
const DEFAULT_CF_DONORS = [
  'cloudflare-ech.com',
  'crypto.cloudflare.com',
  'research.cloudflare.com'
];

const ECH_CACHE_MAX_TTL_SEC = 300;
const ECH_STALE_GRACE_SEC = 1800;
const ECH_FALLBACK_TTL_SEC = 15;
const ECH_FAILURE_BACKOFF_MS = 10000;
const EDNS_PAD_BLOCK_BYTES = 468;
const RATE_LIMITER_BINDING = ''; // Leave empty to auto-detect any binding on env with .limit()

const ALPN_H3_H2 = new Uint8Array([0x02, 0x68, 0x33, 0x02, 0x68, 0x32]); // h3,h2
const ALPN_H2 = new Uint8Array([0x02, 0x68, 0x32]);                      // h2
const ALPN_H3 = new Uint8Array([0x02, 0x68, 0x33]);                      // h3
const SYNTHETIC_CF_ALPN = ALPN_H3_H2;

// Verified public non-DNS ECH configs (trigger RFC 9849 retry_configs if rotated; overridable via env secrets)
const DEFAULT_META_ECH_B64 = 'AEj+DQBEAQAgACAdd+scUi0IYFsXnUIU7ko2Nd9+F8M26pAGZVpz/KrWPgAEAAEAAWQVZWNoLXB1YmxpYy5hdG1ldGEuY29tAAA=';
const DEFAULT_ESA_ECH_B64 = 'AD7+DQA6AQAgACA1uEa4tR/3Y0hb0KMfZ82F1nvFN7JRuy6tfy7sAHmgYgAEAAEAAQALZXNhLWVjaC5jb20AAA==';
const ESA_CNAME_SUFFIXES = ['kunlunaq.com', 'aliyun-esa.com', 'aliyun-esa.net', 'alibabacloud-esa.net', 'edgeaccelerate.com', 'edgespeedup.com'];
const DEFLECT_DOMAIN_SUFFIXES = ['deflect.ca', 'deflect.website'];

const BASE64URL_DNS_RE = /^[A-Za-z0-9_-]{16,5462}$/;
const HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/i;
const SINGLE_NAME_RRS = new Set([2, 3, 4, 5, 7, 8, 9, 12]);
const TWO_NAME_RRS = new Set([14, 17]);
const PREF_NAME_RRS = new Set([15, 18, 21, 36]);
const DNSSEC_RRS = new Set([24, 43, 46, 47, 48, 50, 51]);

const HEADERS = {
  'Cache-Control': 'private, no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none';",
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'X-Robots-Tag': 'noindex, nofollow'
};

const u32 = b => ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
const u16be = n => new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
const u32be = n => new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);

function v4Matcher(cidrs) {
  const nets = cidrs.map(c => {
    const [ip, p] = c.split('/');
    const bits = Number(p);
    const mask = bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0);
    return [(u32(ip.split('.').map(Number)) & mask) >>> 0, mask];
  });
  return b => Boolean(b && b.length === 4 && nets.some(([net, mask]) => ((u32(b) & mask) >>> 0) === net));
}

function v6Matcher(rules) {
  const compiled = rules.map(([hex, bits]) => {
    const bytes = new Uint8Array(hex.length >> 1);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    const rem = bits & 7;
    return { bytes, full: bits >> 3, remMask: rem ? ((0xff << (8 - rem)) & 0xff) : 0 };
  });
  return b => {
    if (!b || b.length !== 16) return false;
    outer: for (const { bytes, full, remMask } of compiled) {
      for (let i = 0; i < full; i++) if (b[i] !== bytes[i]) continue outer;
      if (remMask && (b[full] & remMask) !== (bytes[full] & remMask)) continue;
      return true;
    }
    return false;
  };
}

function parseIpv4Cidr(cidr) {
  if (typeof cidr !== 'string') return null;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(cidr.trim());
  if (!m) return null;
  const octs = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  const bits = Number(m[5]);
  if (octs.some(o => o > 255) || bits < 8 || bits > 32) return null;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return [(u32(octs) & mask) >>> 0, mask];
}

function parseIpv6Cidr(cidr) {
  if (typeof cidr !== 'string') return null;
  const idx = cidr.lastIndexOf('/');
  if (idx <= 0) return null;
  const ipStr = cidr.slice(0, idx).trim();
  const bits = Number(cidr.slice(idx + 1).trim());
  if (!Number.isInteger(bits) || bits < 8 || bits > 128 || /[^0-9a-fA-F:]/.test(ipStr)) return null;
  const halves = ipStr.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const totalParts = left.length + right.length;
  if (halves.length === 1 ? totalParts !== 8 : totalParts >= 8) return null;
  const groups = [...left, ...new Array(8 - totalParts).fill('0'), ...right];
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(groups[i])) return null;
    const val = parseInt(groups[i], 16);
    bytes[i * 2] = (val >>> 8) & 0xff;
    bytes[i * 2 + 1] = val & 0xff;
  }
  const rem = bits & 7;
  return { bytes, full: bits >> 3, remMask: rem ? ((0xff << (8 - rem)) & 0xff) : 0 };
}

function compileDynamicMatchers(v4Cidrs, v6Cidrs) {
  const nets4 = [];
  for (const c of (Array.isArray(v4Cidrs) ? v4Cidrs : [])) {
    const parsed = parseIpv4Cidr(c);
    if (parsed) nets4.push(parsed);
  }
  const nets6 = [];
  for (const c of (Array.isArray(v6Cidrs) ? v6Cidrs : [])) {
    const parsed = parseIpv6Cidr(c);
    if (parsed) nets6.push(parsed);
  }
  const matchV4 = nets4.length === 0 ? () => false : b => Boolean(b && b.length === 4 && nets4.some(([net, mask]) => ((u32(b) & mask) >>> 0) === net));
  const matchV6 = nets6.length === 0 ? () => false : b => {
    if (!b || b.length !== 16) return false;
    outer: for (const { bytes, full, remMask } of nets6) {
      for (let i = 0; i < full; i++) if (b[i] !== bytes[i]) continue outer;
      if (remMask && (b[full] & remMask) !== (bytes[full] & remMask)) continue;
      return true;
    }
    return false;
  };
  return { hasCidrs: nets4.length > 0 || nets6.length > 0, matchV4, matchV6 };
}

// Cloudflare Proxy ranges only (excludes 1.1.1.1 / 1.0.0.1 and 2606:4700:4700::/48 resolver anycast)
const isCfV4 = v4Matcher([
  '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '104.16.0.0/13',   '104.24.0.0/14',
  '108.162.192.0/18','131.0.72.0/22',   '141.101.64.0/18','162.158.0.0/15',  '172.64.0.0/13',
  '173.245.48.0/20', '188.114.96.0/20', '190.93.240.0/20','197.234.240.0/22','198.41.128.0/17'
]);
const isCfResolverV6 = v6Matcher([['260647004700', 48]]);
const isCfProxyV6 = v6Matcher([
  ['2400cb00', 32], ['26064700', 32], ['2803f800', 32], ['2405b500', 32],
  ['24058100', 32], ['2a0698c0', 29], ['2c0ff248', 32]
]);
const isCfV6 = b => !isCfResolverV6(b) && isCfProxyV6(b);

// Meta Platforms AS32934 first-party CDN ranges (opt-in)
const isMetaV4 = v4Matcher([
  '31.13.24.0/21',   '31.13.64.0/18',   '45.64.40.0/22',   '57.141.0.0/24',   '57.141.2.0/23',
  '57.141.4.0/23',   '57.141.6.0/24',   '57.141.8.0/24',   '57.141.10.0/24',  '57.141.12.0/23',
  '57.141.14.0/24',  '57.141.16.0/22',  '57.141.20.0/24',  '57.141.22.0/24',  '57.141.24.0/24',
  '57.144.0.0/14',   '66.220.144.0/20', '69.63.176.0/20',  '69.171.224.0/19', '74.119.76.0/22',
  '102.132.96.0/20', '103.4.96.0/22',   '129.134.0.0/17',  '157.240.0.0/17',  '157.240.192.0/18',
  '163.70.128.0/17', '163.77.132.0/23', '163.77.136.0/23', '163.77.160.0/20', '173.252.64.0/18',
  '179.60.192.0/22', '185.60.216.0/22', '185.89.216.0/22', '204.15.20.0/22'
]);
const isMetaV6 = v6Matcher([['262000001c00', 40], ['2a032880', 32]]);

const isBadV4 = v4Matcher([
  '0.0.0.0/8',     '10.0.0.0/8',    '100.64.0.0/10',  '127.0.0.0/8',     '169.254.0.0/16',
  '172.16.0.0/12', '192.0.0.0/24',  '192.0.2.0/24',   '192.168.0.0/16',  '198.18.0.0/15',
  '198.51.100.0/24','203.0.113.0/24','224.0.0.0/4',   '240.0.0.0/4'
]);
const isBadV6 = v6Matcher([
  ['00000000000000000000000000000000', 128], ['00000000000000000000000000000001', 128],
  ['00000000000000000000ffff', 96], ['0100000000000000', 64], ['20010db8', 32],
  ['0064ff9b', 96], ['2002', 16], ['fc00', 7], ['fe80', 10], ['ff', 8]
]);
const isPublicV4 = b => Boolean(b && b.length === 4 && !isBadV4(b));
const isPublicV6 = b => Boolean(b && b.length === 16 && !isBadV6(b));

const donorCaches = new Map();
const staticConfigCache = new Map();
let cachedCustomRules = { raw: null, rules: [] };
let cachedLimiterKey = null;

const reply = (body, status = 200, type = 'text/plain; charset=utf-8') =>
  new Response(body, { status, headers: { ...HEADERS, 'Content-Type': type } });
const deny = () => reply('Not Found', 404);
const tooMany = () => new Response('Too Many Requests', {
  status: 429,
  headers: { ...HEADERS, 'Content-Type': 'text/plain; charset=utf-8', 'Retry-After': '10' }
});

function findRateLimiter(env) {
  if (!env || typeof env !== 'object') return null;
  if (RATE_LIMITER_BINDING) {
    const b = env[RATE_LIMITER_BINDING];
    return typeof b?.limit === 'function' ? b : null;
  }
  if (cachedLimiterKey && typeof env[cachedLimiterKey]?.limit === 'function') return env[cachedLimiterKey];
  try {
    for (const k of Object.keys(env)) {
      if (typeof env[k]?.limit === 'function') {
        cachedLimiterKey = k;
        return env[k];
      }
    }
  } catch {}
  return null;
}

async function checkRateLimit(request, env) {
  const limiter = findRateLimiter(env);
  if (!limiter) return true;
  const key = (request.headers.get('cf-connecting-ip') || '').trim().slice(0, 64) || 'unknown';
  try { return (await limiter.limit({ key }))?.success !== false; } catch { return true; }
}

async function timingSafeEqual(aBuf, bBuf) {
  const a = new Uint8Array(aBuf), b = new Uint8Array(bBuf);
  if (typeof crypto !== 'undefined' && typeof crypto.subtle?.timingSafeEqual === 'function') {
    return Boolean(crypto.subtle.timingSafeEqual(a, b));
  }
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// Hash inputs to fixed 64-byte digests and run dummy work on invalid/missing shapes to avoid timing oracles.
async function verifyToken(candidate, primary, secondary) {
  const enc = new TextEncoder();
  const okShape = typeof candidate === 'string' && candidate.length > 0 && candidate.length <= MAX_TOKEN_LEN;
  const safeCand = okShape ? candidate : '00000000000000000000000000000000';
  const hasNext = typeof secondary === 'string' && secondary.length >= MIN_TOKEN_LEN;

  const [hc, h1, h2] = await Promise.all([
    crypto.subtle.digest('SHA-512', enc.encode(safeCand)),
    crypto.subtle.digest('SHA-512', enc.encode(primary)),
    crypto.subtle.digest('SHA-512', enc.encode(hasNext ? secondary : primary))
  ]);
  const [eq1, eq2] = await Promise.all([timingSafeEqual(hc, h1), timingSafeEqual(hc, h2)]);
  return okShape && Boolean((eq1 ? 1 : 0) | (hasNext && eq2 ? 1 : 0));
}

function extractToken(header) {
  if (typeof header !== 'string') return null;
  const trimmed = header.trim();
  if (!trimmed) return null;
  const bearer = /^Bearer\s+(.+)$/i.exec(trimmed);
  return bearer ? (bearer[1].trim() || null) : trimmed;
}

function decodeBase64Url(s) {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  if (b64.length % 4 === 1) return null;
  try {
    const bin = atob(b64 + (b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4))));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function decodeBase64Flex(s) {
  if (typeof s !== 'string') return null;
  const trimmed = s.trim();
  if (!trimmed || trimmed.length > 8192 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(trimmed)) return null;
  return decodeBase64Url(trimmed.replace(/=+$/, ''));
}

function encodeBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

const formatV4 = b => `${b[0]}.${b[1]}.${b[2]}.${b[3]}`;
const formatV6 = b => {
  const parts = [];
  for (let i = 0; i < 16; i += 2) parts.push(((b[i] << 8) | b[i + 1]).toString(16));
  return parts.join(':');
};

async function readBounded(stream, minBytes, maxBytes) {
  if (!stream) return { ok: false, status: 400, bytes: null };
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value?.byteLength) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, status: 413, bytes: null };
      }
      chunks.push(value);
    }
  } catch (err) {
    const t = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    return { ok: false, status: t ? 504 : 400, bytes: null };
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  if (total < minBytes) return { ok: false, status: 400, bytes: null };
  return { ok: true, status: 200, bytes: concat(chunks) };
}

function concat(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) { out.set(p, pos); pos += p.length; }
  return out;
}

function encodeLabels(labels) {
  let total = 1;
  for (const l of labels) {
    if (!l || l.length < 1 || l.length > 63) throw new Error('Bad label len');
    total += 1 + l.length;
  }
  if (total > 255) throw new Error('DNS name > 255');
  const out = new Uint8Array(total);
  let pos = 0;
  for (const l of labels) { out[pos++] = l.length; out.set(l, pos); pos += l.length; }
  out[pos] = 0;
  return out;
}

const asciiLabels = d => d.split('.').filter(Boolean).map(s => new TextEncoder().encode(s));

// Length-prefixed hex prevents key collisions when binary labels contain '.' or NUL bytes.
function labelsKey(labels) {
  let k = '';
  for (const l of labels) {
    k += l.length.toString(16) + ':';
    for (let i = 0; i < l.length; i++) k += (l[i] >= 65 && l[i] <= 90 ? l[i] + 32 : l[i]).toString(16).padStart(2, '0');
    k += ';';
  }
  return k;
}

function labelsEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i].length !== b[i].length) return false;
    for (let j = 0; j < a[i].length; j++) {
      const ca = a[i][j] >= 65 && a[i][j] <= 90 ? a[i][j] + 32 : a[i][j];
      const cb = b[i][j] >= 65 && b[i][j] <= 90 ? b[i][j] + 32 : b[i][j];
      if (ca !== cb) return false;
    }
  }
  return true;
}

function labelsMatchSuffix(labels, suffixLabels) {
  if (!suffixLabels || suffixLabels.length === 0 || labels.length < suffixLabels.length) return false;
  const offset = labels.length - suffixLabels.length;
  for (let i = 0; i < suffixLabels.length; i++) {
    if (!labelsEqual([labels[offset + i]], [suffixLabels[i]])) return false;
  }
  return true;
}

// Strictly backward-only pointers (>= 12) + jump/length caps block compression loops.
function readName(buf, start) {
  let pos = start, jumped = false, nextOffset = -1, jumps = 0, totalLen = 0;
  const labels = [];
  while (true) {
    if (pos >= buf.length) throw new Error('Name OOB');
    const len = buf[pos];
    if (len === 0) { if (!jumped) nextOffset = pos + 1; break; }
    if ((len & 0xc0) === 0xc0) {
      if (pos + 1 >= buf.length) throw new Error('Ptr OOB');
      if (!jumped) nextOffset = pos + 2;
      const ptr = ((len & 0x3f) << 8) | buf[pos + 1];
      if (ptr < 12 || ptr >= pos) throw new Error('Illegal ptr');
      if (++jumps > 16) throw new Error('Ptr loop');
      pos = ptr;
      jumped = true;
      continue;
    }
    if ((len & 0xc0) !== 0) throw new Error('Reserved label');
    pos += 1;
    if (pos + len > buf.length) throw new Error('Label OOB');
    totalLen += len + 1;
    if (totalLen > 254) throw new Error('Name > 255');
    labels.push(buf.slice(pos, pos + len));
    pos += len;
  }
  return { labels, nextOffset };
}

function parseRecords(buf, view, offset, count) {
  const records = [];
  let pos = offset;
  for (let i = 0; i < count; i++) {
    const nameRes = readName(buf, pos);
    pos = nameRes.nextOffset;
    if (pos + 10 > buf.length) throw new Error('RR hdr OOB');

    const type = view.getUint16(pos, false), rrClass = view.getUint16(pos + 2, false);
    const ttl = view.getUint32(pos + 4, false), rdlen = view.getUint16(pos + 8, false);
    pos += 10;
    const end = pos + rdlen;
    if (end > buf.length) throw new Error('RDATA OOB');

    let data;
    if (SINGLE_NAME_RRS.has(type)) {
      const t = readName(buf, pos);
      if (t.nextOffset !== end) throw new Error('Name RDATA OOB');
      data = { kind: 'name', target: t.labels };
    } else if (type === 6) {
      const m = readName(buf, pos), r = readName(buf, m.nextOffset);
      if (r.nextOffset + 20 !== end) throw new Error('SOA RDATA OOB');
      data = { kind: 'soa', mname: m.labels, rname: r.labels, tail: buf.slice(r.nextOffset, end) };
    } else if (TWO_NAME_RRS.has(type)) {
      const f = readName(buf, pos), s = readName(buf, f.nextOffset);
      if (s.nextOffset !== end) throw new Error('Two-name RDATA OOB');
      data = { kind: 'two-names', first: f.labels, second: s.labels };
    } else if (PREF_NAME_RRS.has(type)) {
      if (rdlen < 3) throw new Error('Pref RDATA OOB');
      const ex = readName(buf, pos + 2);
      if (ex.nextOffset !== end) throw new Error('Pref RDATA OOB');
      data = { kind: 'mx', pref: buf.slice(pos, pos + 2), exchange: ex.labels };
    } else if (type === 33) {
      if (rdlen < 7) throw new Error('SRV RDATA OOB');
      const t = readName(buf, pos + 6);
      if (t.nextOffset !== end) throw new Error('SRV RDATA OOB');
      data = { kind: 'srv', fixed: buf.slice(pos, pos + 6), target: t.labels };
    } else if (type === 41) {
      const options = [];
      for (let p = pos; p < end;) {
        if (p + 4 > end) throw new Error('OPT hdr OOB');
        const code = view.getUint16(p, false), len = view.getUint16(p + 2, false);
        p += 4;
        if (p + len > end) throw new Error('OPT val OOB');
        options.push({ code, value: buf.slice(p, p + len) });
        p += len;
      }
      data = { kind: 'opt', options };
    } else if (type === 64 || type === 65) {
      if (rdlen < 3) throw new Error('HTTPS RDATA OOB');
      const svcPriority = view.getUint16(pos, false);
      const targetName = readName(buf, pos + 2);
      if (targetName.nextOffset > end) throw new Error('HTTPS target OOB');
      if (svcPriority === 0) {
        data = { kind: 'https-alias', targetName: targetName.labels, rawTail: buf.slice(targetName.nextOffset, end) };
      } else {
        const params = [], seen = new Set();
        for (let p = targetName.nextOffset; p < end;) {
          if (p + 4 > end) throw new Error('SvcParam hdr OOB');
          const key = view.getUint16(p, false), len = view.getUint16(p + 2, false);
          p += 4;
          if (p + len > end) throw new Error('SvcParam val OOB');
          if (seen.has(key)) throw new Error('Dup SvcParamKey');
          seen.add(key);
          params.push({ key, value: buf.slice(p, p + len) });
          p += len;
        }
        data = { kind: 'https', svcPriority, targetName: targetName.labels, params };
      }
    } else {
      data = { kind: 'raw', raw: buf.slice(pos, end) };
    }
    records.push({ name: nameRes.labels, type, rrClass, ttl, data });
    pos = end;
  }
  return { records, nextOffset: pos };
}

function parseDns(buf, strictTrailing = true) {
  if (buf.length < 12) throw new Error('DNS too short');
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const id = view.getUint16(0, false), flags = view.getUint16(2, false);
  const qd = view.getUint16(4, false), an = view.getUint16(6, false);
  const ns = view.getUint16(8, false), ar = view.getUint16(10, false);

  let pos = 12;
  const questions = [];
  for (let i = 0; i < qd; i++) {
    const qn = readName(buf, pos);
    pos = qn.nextOffset;
    if (pos + 4 > buf.length) throw new Error('Question OOB');
    questions.push({ labels: qn.labels, qtype: view.getUint16(pos, false), qclass: view.getUint16(pos + 2, false) });
    pos += 4;
  }
  const ans = parseRecords(buf, view, pos, an);
  const auth = parseRecords(buf, view, ans.nextOffset, ns);
  const add = parseRecords(buf, view, auth.nextOffset, ar);
  if (strictTrailing && add.nextOffset !== buf.length) throw new Error('Trailing DNS bytes');
  return { id, flags, questions, answers: ans.records, authorities: auth.records, additionals: add.records };
}

function parseInboundQuery(buf) {
  if (!buf || buf.byteLength < MIN_DNS_BYTES || buf.byteLength > MAX_DNS_BYTES) return null;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const f = view.getUint16(2, false);
  const qd = view.getUint16(4, false), an = view.getUint16(6, false), ns = view.getUint16(8, false), ar = view.getUint16(10, false);
  if ((f & 0xfe4f) !== 0 || qd !== 1 || an !== 0 || ns !== 0 || ar > 1) return null;
  try {
    const msg = parseDns(buf, true);
    const opt = ar === 1 ? msg.additionals[0] : null;
    if (ar === 1 && (!opt || opt.type !== 41 || opt.name.length !== 0)) return null;
    const q = msg.questions[0];
    const clientHasPad = Boolean(opt && opt.data.kind === 'opt' && opt.data.options.some(o => o.code === 12));
    return { labels: q.labels, qtype: q.qtype, qclass: q.qclass, clientHasPad };
  } catch {
    return null;
  }
}

function encodeRData(d) {
  if (d.kind === 'raw') return d.raw;
  if (d.kind === 'name') return encodeLabels(d.target);
  if (d.kind === 'two-names') return concat([encodeLabels(d.first), encodeLabels(d.second)]);
  if (d.kind === 'soa') return concat([encodeLabels(d.mname), encodeLabels(d.rname), d.tail]);
  if (d.kind === 'mx') return concat([d.pref, encodeLabels(d.exchange)]);
  if (d.kind === 'srv') return concat([d.fixed, encodeLabels(d.target)]);
  if (d.kind === 'opt') return concat(d.options.map(o => concat([u16be(o.code), u16be(o.value.length), o.value])));
  if (d.kind === 'https-alias') return concat([u16be(0), encodeLabels(d.targetName), d.rawTail]);
  if (d.kind === 'https') {
    const sorted = [...new Map(d.params.map(p => [p.key, p.value])).entries()].sort((a, b) => a[0] - b[0]);
    const parts = [u16be(d.svcPriority), encodeLabels(d.targetName)];
    for (const [k, v] of sorted) parts.push(u16be(k), u16be(v.length), v);
    return concat(parts);
  }
  throw new Error('Unknown RDATA');
}

function serializeDns(msg) {
  const parts = [
    u16be(msg.id), u16be(msg.flags),
    u16be(msg.questions.length), u16be(msg.answers.length),
    u16be(msg.authorities.length), u16be(msg.additionals.length)
  ];
  for (const q of msg.questions) parts.push(encodeLabels(q.labels), u16be(q.qtype), u16be(q.qclass));
  for (const list of [msg.answers, msg.authorities, msg.additionals]) {
    for (const rr of list) {
      const rd = encodeRData(rr.data);
      if (rd.length > 65535) throw new Error('RDATA > 65535');
      parts.push(encodeLabels(rr.name), u16be(rr.type), u16be(rr.rrClass), u32be(rr.ttl), u16be(rd.length), rd);
    }
  }
  const out = concat(parts);
  if (out.length > MAX_RESP_BYTES) throw new Error('DNS > 65535');
  return out;
}

const buildQuery = (labels, qtype) => serializeDns({
  id: 0, flags: 0x0100, questions: [{ labels, qtype, qclass: 1 }], answers: [], authorities: [], additionals: []
});

const isValidAnswerMsg = (m, labels, qtype) =>
  ((m.flags >> 15) & 1) === 1 && ((m.flags >> 9) & 1) === 0 && (m.flags & 0x0f) === 0 &&
  !m.additionals.some(rr => rr.type === 41 && (rr.ttl >>> 24) !== 0) &&
  m.questions.length === 1 && (qtype === undefined || m.questions[0].qtype === qtype) &&
  labelsEqual(m.questions[0].labels, labels);

// Full RFC 9849 ECHConfigList wire parser + optional public_name pinning across every 0xfe0d entry.
function isValidEchList(bytes, expectedPublicName = null) {
  if (!bytes || bytes.length < 2) return false;
  const listLen = (bytes[0] << 8) | bytes[1];
  if (listLen === 0 || listLen + 2 !== bytes.length) return false;
  const expectedLower = expectedPublicName ? expectedPublicName.toLowerCase() : null;

  let pos = 2, hasV13 = false;
  while (pos < bytes.length) {
    if (pos + 4 > bytes.length) return false;
    const ver = (bytes[pos] << 8) | bytes[pos + 1];
    const cfgLen = (bytes[pos + 2] << 8) | bytes[pos + 3];
    pos += 4;
    const cfgEnd = pos + cfgLen;
    if (cfgLen === 0 || cfgEnd > bytes.length) return false;

    if (ver === 0xfe0d) {
      let p = pos;
      if (p + 5 > cfgEnd) return false;
      p += 1; // config_id
      const kemId = (bytes[p] << 8) | bytes[p + 1];
      p += 2;
      if (kemId === 0) return false;

      const pkLen = (bytes[p] << 8) | bytes[p + 1];
      p += 2;
      if (pkLen === 0 || p + pkLen + 2 > cfgEnd) return false;
      p += pkLen;

      const csLen = (bytes[p] << 8) | bytes[p + 1];
      p += 2;
      if (csLen < 4 || (csLen & 3) !== 0 || p + csLen + 2 > cfgEnd) return false;
      for (let i = 0; i < csLen; i += 4) {
        const kdf = (bytes[p + i] << 8) | bytes[p + i + 1];
        const aead = (bytes[p + i + 2] << 8) | bytes[p + i + 3];
        if (kdf === 0 || aead === 0) return false;
      }
      p += csLen;

      p += 1; // maximum_name_length
      const pubLen = bytes[p++];
      if (pubLen === 0 || p + pubLen + 2 > cfgEnd) return false;

      let pubName = '';
      for (let i = 0; i < pubLen; i++) {
        const ch = bytes[p + i];
        if (ch < 0x21 || ch > 0x7e) return false;
        pubName += String.fromCharCode(ch >= 65 && ch <= 90 ? ch + 32 : ch);
      }
      p += pubLen;

      const extLen = (bytes[p] << 8) | bytes[p + 1];
      p += 2;
      if (p + extLen !== cfgEnd) return false;
      while (p < cfgEnd) {
        if (p + 4 > cfgEnd) return false;
        const elen = (bytes[p + 2] << 8) | bytes[p + 3];
        p += 4 + elen;
        if (p > cfgEnd) return false;
      }

      if (!HOSTNAME_RE.test(pubName)) return false;
      if (expectedLower && pubName !== expectedLower) return false;
      hasV13 = true;
    }
    pos = cfgEnd;
  }
  return pos === bytes.length && hasV13;
}

function getValidatedStaticEch(rawB64, expectedPublicName) {
  if (typeof rawB64 !== 'string' || !rawB64.trim()) return null;
  const cacheKey = `${expectedPublicName || '*'}\0${rawB64}`;
  if (staticConfigCache.has(cacheKey)) return staticConfigCache.get(cacheKey);
  const decoded = decodeBase64Flex(rawB64);
  const valid = decoded && isValidEchList(decoded, expectedPublicName) ? decoded : null;
  if (staticConfigCache.size > 32) staticConfigCache.clear();
  staticConfigCache.set(cacheKey, valid);
  return valid;
}

function getCfDonorHosts(env) {
  const donors = [], seen = new Set();
  const add = host => {
    const h = host.trim().toLowerCase();
    if (!seen.has(h) && HOSTNAME_RE.test(h)) {
      seen.add(h);
      donors.push(h);
    }
  };
  const customRaw = env?.ECH_DONOR_HOSTS;
  if (typeof customRaw === 'string' && customRaw.trim().length > 0) {
    for (const part of customRaw.split(',')) {
      if (donors.length >= 5) break;
      add(part);
    }
  }
  for (const d of DEFAULT_CF_DONORS) {
    if (donors.length >= 5) break;
    add(d);
  }
  return donors;
}

function parseAlpnBytes(alpnSpec) {
  if (typeof alpnSpec !== 'string') return ALPN_H3_H2;
  const norm = alpnSpec.trim().toLowerCase();
  if (norm === 'h2') return ALPN_H2;
  if (norm === 'h3') return ALPN_H3;
  return ALPN_H3_H2;
}

function getCustomEchRules(env) {
  const raw = env?.CUSTOM_ECH_RULES;
  if (typeof raw !== 'string' || !raw.trim() || raw.length > 16384) return [];
  if (cachedCustomRules.raw === raw) return cachedCustomRules.rules;

  let parsed;
  try { parsed = JSON.parse(raw); } catch { return []; }
  if (!Array.isArray(parsed)) return [];

  const rules = [];
  for (const item of parsed) {
    if (rules.length >= 8) break;
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;

    const publicName = typeof item.publicName === 'string' && HOSTNAME_RE.test(item.publicName.trim())
      ? item.publicName.trim().toLowerCase()
      : null;

    const donors = [];
    if (typeof item.donor === 'string' && HOSTNAME_RE.test(item.donor.trim())) {
      donors.push(item.donor.trim().toLowerCase());
    }

    const staticEch = typeof item.echBase64 === 'string' ? getValidatedStaticEch(item.echBase64, publicName) : null;
    if (donors.length === 0 && !staticEch) continue;

    const domainSuffixes = (Array.isArray(item.domains) ? item.domains : [])
      .filter(d => typeof d === 'string' && HOSTNAME_RE.test(d.trim()))
      .slice(0, 16)
      .map(d => asciiLabels(d.trim().toLowerCase()));

    const cnameSuffixes = (Array.isArray(item.cnames) ? item.cnames : [])
      .filter(d => typeof d === 'string' && HOSTNAME_RE.test(d.trim()))
      .slice(0, 16)
      .map(d => asciiLabels(d.trim().toLowerCase()));

    const ipRules = compileDynamicMatchers(item.ipv4, item.ipv6);
    if (domainSuffixes.length === 0 && cnameSuffixes.length === 0 && !ipRules.hasCidrs) continue;

    const name = typeof item.name === 'string' && item.name.trim() ? item.name.trim().slice(0, 32) : `custom-${rules.length}`;
    rules.push({
      id: `custom:${name}`,
      publicName,
      donors,
      staticEch,
      domainSuffixes,
      cnameSuffixes,
      ipRules,
      alpnBytes: parseAlpnBytes(item.alpn)
    });
  }
  cachedCustomRules = { raw, rules };
  return rules;
}

function getEnabledExtras(env) {
  const flags = { meta: ENABLE_META_ECH, esa: ENABLE_ESA_ECH, deflect: ENABLE_DEFLECT_ECH };
  const raw = env?.EXTRA_ECH_PROVIDERS;
  if (typeof raw === 'string' && raw.trim().length > 0) {
    for (const token of raw.split(',')) {
      const k = token.trim().toLowerCase();
      if (k === 'all') { flags.meta = true; flags.esa = true; flags.deflect = true; }
      else if (k === 'meta') flags.meta = true;
      else if (k === 'esa') flags.esa = true;
      else if (k === 'deflect') flags.deflect = true;
    }
  }
  return flags;
}

function isBootstrapEnabled(env) {
  const raw = env?.ENABLE_BOOTSTRAP_ENDPOINT;
  if (typeof raw === 'string' && raw.trim().length > 0) {
    const v = raw.trim().toLowerCase();
    if (v === 'false' || v === '0') return false;
    if (v === 'true' || v === '1') return true;
  }
  return ENABLE_BOOTSTRAP_DEFAULT;
}

async function postDoh(queryBytes, timeoutMs, dohUrl = UPSTREAM_DOH) {
  const resp = await fetch(dohUrl, {
    method: 'POST',
    redirect: 'manual',
    headers: { Accept: 'application/dns-message', 'Content-Type': 'application/dns-message' },
    body: queryBytes,
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!resp.ok) {
    await resp.body?.cancel().catch(() => {});
    return { ok: false, status: resp.status >= 400 && resp.status < 500 ? 400 : 502, bytes: null };
  }
  const ct = (resp.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  if (ct !== 'application/dns-message') {
    await resp.body?.cancel().catch(() => {});
    return { ok: false, status: 502, bytes: null };
  }
  const body = await readBounded(resp.body, MIN_DNS_BYTES, MAX_RESP_BYTES);
  return body.ok ? { ok: true, status: 200, bytes: body.bytes } : { ok: false, status: body.status === 504 ? 504 : 502, bytes: null };
}

async function queryDonorHttps(donorHost, dohUrl, echDeadline, expectedPublicName) {
  let target = asciiLabels(donorHost);
  const seen = new Set([labelsKey(target)]);
  for (let hop = 0; hop < 3; hop++) {
    const rem = echDeadline - Date.now();
    if (rem < 150) return { transportOk: false, ech: null };

    let up;
    try {
      up = await postDoh(buildQuery(target, 65), Math.min(HELPER_TIMEOUT_MS, rem), dohUrl);
    } catch {
      return { transportOk: false, ech: null };
    }
    if (!up.ok) return { transportOk: up.status === 400, ech: null };

    let parsed;
    try { parsed = parseDns(up.bytes, true); } catch { return { transportOk: false, ech: null }; }
    if (!isValidAnswerMsg(parsed, target, 65)) {
      const rcode = parsed.flags & 0x0f;
      return { transportOk: rcode !== 2, ech: null };
    }

    const canon = collectCnames(target, parsed.answers, ECH_CACHE_MAX_TTL_SEC);
    const alias = parsed.answers.find(
      rr => rr.type === 65 && rr.data.kind === 'https-alias' &&
        (labelsEqual(rr.name, target) || labelsEqual(rr.name, canon.owner)) &&
        rr.data.targetName.length > 0
    );

    for (const rr of parsed.answers) {
      const ownerMatch = labelsEqual(rr.name, target) || labelsEqual(rr.name, canon.owner) ||
        (alias && labelsEqual(rr.name, alias.data.targetName));
      if (rr.type === 65 && rr.rrClass === 1 && rr.data.kind === 'https' && rr.data.svcPriority > 0 && ownerMatch) {
        const ech = rr.data.params.find(p => p.key === 5);
        if (ech && isValidEchList(ech.value, expectedPublicName)) {
          const safeTtl = Math.max(10, Math.min(rr.ttl, ECH_CACHE_MAX_TTL_SEC));
          return { transportOk: true, ech: { bytes: ech.value, ttlSec: safeTtl } };
        }
      }
    }

    const nextTarget = alias ? alias.data.targetName : (canon.chain.length > 0 ? canon.owner : null);
    if (!nextTarget) return { transportOk: true, ech: null };
    const k = labelsKey(nextTarget);
    if (seen.has(k)) return { transportOk: true, ech: null };
    seen.add(k);
    target = nextTarget;
  }
  return { transportOk: true, ech: null };
}

function getDonorState(cacheKey) {
  let st = donorCaches.get(cacheKey);
  if (!st) {
    st = { bytes: null, exp: 0, staleBytes: null, staleExp: 0, retryAfter: 0 };
    if (donorCaches.size > 32) donorCaches.clear();
    donorCaches.set(cacheKey, st);
  }
  return st;
}

async function resolveLiveEchFor(st, donors, expectedPublicName, budgetMs) {
  const echDeadline = Date.now() + budgetMs;
  for (const dohUrl of ECH_DOH_UPSTREAMS) {
    for (const donor of donors) {
      if (echDeadline - Date.now() < 150) return null;
      const res = await queryDonorHttps(donor, dohUrl, echDeadline, expectedPublicName);
      if (res.ech) {
        const now = Date.now();
        st.bytes = res.ech.bytes;
        st.exp = now + res.ech.ttlSec * 1000;
        st.staleBytes = res.ech.bytes;
        st.staleExp = now + ECH_STALE_GRACE_SEC * 1000;
        st.retryAfter = 0;
        return res.ech;
      }
      if (!res.transportOk) break;
    }
  }
  return null;
}

async function getLiveProviderEch(cacheKey, donors, expectedPublicName, fallbackBytes, deadline) {
  const st = getDonorState(cacheKey);
  const now = Date.now();
  if (st.bytes && now < st.exp) {
    return { bytes: st.bytes, ttlSec: Math.max(1, Math.floor((st.exp - now) / 1000)) };
  }

  const fallback = () => {
    const t = Date.now();
    if (st.staleBytes && t < st.staleExp) return { bytes: st.staleBytes, ttlSec: ECH_FALLBACK_TTL_SEC };
    return fallbackBytes ? { bytes: fallbackBytes, ttlSec: ECH_FALLBACK_TTL_SEC } : null;
  };

  if (!donors || donors.length === 0 || now < st.retryAfter || (deadline - now) < 250) return fallback();

  const budgetMs = Math.min(HELPER_TIMEOUT_MS, deadline - now);
  let timer = null;
  try {
    const res = await Promise.race([
      resolveLiveEchFor(st, donors, expectedPublicName, budgetMs),
      new Promise(resolve => { timer = setTimeout(() => resolve(null), budgetMs); })
    ]);
    if (!res) st.retryAfter = Date.now() + ECH_FAILURE_BACKOFF_MS;
    return res || fallback();
  } catch {
    st.retryAfter = Date.now() + ECH_FAILURE_BACKOFF_MS;
    return fallback();
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

const getLiveCfEch = (deadline, env) => getLiveProviderEch(
  'cf',
  getCfDonorHosts(env),
  'cloudflare-ech.com',
  getValidatedStaticEch(env?.ECH_FALLBACK_CONFIG, 'cloudflare-ech.com'),
  deadline
);

function hintsAllPublic(params) {
  for (const p of params) {
    if (p.key !== 4 && p.key !== 6) continue;
    const step = p.key === 4 ? 4 : 16;
    if (p.value.length === 0 || p.value.length % step !== 0) return false;
    for (let i = 0; i < p.value.length; i += step) {
      const ip = p.value.subarray(i, i + step);
      if (!(p.key === 4 ? isPublicV4(ip) : isPublicV6(ip))) return false;
    }
  }
  return true;
}

function evaluateHints(params, matchV4, matchV6) {
  let matched = 0, unmatched = 0, unsafe = false;
  for (const p of params) {
    if (p.key !== 4 && p.key !== 6) continue;
    const step = p.key === 4 ? 4 : 16;
    if (p.value.length === 0 || p.value.length % step !== 0) return { hasHints: true, allMatch: false };
    for (let i = 0; i < p.value.length; i += step) {
      const ip = p.value.subarray(i, i + step);
      const ok = p.key === 4 ? isPublicV4(ip) : isPublicV6(ip);
      const isMatch = p.key === 4 ? matchV4(ip) : matchV6(ip);
      if (!ok) unsafe = true;
      else if (isMatch) matched++;
      else unmatched++;
    }
  }
  return { hasHints: matched > 0 || unmatched > 0 || unsafe, allMatch: !unsafe && matched > 0 && unmatched === 0 };
}

function addrsMatchAll(v4, v6, matchV4, matchV6) {
  let matched = 0, unmatched = 0, unsafe = false;
  for (const ip of v4) (!isPublicV4(ip) ? (unsafe = true) : matchV4(ip) ? matched++ : unmatched++);
  for (const ip of v6) (!isPublicV6(ip) ? (unsafe = true) : matchV6(ip) ? matched++ : unmatched++);
  return !unsafe && matched > 0 && unmatched === 0;
}

function addrsAllPublic(v4, v6) {
  if (v4.length === 0 && v6.length === 0) return false;
  return v4.every(isPublicV4) && v6.every(isPublicV6);
}

function collectCnames(start, answers, maxTtl, initialSeen = null) {
  let cur = start;
  const chain = [];
  const seen = new Set(initialSeen ? initialSeen : []);
  seen.add(labelsKey(cur));
  for (let hops = 0; hops < 8; hops++) {
    const next = answers.find(rr => rr.type === 5 && rr.rrClass === 1 && rr.data.kind === 'name' && labelsEqual(rr.name, cur));
    if (!next) break;
    const key = labelsKey(next.data.target);
    if (seen.has(key)) break;
    seen.add(key);
    chain.push({ ...next, ttl: Math.min(next.ttl, maxTtl) });
    cur = next.data.target;
  }
  return { owner: cur, chain, seen };
}

function parseAddrResp(settled, target, rrType, expectedLen, maxTtl, initialSeen = null) {
  const addrs = [];
  let minTtl = Infinity;
  if (settled.status !== 'fulfilled' || !settled.value.ok) return { owner: null, chain: [], addrs, minTtl };
  try {
    const m = parseDns(settled.value.bytes, true);
    if (!isValidAnswerMsg(m, target)) return { owner: null, chain: [], addrs, minTtl };
    const { owner, chain } = collectCnames(target, m.answers, maxTtl, initialSeen);
    for (const rr of m.answers) {
      if (rr.type === rrType && rr.rrClass === 1 && rr.data.kind === 'raw' && rr.data.raw.length === expectedLen && labelsEqual(rr.name, owner)) {
        addrs.push(rr.data.raw);
        if (rr.ttl < minTtl) minTtl = rr.ttl;
      }
    }
    return { owner, chain, addrs, minTtl };
  } catch {
    return { owner: null, chain: [], addrs, minTtl };
  }
}

async function lookupTargetAddrs(target, deadline, initialSeen = null) {
  const empty = { ok: false, v4: [], v6: [], cnames: [], owner: target, ttl: ECH_CACHE_MAX_TTL_SEC };
  const rem = deadline - Date.now();
  if (rem < 250) return empty;
  const t = Math.min(HELPER_TIMEOUT_MS, rem);

  const [r4, r6] = await Promise.allSettled([
    postDoh(buildQuery(target, 1), t),
    postDoh(buildQuery(target, 28), t)
  ]);
  const v4 = parseAddrResp(r4, target, 1, 4, ECH_CACHE_MAX_TTL_SEC, initialSeen);
  const v6 = parseAddrResp(r6, target, 28, 16, ECH_CACHE_MAX_TTL_SEC, initialSeen);
  const has4 = v4.chain.length > 0 || v4.addrs.length > 0;
  const has6 = v6.chain.length > 0 || v6.addrs.length > 0;
  if (has4 && has6 && v4.owner && v6.owner && !labelsEqual(v4.owner, v6.owner)) return empty;

  const minAddrTtl = Math.min(v4.minTtl, v6.minTtl);
  return {
    ok: v4.addrs.length > 0 || v6.addrs.length > 0,
    v4: v4.addrs,
    v6: v6.addrs,
    cnames: v4.chain.length > 0 ? v4.chain : v6.chain,
    owner: (has4 ? v4.owner : has6 ? v6.owner : null) || target,
    ttl: Number.isFinite(minAddrTtl) ? Math.min(ECH_CACHE_MAX_TTL_SEC, minAddrTtl) : ECH_CACHE_MAX_TTL_SEC
  };
}

// Preserve RFC 8467 468-byte block alignment if upstream or client requested EDNS padding.
function reapplyPadding(msg, shouldPad) {
  if (!shouldPad) return serializeDns(msg);
  const opt = msg.additionals.find(rr => rr.type === 41 && rr.data.kind === 'opt');
  if (!opt) return serializeDns(msg);
  opt.data.options = opt.data.options.filter(o => o.code !== 12);
  const base = serializeDns(msg);
  const pad = (EDNS_PAD_BLOCK_BYTES - ((base.length + 4) % EDNS_PAD_BLOCK_BYTES)) % EDNS_PAD_BLOCK_BYTES;
  if (base.length + 4 + pad <= MAX_RESP_BYTES) {
    opt.data.options.push({ code: 12, value: new Uint8Array(pad) });
    return serializeDns(msg);
  }
  return base;
}

const ESA_SUFFIX_LABELS = ESA_CNAME_SUFFIXES.map(asciiLabels);
const DEFLECT_SUFFIX_LABELS = DEFLECT_DOMAIN_SUFFIXES.map(asciiLabels);

async function resolveProviderForTarget(nameChainLabels, addrRes, env, deadline, cfEchPromise) {
  const extras = getEnabledExtras(env);
  const customRules = getCustomEchRules(env);

  // 1. Cloudflare always takes priority
  if (addrRes && addrsMatchAll(addrRes.v4, addrRes.v6, isCfV4, isCfV6)) {
    const ech = await (cfEchPromise || getLiveCfEch(deadline, env));
    if (ech) return { ech, alpnBytes: SYNTHETIC_CF_ALPN };
  }

  // 2. User-defined generic ECH rules (env.CUSTOM_ECH_RULES)
  for (const rule of customRules) {
    const domainHit = rule.domainSuffixes.length > 0 && nameChainLabels.some(n => rule.domainSuffixes.some(s => labelsMatchSuffix(n, s)));
    const cnameHit = rule.cnameSuffixes.length > 0 && nameChainLabels.some(n => rule.cnameSuffixes.some(s => labelsMatchSuffix(n, s)));
    const ipHit = rule.ipRules.hasCidrs && addrRes && addrsMatchAll(addrRes.v4, addrRes.v6, rule.ipRules.matchV4, rule.ipRules.matchV6);
    if (!domainHit && !cnameHit && !ipHit) continue;
    if (addrRes && !addrsAllPublic(addrRes.v4, addrRes.v6)) continue;

    const ech = await getLiveProviderEch(rule.id, rule.donors, rule.publicName, rule.staticEch, deadline);
    if (ech) return { ech, alpnBytes: rule.alpnBytes };
  }

  // 3. Opt-in Meta CDN (AS32934)
  if (extras.meta && addrRes && addrsMatchAll(addrRes.v4, addrRes.v6, isMetaV4, isMetaV6)) {
    const metaBytes = getValidatedStaticEch(env?.META_ECH_CONFIG || DEFAULT_META_ECH_B64, 'ech-public.atmeta.com');
    if (metaBytes) return { ech: { bytes: metaBytes, ttlSec: ECH_CACHE_MAX_TTL_SEC }, alpnBytes: ALPN_H3_H2 };
  }

  // 4. Opt-in Alibaba Cloud ESA (CNAME suffix matched + safe h2 ALPN)
  if (extras.esa && nameChainLabels.some(n => ESA_SUFFIX_LABELS.some(s => labelsMatchSuffix(n, s)))) {
    if (!addrRes || addrsAllPublic(addrRes.v4, addrRes.v6)) {
      const esaBytes = getValidatedStaticEch(env?.ESA_ECH_CONFIG || DEFAULT_ESA_ECH_B64, 'esa-ech.com');
      if (esaBytes) return { ech: { bytes: esaBytes, ttlSec: ECH_CACHE_MAX_TTL_SEC }, alpnBytes: ALPN_H2 };
    }
  }

  // 5. Opt-in Deflect / eQualitie
  if (extras.deflect && nameChainLabels.some(n => DEFLECT_SUFFIX_LABELS.some(s => labelsMatchSuffix(n, s)))) {
    if (!addrRes || addrsAllPublic(addrRes.v4, addrRes.v6)) {
      const ech = await getLiveProviderEch(
        'deflect',
        ['deflect.ca'],
        'deflect.website',
        getValidatedStaticEch(env?.DEFLECT_ECH_CONFIG, 'deflect.website'),
        deadline
      );
      if (ech) return { ech, alpnBytes: ALPN_H3_H2 };
    }
  }

  return null;
}

async function resolveProviderFromHints(params, nameChainLabels, env, deadline, cfEchPromise) {
  const cfHint = evaluateHints(params, isCfV4, isCfV6);
  if (cfHint.allMatch) {
    const ech = await (cfEchPromise || getLiveCfEch(deadline, env));
    if (ech) return { ech };
  }

  if (!hintsAllPublic(params)) return null;

  const extras = getEnabledExtras(env);
  for (const rule of getCustomEchRules(env)) {
    const nameMatch = nameChainLabels.some(n =>
      rule.domainSuffixes.some(s => labelsMatchSuffix(n, s)) ||
      rule.cnameSuffixes.some(s => labelsMatchSuffix(n, s))
    );
    const ipMatch = rule.ipRules.hasCidrs && evaluateHints(params, rule.ipRules.matchV4, rule.ipRules.matchV6).allMatch;
    if (nameMatch || ipMatch) {
      const ech = await getLiveProviderEch(rule.id, rule.donors, rule.publicName, rule.staticEch, deadline);
      if (ech) return { ech };
    }
  }

  if (extras.meta && evaluateHints(params, isMetaV4, isMetaV6).allMatch) {
    const metaBytes = getValidatedStaticEch(env?.META_ECH_CONFIG || DEFAULT_META_ECH_B64, 'ech-public.atmeta.com');
    if (metaBytes) return { ech: { bytes: metaBytes, ttlSec: ECH_CACHE_MAX_TTL_SEC } };
  }

  if (extras.esa && nameChainLabels.some(n => ESA_SUFFIX_LABELS.some(s => labelsMatchSuffix(n, s)))) {
    const esaBytes = getValidatedStaticEch(env?.ESA_ECH_CONFIG || DEFAULT_ESA_ECH_B64, 'esa-ech.com');
    if (esaBytes) return { ech: { bytes: esaBytes, ttlSec: ECH_CACHE_MAX_TTL_SEC } };
  }

  if (extras.deflect && nameChainLabels.some(n => DEFLECT_SUFFIX_LABELS.some(s => labelsMatchSuffix(n, s)))) {
    const ech = await getLiveProviderEch(
      'deflect',
      ['deflect.ca'],
      'deflect.website',
      getValidatedStaticEch(env?.DEFLECT_ECH_CONFIG, 'deflect.website'),
      deadline
    );
    if (ech) return { ech };
  }

  return null;
}

async function injectEch(upstreamBytes, qMeta, cfEchPromise, deadline, env) {
  if (!qMeta || qMeta.qtype !== 65 || qMeta.qclass !== 1) return upstreamBytes;

  let msg;
  try { msg = parseDns(upstreamBytes, true); } catch { return upstreamBytes; }
  if (!isValidAnswerMsg(msg, qMeta.labels, 65)) return upstreamBytes;

  const hadPadding = msg.additionals.some(rr => rr.type === 41 && rr.data.kind === 'opt' && rr.data.options.some(o => o.code === 12));
  const preCanon = collectCnames(qMeta.labels, msg.answers, 0xffffffff);
  let modified = false, hasServiceHttps = false;
  const memo = new Map();
  const lookup = async (labels, initialSeen = null) => {
    const k = labelsKey(labels);
    if (!memo.has(k)) memo.set(k, await lookupTargetAddrs(labels, deadline, initialSeen));
    return memo.get(k);
  };

  for (const rr of msg.answers) {
    if (rr.type === 65 && rr.rrClass === 1 && rr.data.kind === 'https' && rr.data.svcPriority > 0) {
      hasServiceHttps = true;
      if (rr.data.params.some(p => p.key === 5)) continue;

      // RFC 9460 §2.5.2: root TargetName (".") resolves relative to the RR's own owner name.
      const target = rr.data.targetName.length > 0 ? rr.data.targetName : rr.name;
      const hasAnyHints = rr.data.params.some(p => p.key === 4 || p.key === 6);
      const baseNames = [qMeta.labels, ...preCanon.chain.map(c => c.data.target), rr.name, target];

      let match = null;
      if (hasAnyHints) {
        match = await resolveProviderFromHints(rr.data.params, baseNames, env, deadline, cfEchPromise);
      } else {
        const addrRes = await lookup(target);
        const chainNames = [...baseNames, addrRes.owner, ...addrRes.cnames.map(c => c.data.target)];
        match = await resolveProviderForTarget(chainNames, addrRes, env, deadline, cfEchPromise);
      }

      if (match) {
        rr.data.params.push({ key: 5, value: match.ech.bytes });
        rr.ttl = Math.min(rr.ttl, match.ech.ttlSec);
        modified = true;
      }
    }
  }

  if (!hasServiceHttps && !msg.answers.some(rr => rr.type === 65 && rr.data.kind === 'https-alias')) {
    const addrRes = await lookup(preCanon.owner, preCanon.seen);
    const chainNames = [
      qMeta.labels,
      ...preCanon.chain.map(c => c.data.target),
      ...addrRes.cnames.map(c => c.data.target),
      addrRes.owner
    ];
    const match = await resolveProviderForTarget(chainNames, addrRes, env, deadline, cfEchPromise);
    if (match && addrRes.ok) {
      const ttl = Math.min(addrRes.ttl, match.ech.ttlSec);
      for (const cn of addrRes.cnames) msg.answers.push({ ...cn, ttl: Math.min(cn.ttl, match.ech.ttlSec) });
      const params = [{ key: 1, value: match.alpnBytes }, { key: 5, value: match.ech.bytes }];
      if (addrRes.v4.length > 0) params.push({ key: 4, value: concat(addrRes.v4) });
      if (addrRes.v6.length > 0) params.push({ key: 6, value: concat(addrRes.v6) });
      msg.answers.push({ name: addrRes.owner, type: 65, rrClass: 1, ttl, data: { kind: 'https', svcPriority: 1, targetName: [], params } });
      msg.authorities = [];
      modified = true;
    }
  }

  if (!modified) return upstreamBytes;

  // Clear AD bit and strip DNSSEC RRs because mutating HTTPS answers invalidates upstream signatures.
  msg.flags &= ~0x0020;
  msg.answers = msg.answers.filter(rr => !DNSSEC_RRS.has(rr.type));
  msg.authorities = msg.authorities.filter(rr => !DNSSEC_RRS.has(rr.type));
  msg.additionals = msg.additionals.filter(rr => !DNSSEC_RRS.has(rr.type));

  try { return reapplyPadding(msg, hadPadding || qMeta.clientHasPad); } catch { return upstreamBytes; }
}

async function handleBootstrap(url, env) {
  const deadline = Date.now() + TOTAL_BUDGET_MS;
  const hostLabels = asciiLabels(url.hostname.toLowerCase());
  const donorLabels = asciiLabels('cloudflare-ech.com');
  const [ech, hostAddrs, donorAddrs] = await Promise.all([
    getLiveCfEch(deadline, env),
    lookupTargetAddrs(hostLabels, deadline),
    lookupTargetAddrs(donorLabels, deadline)
  ]);

  const v4Set = new Set();
  const v6Set = new Set();
  for (const b of [...hostAddrs.v4, ...donorAddrs.v4]) if (isPublicV4(b) && isCfV4(b)) v4Set.add(formatV4(b));
  for (const b of [...hostAddrs.v6, ...donorAddrs.v6]) if (isPublicV6(b) && isCfV6(b)) v6Set.add(formatV6(b));

  const payload = {
    host: url.hostname,
    dohPath: DOH_PATH,
    alpn: ['h3', 'h2'],
    echPublicName: 'cloudflare-ech.com',
    echConfigBase64: ech ? encodeBase64(ech.bytes) : null,
    echTtlSec: ech ? ech.ttlSec : 0,
    cleanCfIps: { v4: [...v4Set], v6: [...v6Set] },
    extraProviders: getEnabledExtras(env)
  };
  return reply(JSON.stringify(payload), 200, 'application/json; charset=utf-8');
}

export default {
  async fetch(request, env) {
    let authed = false;
    try {
      const url = new URL(request.url);
      if (url.protocol !== 'https:') return deny();

      const cf = request.cf;
      if (cf) {
        const v = cf.tlsVersion;
        if (!(STRICT_TLS13_ONLY ? v === 'TLSv1.3' : (v === 'TLSv1.3' || v === 'TLSv1.2'))) return deny();
      }

      if (!(await checkRateLimit(request, env))) return tooMany();

      const primary = env?.AUTH_TOKEN;
      if (typeof primary !== 'string' || primary.length < MIN_TOKEN_LEN) return deny();
      const nextRaw = env?.AUTH_TOKEN_NEXT;
      const next = typeof nextRaw === 'string' && nextRaw.length >= MIN_TOKEN_LEN ? nextRaw : null;

      const bootstrapEnabled = isBootstrapEnabled(env);
      const pathOk = url.pathname === DOH_PATH || (bootstrapEnabled && url.pathname === BOOTSTRAP_PATH);

      // Always execute verifyToken so missing headers or wrong paths match invalid-token timing.
      const headerToken = extractToken(request.headers.get('authorization'));
      const authOk = await verifyToken(pathOk ? headerToken : null, primary, next);

      let countryOk = true;
      const allowedRaw = env?.ALLOWED_COUNTRIES;
      if (typeof allowedRaw === 'string' && allowedRaw.trim().length > 0) {
        const list = allowedRaw.split(',').map(c => c.trim().toUpperCase()).filter(Boolean);
        const country = String(cf?.country || '').toUpperCase();
        if (list.length > 0 && (!country || !list.includes(country))) countryOk = false;
      }

      if (!authOk || !countryOk) return deny();
      authed = true;

      if (bootstrapEnabled && url.pathname === BOOTSTRAP_PATH) {
        if (request.method !== 'GET') return reply('Method Not Allowed', 405);
        return await handleBootstrap(url, env);
      }

      if ((STRICT_POST_ONLY && request.method !== 'POST') || (request.method !== 'GET' && request.method !== 'POST')) {
        return reply('Method Not Allowed', 405);
      }

      let rawQuery = null;
      if (request.method === 'GET') {
        const dnsParams = url.searchParams.getAll('dns');
        if (dnsParams.length !== 1 || !BASE64URL_DNS_RE.test(dnsParams[0])) return reply('Bad Request', 400);
        rawQuery = decodeBase64Url(dnsParams[0]);
        if (!rawQuery) return reply('Bad Request', 400);
      } else {
        const ct = (request.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
        if (ct !== 'application/dns-message') return reply('Unsupported Media Type', 415);

        const clRaw = request.headers.get('content-length');
        if (clRaw !== null) {
          const cl = Number(clRaw.trim());
          if (clRaw.trim() === '' || !Number.isInteger(cl) || cl < MIN_DNS_BYTES) return reply('Bad Request', 400);
          if (cl > MAX_DNS_BYTES) return reply('Payload Too Large', 413);
        }

        const body = await readBounded(request.body, MIN_DNS_BYTES, MAX_DNS_BYTES);
        if (!body.ok || !body.bytes) return reply(body.status === 413 ? 'Payload Too Large' : 'Bad Request', body.status);
        rawQuery = body.bytes;
      }

      const queryMeta = parseInboundQuery(rawQuery);
      if (!queryMeta) return reply('Bad Request', 400);

      const deadline = Date.now() + TOTAL_BUDGET_MS;
      const cfEchPromise = (queryMeta.qtype === 65 && queryMeta.qclass === 1) ? getLiveCfEch(deadline, env) : null;
      const up = await postDoh(rawQuery, Math.min(PRIMARY_TIMEOUT_MS, Math.max(400, deadline - Date.now())));
      if (!up.ok) return reply(up.status === 400 ? 'Upstream Error' : (up.status === 504 ? 'Gateway Timeout' : 'Bad Gateway'), up.status);

      const finalBytes = await injectEch(up.bytes, queryMeta, cfEchPromise, deadline, env);
      return reply(finalBytes, 200, 'application/dns-message');
    } catch (err) {
      if (!authed) return deny();
      const timeout = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      return reply(timeout ? 'Gateway Timeout' : 'Bad Gateway', timeout ? 504 : 502);
    }
  }
};