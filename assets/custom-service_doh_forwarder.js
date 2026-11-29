/**
 * LILITH's Paranoid-Grade Zero-Trust DoH & RFC 9460 ECH-Forcing Fortress
 * Architecture: ControlD (OS) -> WARP VPN (L3) -> Firefox DoH Tier-2 (Browser ECH)
 *
 * CLOUDFLARE DASHBOARD CONFIG:
 * 1) Workers -> Settings -> Variables and Secrets -> Add "Secret" (Encrypted):
 *    - AUTH_TOKEN        : Primary secret (min. 32 chars; recommended 64 hex chars)
 *    - AUTH_TOKEN_NEXT   : Optional rotation secret (min. 32 chars when active)
 *    - ALLOWED_COUNTRIES : Optional comma-separated ISO codes (e.g. "ID,SG")
 * 2) Workers -> Settings -> Observability -> Disable Workers Logs
 *
 * AUTH MODES (100% Backwards Compatible):
 * - Legacy Path : https://<worker>/<AUTH_TOKEN>/dns-query (or <AUTH_TOKEN_NEXT>)
 * - Header Auth : https://<worker>/dns-query + Firefox `network.trr.credentials`
 * - Dual Auth   : If both path token and `Authorization` header are sent, both validate.
 */

const MIN_TOKEN_LENGTH = 32;
const MAX_TOKEN_LENGTH = 1024;
const MIN_DNS_BYTES = 12;
const MAX_DNS_BYTES = 4096;
const MAX_DNS_RESPONSE_BYTES = 65535;

// Tuned under Firefox default `network.trr.request-timeout` (3000 ms)
const TOTAL_BUDGET_MS = 2800;
const PRIMARY_TIMEOUT_MS = 2400;
const HELPER_TIMEOUT_MS = 1200;

const STRICT_POST_ONLY = false;   // Set true after confirming Firefox `network.trr.useGET` = false
const STRICT_TLS13_ONLY = true;   // Firefox uses TLS 1.3; set false only for TLS 1.2 clients

const UPSTREAM_DOH = 'https://cloudflare-dns.com/dns-query';
const ECH_SOURCE_DOH = 'https://cloudflare-dns.com/dns-query';
const ECH_CACHE_MAX_TTL_SEC = 300;
const EDNS_PAD_BLOCK_BYTES = 468;

const BASE64URL_DNS_REGEX = /^[A-Za-z0-9_-]{16,5462}$/;
const PATH_WITH_TOKEN_REGEX = /^\/([^/]+)\/dns-query$/;

const SINGLE_NAME_RRS = new Set([2, 3, 4, 5, 7, 8, 9, 12]);
const TWO_NAME_RRS = new Set([14, 17]);
const PREF_NAME_RRS = new Set([15, 18, 21, 36]);
const DNSSEC_RRS = new Set([24, 43, 46, 47, 48, 50, 51]);

const SECURITY_HEADERS = {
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

function compileV4Cidrs(cidrs) {
  return cidrs.map(cidr => {
    const [ip, pStr] = cidr.split('/');
    const p = Number(pStr);
    const b = ip.split('.').map(Number);
    const addr = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
    const mask = p === 0 ? 0 : ((0xFFFFFFFF << (32 - p)) >>> 0);
    return { net: (addr & mask) >>> 0, mask };
  });
}

// Official Cloudflare Proxy Ranges (excludes 1.1.1.1/1.0.0.1 resolver anycast)
const CF_V4_NETS = compileV4Cidrs([
  '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
  '104.16.0.0/13',   '104.24.0.0/14',   '108.162.192.0/18',
  '131.0.72.0/22',   '141.101.64.0/18', '162.158.0.0/15',
  '172.64.0.0/13',   '173.245.48.0/20', '188.114.96.0/20',
  '190.93.240.0/20', '197.234.240.0/22','198.41.128.0/17'
]);

const CF_V6_NETS = [
  { prefix: [0x24, 0x00, 0xcb, 0x00], bits: 32 }, { prefix: [0x26, 0x06, 0x47, 0x00], bits: 32 },
  { prefix: [0x28, 0x03, 0xf8, 0x00], bits: 32 }, { prefix: [0x24, 0x05, 0xb5, 0x00], bits: 32 },
  { prefix: [0x24, 0x05, 0x81, 0x00], bits: 32 }, { prefix: [0x2a, 0x06, 0x98, 0xc0], bits: 29 },
  { prefix: [0x2c, 0x0f, 0xf2, 0x48], bits: 32 }
];

const DISALLOWED_V4_NETS = compileV4Cidrs([
  '0.0.0.0/8',      '10.0.0.0/8',     '100.64.0.0/10',   '127.0.0.0/8',
  '169.254.0.0/16', '172.16.0.0/12',  '192.0.0.0/24',    '192.0.2.0/24',
  '192.168.0.0/16', '198.18.0.0/15',  '198.51.100.0/24', '203.0.113.0/24',
  '224.0.0.0/4',    '240.0.0.0/4'
]);

const DISALLOWED_V6_NETS = [
  { prefix: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0], bits: 128 },
  { prefix: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1], bits: 128 },
  { prefix: [0,0,0,0,0,0,0,0,0,0,0xff,0xff], bits: 96 },
  { prefix: [0x01, 0x00, 0x00, 0x00, 0,0,0,0], bits: 64 },
  { prefix: [0x20, 0x01, 0x0d, 0xb8], bits: 32 },
  { prefix: [0xfc, 0x00], bits: 7 },
  { prefix: [0xfe, 0x80], bits: 10 },
  { prefix: [0xff], bits: 8 }
];

/** @type {Uint8Array | null} */
let cachedEchBytes = null;
let cachedEchExpiresAt = 0;
/** @type {Promise<{ bytes: Uint8Array, ttlSec: number } | null> | null} */
let echInFlight = null;

function matchV4Cidrs(bytes, nets) {
  if (!bytes || bytes.length !== 4) return false;
  const val = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
  for (const { net, mask } of nets) {
    if (((val & mask) >>> 0) === net) return true;
  }
  return false;
}

function matchV6Cidrs(bytes, nets) {
  if (!bytes || bytes.length !== 16) return false;
  for (const { prefix, bits } of nets) {
    const fullBytes = bits >> 3;
    const remBits = bits & 7;
    let match = true;
    for (let i = 0; i < fullBytes; i++) {
      if (bytes[i] !== prefix[i]) { match = false; break; }
    }
    if (match && remBits > 0) {
      const mask = (0xFF << (8 - remBits)) & 0xFF;
      if ((bytes[fullBytes] & mask) !== (prefix[fullBytes] & mask)) match = false;
    }
    if (match) return true;
  }
  return false;
}

const isCloudflareIPv4 = b => matchV4Cidrs(b, CF_V4_NETS);
const isCloudflareIPv6 = b => matchV6Cidrs(b, CF_V6_NETS);
const isPublicRoutableIPv4 = b => Boolean(b && b.length === 4 && !matchV4Cidrs(b, DISALLOWED_V4_NETS));
const isPublicRoutableIPv6 = b => Boolean(b && b.length === 16 && !matchV6Cidrs(b, DISALLOWED_V6_NETS));

function secureResponse(body, init = {}) {
  const headers = new Headers(init.headers || {});
  if (!headers.has('Content-Type')) headers.set('Content-Type', 'text/plain; charset=utf-8');
  headers.set('Cache-Control', 'private, no-store');
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) headers.set(key, value);
  return new Response(body, { ...init, headers });
}

const stealthNotFound = () => secureResponse('Not Found', { status: 404 });

async function timingSafeEqualBytes(aBuf, bBuf) {
  const a = new Uint8Array(aBuf);
  const b = new Uint8Array(bBuf);
  const subtle = /** @type {any} */ (typeof crypto !== 'undefined' ? crypto.subtle : null);
  if (subtle && typeof subtle.timingSafeEqual === 'function') {
    return Boolean(subtle.timingSafeEqual(a, b));
  }
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function constantTimeVerifyAny(candidate, primary, secondary) {
  const encoder = new TextEncoder();
  const validShape = typeof candidate === 'string' && candidate.length > 0 && candidate.length <= MAX_TOKEN_LENGTH;
  const safeCandidate = validShape ? candidate : '00000000000000000000000000000000';
  const hasSecondary = typeof secondary === 'string' && secondary.length >= MIN_TOKEN_LENGTH;
  const target2 = hasSecondary ? secondary : primary;

  const [hashCandidate, hashTarget1, hashTarget2] = await Promise.all([
    crypto.subtle.digest('SHA-512', encoder.encode(safeCandidate)),
    crypto.subtle.digest('SHA-512', encoder.encode(primary)),
    crypto.subtle.digest('SHA-512', encoder.encode(target2))
  ]);

  const [eq1, eq2] = await Promise.all([
    timingSafeEqualBytes(hashCandidate, hashTarget1),
    timingSafeEqualBytes(hashCandidate, hashTarget2)
  ]);

  return validShape && Boolean((eq1 ? 1 : 0) | (hasSecondary && eq2 ? 1 : 0));
}

function extractAuthHeaderToken(authHeader) {
  if (typeof authHeader !== 'string') return null;
  const trimmed = authHeader.trim();
  if (!trimmed) return null;
  const bearer = /^Bearer\s+(.+)$/i.exec(trimmed);
  return bearer ? bearer[1].trim() : trimmed;
}

function decodeBase64Url(b64u) {
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
  if (b64.length % 4 === 1) return null;
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  try {
    const bin = atob(b64 + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

async function readBoundedBytes(stream, minBytes, maxBytes) {
  if (!stream) return { ok: false, status: 400, bytes: null };
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, status: 413, bytes: null };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, bytes: null };
  } finally {
    try { reader.releaseLock(); } catch {}
  }

  if (total < minBytes) return { ok: false, status: 400, bytes: null };
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return { ok: true, status: 200, bytes: out };
}

// =========================================================================
// STRICT DNS WIRE-FORMAT PARSER & RFC 9460 SERIALIZER
// =========================================================================

function concatBytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) { out.set(p, pos); pos += p.length; }
  return out;
}

function encodeDomainLabels(labels) {
  let total = 1;
  for (const label of labels) {
    if (!label || label.length < 1 || label.length > 63) throw new Error('Invalid DNS label length');
    total += 1 + label.length;
  }
  if (total > 255) throw new Error('DNS name > 255');
  const out = new Uint8Array(total);
  let pos = 0;
  for (const label of labels) {
    out[pos++] = label.length;
    out.set(label, pos);
    pos += label.length;
  }
  out[pos] = 0;
  return out;
}

function asciiLabels(domain) {
  const enc = new TextEncoder();
  return domain.split('.').filter(Boolean).map(s => enc.encode(s));
}

function labelsToKey(labels) {
  return labels.map(l => {
    let s = '';
    for (let i = 0; i < l.length; i++) s += String.fromCharCode(l[i] >= 65 && l[i] <= 90 ? l[i] + 32 : l[i]);
    return s;
  }).join('.');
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

function readDnsName(buf, startOffset) {
  let pos = startOffset, jumped = false, nextOffset = -1, jumps = 0, totalLen = 0;
  const labels = [];

  while (true) {
    if (pos >= buf.length) throw new Error('DNS name OOB');
    const len = buf[pos];
    if (len === 0) { if (!jumped) nextOffset = pos + 1; break; }
    if ((len & 0xC0) === 0xC0) {
      if (pos + 1 >= buf.length) throw new Error('DNS ptr OOB');
      if (!jumped) nextOffset = pos + 2;
      const ptr = ((len & 0x3F) << 8) | buf[pos + 1];
      if (ptr < 12 || ptr >= pos) throw new Error('DNS illegal ptr');
      if (++jumps > 16) throw new Error('DNS ptr loop');
      pos = ptr;
      jumped = true;
      continue;
    }
    if ((len & 0xC0) !== 0) throw new Error('DNS reserved label');
    pos += 1;
    if (pos + len > buf.length) throw new Error('DNS label OOB');
    totalLen += len + 1;
    if (totalLen > 254) throw new Error('DNS name > 255');
    labels.push(buf.slice(pos, pos + len));
    pos += len;
  }
  return { labels, nextOffset };
}

function parseDnsRecordList(buf, view, offset, count) {
  const records = [];
  let pos = offset;
  for (let i = 0; i < count; i++) {
    const nameRes = readDnsName(buf, pos);
    pos = nameRes.nextOffset;
    if (pos + 10 > buf.length) throw new Error('RR header OOB');

    const type = view.getUint16(pos, false);
    const rrClass = view.getUint16(pos + 2, false);
    const ttl = view.getUint32(pos + 4, false);
    const rdlength = view.getUint16(pos + 8, false);
    pos += 10;

    const rdataStart = pos, rdataEnd = pos + rdlength;
    if (rdataEnd > buf.length) throw new Error('RR RDATA OOB');

    /** @type {any} */
    let parsedData;
    if (SINGLE_NAME_RRS.has(type)) {
      const target = readDnsName(buf, rdataStart);
      if (target.nextOffset !== rdataEnd) throw new Error('Domain RDATA OOB');
      parsedData = { kind: 'name', target: target.labels };
    } else if (type === 6) {
      const mname = readDnsName(buf, rdataStart);
      const rname = readDnsName(buf, mname.nextOffset);
      if (rname.nextOffset + 20 !== rdataEnd) throw new Error('SOA RDATA OOB');
      parsedData = { kind: 'soa', mname: mname.labels, rname: rname.labels, tail: buf.slice(rname.nextOffset, rdataEnd) };
    } else if (TWO_NAME_RRS.has(type)) {
      const first = readDnsName(buf, rdataStart);
      const second = readDnsName(buf, first.nextOffset);
      if (second.nextOffset !== rdataEnd) throw new Error('Two-name RDATA OOB');
      parsedData = { kind: 'two-names', first: first.labels, second: second.labels };
    } else if (PREF_NAME_RRS.has(type)) {
      if (rdlength < 3) throw new Error('Pref+name RDATA OOB');
      const exch = readDnsName(buf, rdataStart + 2);
      if (exch.nextOffset !== rdataEnd) throw new Error('Pref+name RDATA OOB');
      parsedData = { kind: 'mx', pref: buf.slice(rdataStart, rdataStart + 2), exchange: exch.labels };
    } else if (type === 33) {
      if (rdlength < 7) throw new Error('SRV RDATA OOB');
      const target = readDnsName(buf, rdataStart + 6);
      if (target.nextOffset !== rdataEnd) throw new Error('SRV RDATA OOB');
      parsedData = { kind: 'srv', fixed: buf.slice(rdataStart, rdataStart + 6), target: target.labels };
    } else if (type === 41) {
      const options = [];
      let p = rdataStart;
      while (p < rdataEnd) {
        if (p + 4 > rdataEnd) throw new Error('OPT option header OOB');
        const code = view.getUint16(p, false), len = view.getUint16(p + 2, false);
        p += 4;
        if (p + len > rdataEnd) throw new Error('OPT option val OOB');
        options.push({ code, value: buf.slice(p, p + len) });
        p += len;
      }
      parsedData = { kind: 'opt', options };
    } else if (type === 64 || type === 65) {
      if (rdlength < 3) throw new Error('SVCB/HTTPS RDATA OOB');
      const svcPriority = view.getUint16(rdataStart, false);
      const targetName = readDnsName(buf, rdataStart + 2);
      if (targetName.nextOffset > rdataEnd) throw new Error('SVCB/HTTPS target OOB');
      if (svcPriority === 0) {
        parsedData = { kind: 'https-alias', svcPriority, targetName: targetName.labels, rawTail: buf.slice(targetName.nextOffset, rdataEnd) };
      } else {
        const params = [], seenKeys = new Set();
        let p = targetName.nextOffset;
        while (p < rdataEnd) {
          if (p + 4 > rdataEnd) throw new Error('SvcParam header OOB');
          const key = view.getUint16(p, false), len = view.getUint16(p + 2, false);
          p += 4;
          if (p + len > rdataEnd) throw new Error('SvcParam val OOB');
          if (seenKeys.has(key)) throw new Error('Duplicate SvcParamKey');
          seenKeys.add(key);
          params.push({ key, value: buf.slice(p, p + len) });
          p += len;
        }
        parsedData = { kind: 'https', svcPriority, targetName: targetName.labels, params };
      }
    } else {
      parsedData = { kind: 'raw', raw: buf.slice(rdataStart, rdataEnd) };
    }

    records.push({ name: nameRes.labels, type, rrClass, ttl, data: parsedData });
    pos = rdataEnd;
  }
  return { records, nextOffset: pos };
}

function parseDnsMessage(buf, strictTrailing = true) {
  if (buf.length < 12) throw new Error('DNS too short');
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const id = view.getUint16(0, false), flags = view.getUint16(2, false);
  const qdcount = view.getUint16(4, false), ancount = view.getUint16(6, false);
  const nscount = view.getUint16(8, false), arcount = view.getUint16(10, false);

  let pos = 12;
  const questions = [];
  for (let i = 0; i < qdcount; i++) {
    const qn = readDnsName(buf, pos);
    pos = qn.nextOffset;
    if (pos + 4 > buf.length) throw new Error('Question OOB');
    questions.push({ labels: qn.labels, qtype: view.getUint16(pos, false), qclass: view.getUint16(pos + 2, false) });
    pos += 4;
  }

  const ans = parseDnsRecordList(buf, view, pos, ancount);
  const auth = parseDnsRecordList(buf, view, ans.nextOffset, nscount);
  const add = parseDnsRecordList(buf, view, auth.nextOffset, arcount);
  if (strictTrailing && add.nextOffset !== buf.length) throw new Error('Trailing bytes after DNS message');

  return { id, flags, questions, answers: ans.records, authorities: auth.records, additionals: add.records };
}

function validateInboundDnsQuery(buf) {
  if (!buf || buf.byteLength < MIN_DNS_BYTES || buf.byteLength > MAX_DNS_BYTES) return null;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const flags = view.getUint16(2, false);
  const qr = (flags >> 15) & 1, opcode = (flags >> 11) & 0xF, tc = (flags >> 9) & 1, z = (flags >> 6) & 1, rcode = flags & 0xF;
  const qdcount = view.getUint16(4, false), ancount = view.getUint16(6, false), nscount = view.getUint16(8, false), arcount = view.getUint16(10, false);

  if (qr !== 0 || opcode !== 0 || tc !== 0 || z !== 0 || rcode !== 0) return null;
  if (qdcount !== 1 || ancount !== 0 || nscount !== 0 || arcount > 1) return null;

  try {
    const msg = parseDnsMessage(buf, true);
    if (arcount === 1) {
      const opt = msg.additionals[0];
      if (!opt || opt.type !== 41 || opt.name.length !== 0) return null;
    }
    return { labels: msg.questions[0].labels, qtype: msg.questions[0].qtype, qclass: msg.questions[0].qclass };
  } catch {
    return null;
  }
}

function encodeRData(data) {
  if (data.kind === 'raw') return data.raw;
  if (data.kind === 'name') return encodeDomainLabels(data.target);
  if (data.kind === 'two-names') return concatBytes([encodeDomainLabels(data.first), encodeDomainLabels(data.second)]);
  if (data.kind === 'soa') return concatBytes([encodeDomainLabels(data.mname), encodeDomainLabels(data.rname), data.tail]);
  if (data.kind === 'mx') return concatBytes([data.pref, encodeDomainLabels(data.exchange)]);
  if (data.kind === 'srv') return concatBytes([data.fixed, encodeDomainLabels(data.target)]);
  if (data.kind === 'opt') {
    let total = 0;
    for (const opt of data.options) total += 4 + opt.value.length;
    const out = new Uint8Array(total), dv = new DataView(out.buffer);
    let pos = 0;
    for (const opt of data.options) {
      dv.setUint16(pos, opt.code, false);
      dv.setUint16(pos + 2, opt.value.length, false);
      out.set(opt.value, pos + 4);
      pos += 4 + opt.value.length;
    }
    return out;
  }
  if (data.kind === 'https-alias') {
    const t = encodeDomainLabels(data.targetName);
    const out = new Uint8Array(2 + t.length + data.rawTail.length);
    new DataView(out.buffer).setUint16(0, 0, false);
    out.set(t, 2); out.set(data.rawTail, 2 + t.length);
    return out;
  }
  if (data.kind === 'https') {
    const t = encodeDomainLabels(data.targetName);
    const map = new Map();
    for (const p of data.params) map.set(p.key, p.value);
    const sorted = Array.from(map.entries()).sort((a, b) => Number(a[0]) - Number(b[0]));

    let paramsLen = 0;
    for (const [, v] of sorted) paramsLen += 4 + v.length;
    const out = new Uint8Array(2 + t.length + paramsLen), dv = new DataView(out.buffer);
    dv.setUint16(0, data.svcPriority, false);
    out.set(t, 2);
    let offset = 2 + t.length;
    for (const [key, val] of sorted) {
      dv.setUint16(offset, key, false);
      dv.setUint16(offset + 2, val.length, false);
      out.set(val, offset + 4);
      offset += 4 + val.length;
    }
    return out;
  }
  throw new Error('Unknown RDATA kind');
}

function serializeDnsMessage(msg) {
  const chunks = [];
  const hdr = new Uint8Array(12), hdv = new DataView(hdr.buffer);
  hdv.setUint16(0, msg.id, false);
  hdv.setUint16(2, msg.flags, false);
  hdv.setUint16(4, msg.questions.length, false);
  hdv.setUint16(6, msg.answers.length, false);
  hdv.setUint16(8, msg.authorities.length, false);
  hdv.setUint16(10, msg.additionals.length, false);
  chunks.push(hdr);

  for (const q of msg.questions) {
    chunks.push(encodeDomainLabels(q.labels));
    const qt = new Uint8Array(4), qv = new DataView(qt.buffer);
    qv.setUint16(0, q.qtype, false);
    qv.setUint16(2, q.qclass, false);
    chunks.push(qt);
  }

  for (const list of [msg.answers, msg.authorities, msg.additionals]) {
    for (const rr of list) {
      chunks.push(encodeDomainLabels(rr.name));
      const rdata = encodeRData(rr.data);
      if (rdata.length > 65535) throw new Error('RDATA > 65535');
      const meta = new Uint8Array(10), mv = new DataView(meta.buffer);
      mv.setUint16(0, rr.type, false);
      mv.setUint16(2, rr.rrClass, false);
      mv.setUint32(4, rr.ttl, false);
      mv.setUint16(8, rdata.length, false);
      chunks.push(meta, rdata);
    }
  }

  const result = concatBytes(chunks);
  if (result.length > MAX_DNS_RESPONSE_BYTES) throw new Error('DNS message > 65535');
  return result;
}

const buildDnsQueryPacket = (labels, qtype) => serializeDnsMessage({
  id: 0, flags: 0x0100, questions: [{ labels, qtype, qclass: 1 }],
  answers: [], authorities: [], additionals: []
});

// =========================================================================
// DYNAMIC CLOUDFLARE ECH & IP VERIFICATION ENGINE
// =========================================================================

function isValidEchConfigList(bytes) {
  if (!bytes || bytes.length < 8) return false;
  if (((bytes[0] << 8) | bytes[1]) + 2 !== bytes.length) return false;
  let pos = 2, hasSupportedVersion = false;
  while (pos < bytes.length) {
    if (pos + 4 > bytes.length) return false;
    const version = (bytes[pos] << 8) | bytes[pos + 1];
    const cfgLen = (bytes[pos + 2] << 8) | bytes[pos + 3];
    pos += 4;
    if (cfgLen === 0 || pos + cfgLen > bytes.length) return false;
    if (version === 0xfe0d) hasSupportedVersion = true;
    pos += cfgLen;
  }
  return pos === bytes.length && hasSupportedVersion;
}

async function queryDohRaw(endpoint, queryBytes, timeoutMs) {
  const resp = await fetch(endpoint, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'Accept': 'application/dns-message', 'Content-Type': 'application/dns-message' },
    body: queryBytes,
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!resp.ok) {
    await resp.body?.cancel().catch(() => {});
    throw new Error('Upstream non-200');
  }
  const bounded = await readBoundedBytes(resp.body, MIN_DNS_BYTES, MAX_DNS_RESPONSE_BYTES);
  if (!bounded.ok || !bounded.bytes) throw new Error('Upstream bad body');
  return bounded.bytes;
}

async function getLiveCloudflareEch(deadlineMs) {
  const now = Date.now();
  if (cachedEchBytes && now < cachedEchExpiresAt) {
    return { bytes: cachedEchBytes, ttlSec: Math.max(1, Math.floor((cachedEchExpiresAt - now) / 1000)) };
  }
  const remainingMs = deadlineMs - now;
  if (remainingMs < 250) return null;

  if (!echInFlight) {
    const fetchTimeout = Math.min(HELPER_TIMEOUT_MS, remainingMs);
    echInFlight = (async () => {
      const targetLabels = asciiLabels('cloudflare-ech.com');
      const rBytes = await queryDohRaw(ECH_SOURCE_DOH, buildDnsQueryPacket(targetLabels, 65), fetchTimeout);
      const parsed = parseDnsMessage(rBytes, true);
      if (((parsed.flags >> 15) & 1) !== 1 || ((parsed.flags >> 9) & 1) !== 0 ||
          (parsed.flags & 0x0F) !== 0 || parsed.questions.length !== 1) {
        throw new Error('Bad ECH upstream header');
      }
      for (const rr of parsed.answers) {
        if (rr.type === 65 && rr.data.kind === 'https' && rr.data.svcPriority > 0 && labelsEqual(rr.name, targetLabels)) {
          const echParam = rr.data.params.find(p => p.key === 5);
          if (echParam && isValidEchConfigList(echParam.value)) {
            const safeTtl = Math.max(10, Math.min(rr.ttl, ECH_CACHE_MAX_TTL_SEC));
            cachedEchBytes = echParam.value;
            cachedEchExpiresAt = Date.now() + safeTtl * 1000;
            return { bytes: cachedEchBytes, ttlSec: safeTtl };
          }
        }
      }
      throw new Error('No valid ECHConfigList');
    })().finally(() => { echInFlight = null; });
  }

  try { return await echInFlight; } catch { return null; }
}

function evaluateHttpsHints(params) {
  let cfCount = 0, nonCfCount = 0, hasUnsafeIp = false;
  for (const p of params) {
    if (p.key === 4) {
      if (p.value.length === 0 || p.value.length % 4 !== 0) return { hasAnyHints: true, allHintsAreCf: false };
      for (let i = 0; i < p.value.length; i += 4) {
        const ip = p.value.subarray(i, i + 4);
        if (!isPublicRoutableIPv4(ip)) hasUnsafeIp = true;
        else if (isCloudflareIPv4(ip)) cfCount++;
        else nonCfCount++;
      }
    } else if (p.key === 6) {
      if (p.value.length === 0 || p.value.length % 16 !== 0) return { hasAnyHints: true, allHintsAreCf: false };
      for (let i = 0; i < p.value.length; i += 16) {
        const ip = p.value.subarray(i, i + 16);
        if (!isPublicRoutableIPv6(ip)) hasUnsafeIp = true;
        else if (isCloudflareIPv6(ip)) cfCount++;
        else nonCfCount++;
      }
    }
  }
  return {
    hasAnyHints: cfCount > 0 || nonCfCount > 0 || hasUnsafeIp,
    allHintsAreCf: !hasUnsafeIp && cfCount > 0 && nonCfCount === 0
  };
}

function collectCnameChain(startLabels, answers, maxTtl) {
  let current = startLabels;
  const chain = [], visited = new Set([labelsToKey(current)]);
  for (let hops = 0; hops < 8; hops++) {
    const next = answers.find(rr => rr.type === 5 && rr.data.kind === 'name' && labelsEqual(rr.name, current));
    if (!next || next.data.kind !== 'name') break;
    const targetKey = labelsToKey(next.data.target);
    if (visited.has(targetKey)) break;
    visited.add(targetKey);
    chain.push({ ...next, ttl: Math.min(next.ttl, maxTtl) });
    current = next.data.target;
  }
  return { owner: current, chain };
}

function parseAddressResponse(settled, targetLabels, rrType, expectedLen, maxTtl) {
  /** @type {Uint8Array[]} */
  const addrs = [];
  /** @type {any[]} */
  const emptyChain = [];
  if (settled.status !== 'fulfilled') {
    return { owner: /** @type {Uint8Array[] | null} */ (null), chain: emptyChain, addrs };
  }
  try {
    const m = parseDnsMessage(settled.value, true);
    if (((m.flags >> 15) & 1) !== 1 || ((m.flags >> 9) & 1) !== 0 || (m.flags & 0x0F) !== 0 ||
        m.questions.length !== 1 || !labelsEqual(m.questions[0].labels, targetLabels)) {
      return { owner: /** @type {Uint8Array[] | null} */ (null), chain: emptyChain, addrs };
    }
    const { owner, chain } = collectCnameChain(targetLabels, m.answers, maxTtl);
    for (const rr of m.answers) {
      if (rr.type === rrType && rr.rrClass === 1 && rr.data.kind === 'raw' && rr.data.raw.length === expectedLen && labelsEqual(rr.name, owner)) {
        addrs.push(rr.data.raw);
      }
    }
    return { owner, chain, addrs };
  } catch {
    return { owner: /** @type {Uint8Array[] | null} */ (null), chain: emptyChain, addrs };
  }
}

async function lookupCloudflareIps(targetLabels, deadlineMs, maxTtl) {
  /** @type {Uint8Array[]} */
  const emptyList = [];
  /** @type {any[]} */
  const emptyChain = [];
  const empty = { allPublicIpsAreCf: false, v4Addrs: emptyList, v6Addrs: emptyList, cnameRecords: emptyChain, finalOwner: targetLabels };
  const remainingMs = deadlineMs - Date.now();
  if (remainingMs < 250) return empty;
  const timeoutMs = Math.min(HELPER_TIMEOUT_MS, remainingMs);

  const [resV4, resV6] = await Promise.allSettled([
    queryDohRaw(UPSTREAM_DOH, buildDnsQueryPacket(targetLabels, 1), timeoutMs),
    queryDohRaw(UPSTREAM_DOH, buildDnsQueryPacket(targetLabels, 28), timeoutMs)
  ]);

  const v4 = parseAddressResponse(resV4, targetLabels, 1, 4, maxTtl);
  const v6 = parseAddressResponse(resV6, targetLabels, 28, 16, maxTtl);
  const v4HasData = v4.chain.length > 0 || v4.addrs.length > 0;
  const v6HasData = v6.chain.length > 0 || v6.addrs.length > 0;
  if (v4HasData && v6HasData && v4.owner && v6.owner && !labelsEqual(v4.owner, v6.owner)) return empty;

  let cfCount = 0, nonCfCount = 0, hasUnsafeIp = false;
  for (const ip of v4.addrs) {
    if (!isPublicRoutableIPv4(ip)) hasUnsafeIp = true;
    else if (isCloudflareIPv4(ip)) cfCount++;
    else nonCfCount++;
  }
  for (const ip of v6.addrs) {
    if (!isPublicRoutableIPv6(ip)) hasUnsafeIp = true;
    else if (isCloudflareIPv6(ip)) cfCount++;
    else nonCfCount++;
  }

  return {
    allPublicIpsAreCf: !hasUnsafeIp && cfCount > 0 && nonCfCount === 0,
    v4Addrs: v4.addrs,
    v6Addrs: v6.addrs,
    cnameRecords: v4.chain.length > 0 ? v4.chain : v6.chain,
    finalOwner: (v4HasData ? v4.owner : (v6HasData ? v6.owner : null)) || targetLabels
  };
}

function reapplyEdnsPaddingIfNeeded(msg, hadPadding) {
  if (!hadPadding) return serializeDnsMessage(msg);
  const optRr = msg.additionals.find(rr => rr.type === 41 && rr.data.kind === 'opt');
  if (!optRr || optRr.data.kind !== 'opt') return serializeDnsMessage(msg);
  optRr.data.options = optRr.data.options.filter(o => o.code !== 12);
  const baseBytes = serializeDnsMessage(msg);
  const padLen = (EDNS_PAD_BLOCK_BYTES - ((baseBytes.length + 4) % EDNS_PAD_BLOCK_BYTES)) % EDNS_PAD_BLOCK_BYTES;
  if (baseBytes.length + 4 + padLen <= MAX_DNS_RESPONSE_BYTES) {
    optRr.data.options.push({ code: 12, value: new Uint8Array(padLen) });
    return serializeDnsMessage(msg);
  }
  return baseBytes;
}

async function maybeInjectCloudflareEch(upstreamBytes, queryMeta, echPromise, deadlineMs) {
  if (!queryMeta || queryMeta.qtype !== 65 || queryMeta.qclass !== 1) return upstreamBytes;

  let msg;
  try { msg = parseDnsMessage(upstreamBytes, true); } catch { return upstreamBytes; }
  if (((msg.flags >> 15) & 1) !== 1 || ((msg.flags >> 9) & 1) !== 0 || (msg.flags & 0x0F) !== 0 ||
      msg.questions.length !== 1 || msg.questions[0].qtype !== 65 || !labelsEqual(msg.questions[0].labels, queryMeta.labels)) {
    return upstreamBytes;
  }

  const ech = await (echPromise || getLiveCloudflareEch(deadlineMs));
  if (!ech) return upstreamBytes;

  const hadPadding = msg.additionals.some(rr => rr.type === 41 && rr.data.kind === 'opt' && rr.data.options.some(o => o.code === 12));
  let modified = false, hasServiceHttps = false;
  const cfLookupMemo = new Map();
  const cachedLookup = async targetLabels => {
    const key = labelsToKey(targetLabels);
    if (!cfLookupMemo.has(key)) cfLookupMemo.set(key, await lookupCloudflareIps(targetLabels, deadlineMs, ech.ttlSec));
    return cfLookupMemo.get(key);
  };
  const canonicalQueryOwner = collectCnameChain(queryMeta.labels, msg.answers, 0xFFFFFFFF).owner;

  for (const rr of msg.answers) {
    if (rr.type === 65 && rr.data.kind === 'https' && rr.data.svcPriority > 0) {
      hasServiceHttps = true;
      if (rr.data.params.some(p => p.key === 5)) continue;
      const hintCheck = evaluateHttpsHints(rr.data.params);
      const belongsToCf = hintCheck.hasAnyHints
        ? hintCheck.allHintsAreCf
        : (await cachedLookup(rr.data.targetName.length > 0 ? rr.data.targetName : canonicalQueryOwner)).allPublicIpsAreCf;
      if (belongsToCf) {
        rr.data.params.push({ key: 5, value: ech.bytes });
        rr.ttl = Math.min(rr.ttl, ech.ttlSec);
        modified = true;
      }
    }
  }

  if (!hasServiceHttps && !msg.answers.some(rr => rr.type === 65 && rr.data.kind === 'https-alias')) {
    const lookup = await cachedLookup(canonicalQueryOwner);
    if (lookup.allPublicIpsAreCf) {
      for (const c of lookup.cnameRecords) msg.answers.push(c);
      const params = [{ key: 1, value: new Uint8Array([0x02, 0x68, 0x32]) }, { key: 5, value: ech.bytes }];
      if (lookup.v4Addrs.length > 0) params.push({ key: 4, value: concatBytes(lookup.v4Addrs) });
      if (lookup.v6Addrs.length > 0) params.push({ key: 6, value: concatBytes(lookup.v6Addrs) });
      msg.answers.push({
        name: lookup.finalOwner, type: 65, rrClass: 1, ttl: ech.ttlSec,
        data: { kind: 'https', svcPriority: 1, targetName: [], params }
      });
      msg.authorities = [];
      modified = true;
    }
  }

  if (!modified) return upstreamBytes;

  msg.flags &= ~0x0020;
  msg.answers = msg.answers.filter(rr => !DNSSEC_RRS.has(rr.type));
  msg.authorities = msg.authorities.filter(rr => !DNSSEC_RRS.has(rr.type));
  msg.additionals = msg.additionals.filter(rr => !DNSSEC_RRS.has(rr.type));

  try { return reapplyEdnsPaddingIfNeeded(msg, hadPadding); } catch { return upstreamBytes; }
}

// =========================================================================
// EDGE GATEWAY ENTRYPOINT
// =========================================================================

export default {
  async fetch(request, env) {
    let isAuthenticated = false;

    try {
      const url = new URL(request.url);

      // --- GATE 0: Fail-Closed Transport & Secret Guard ---
      if (url.protocol !== 'https:') return stealthNotFound();
      const cfProps = /** @type {any} */ (request).cf;
      if (cfProps) {
        const tlsVersion = cfProps.tlsVersion;
        const tlsAllowed = STRICT_TLS13_ONLY ? tlsVersion === 'TLSv1.3' : (tlsVersion === 'TLSv1.3' || tlsVersion === 'TLSv1.2');
        if (!tlsAllowed) return stealthNotFound();
      }

      const primarySecret = env?.AUTH_TOKEN;
      if (typeof primarySecret !== 'string' || primarySecret.length < MIN_TOKEN_LENGTH) return stealthNotFound();

      const nextSecretRaw = env?.AUTH_TOKEN_NEXT;
      const nextSecret = typeof nextSecretRaw === 'string' && nextSecretRaw.length >= MIN_TOKEN_LENGTH ? nextSecretRaw : null;

      // --- GATE 1 & 2: Constant-Time Auth (Path &/or Header) + Geo-Fence ---
      const pathMatch = PATH_WITH_TOKEN_REGEX.exec(url.pathname);
      const pathToken = pathMatch ? pathMatch[1] : null;
      const isBareDohPath = url.pathname === '/dns-query';
      const headerToken = extractAuthHeaderToken(request.headers.get('authorization'));

      let authPassed = false;
      if (pathToken !== null && headerToken !== null) {
        const [pOk, hOk] = await Promise.all([
          constantTimeVerifyAny(pathToken, primarySecret, nextSecret),
          constantTimeVerifyAny(headerToken, primarySecret, nextSecret)
        ]);
        authPassed = pOk && hOk;
      } else if (pathToken !== null) {
        authPassed = await constantTimeVerifyAny(pathToken, primarySecret, nextSecret);
      } else if (isBareDohPath && headerToken !== null) {
        authPassed = await constantTimeVerifyAny(headerToken, primarySecret, nextSecret);
      } else {
        await constantTimeVerifyAny(null, primarySecret, nextSecret);
      }

      const clientCountry = String(cfProps?.country || '').toUpperCase();
      const allowedCountriesRaw = env?.ALLOWED_COUNTRIES;
      let countryAllowed = true;
      if (typeof allowedCountriesRaw === 'string' && allowedCountriesRaw.trim().length > 0) {
        const countryList = allowedCountriesRaw.split(',').map(c => c.trim().toUpperCase()).filter(Boolean);
        if (countryList.length > 0 && (!clientCountry || !countryList.includes(clientCountry))) countryAllowed = false;
      }

      if (!authPassed || !countryAllowed) return stealthNotFound();
      isAuthenticated = true;

      // --- GATE 3: Strict RFC 8484 & DNS Wire Validation ---
      if (STRICT_POST_ONLY && request.method !== 'POST') return secureResponse('Method Not Allowed', { status: 405 });
      if (request.method !== 'GET' && request.method !== 'POST') return secureResponse('Method Not Allowed', { status: 405 });

      /** @type {Uint8Array | null} */
      let rawQueryBytes = null;
      if (request.method === 'GET') {
        const dnsParams = url.searchParams.getAll('dns');
        if (dnsParams.length !== 1 || !BASE64URL_DNS_REGEX.test(dnsParams[0])) return secureResponse('Bad Request', { status: 400 });
        rawQueryBytes = decodeBase64Url(dnsParams[0]);
        if (!rawQueryBytes) return secureResponse('Bad Request', { status: 400 });
      } else {
        const contentType = (request.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
        if (contentType !== 'application/dns-message') return secureResponse('Unsupported Media Type', { status: 415 });

        const clHeader = request.headers.get('content-length');
        if (clHeader !== null) {
          const cl = Number(clHeader.trim());
          if (clHeader.trim() === '' || !Number.isInteger(cl) || cl < 0 || cl < MIN_DNS_BYTES) return secureResponse('Bad Request', { status: 400 });
          if (cl > MAX_DNS_BYTES) return secureResponse('Payload Too Large', { status: 413 });
        }

        const readRes = await readBoundedBytes(request.body, MIN_DNS_BYTES, MAX_DNS_BYTES);
        if (!readRes.ok || !readRes.bytes) return secureResponse(readRes.status === 413 ? 'Payload Too Large' : 'Bad Request', { status: readRes.status });
        rawQueryBytes = readRes.bytes;
      }

      const queryMeta = validateInboundDnsQuery(rawQueryBytes);
      if (!queryMeta) return secureResponse('Bad Request', { status: 400 });

      // --- FORWARD: Normalized POST + Parallel ECH Warmup ---
      const deadlineMs = Date.now() + TOTAL_BUDGET_MS;
      const echPromise = (queryMeta.qtype === 65 && queryMeta.qclass === 1) ? getLiveCloudflareEch(deadlineMs).catch(() => null) : null;
      const primaryTimeout = Math.min(PRIMARY_TIMEOUT_MS, Math.max(400, deadlineMs - Date.now()));

      const upstreamResponse = await fetch(UPSTREAM_DOH, {
        method: 'POST',
        redirect: 'manual',
        headers: { 'Accept': 'application/dns-message', 'Content-Type': 'application/dns-message' },
        body: rawQueryBytes,
        signal: AbortSignal.timeout(primaryTimeout)
      });

      if (!upstreamResponse.ok) {
        await upstreamResponse.body?.cancel().catch(() => {});
        return secureResponse('Upstream Error', {
          status: upstreamResponse.status >= 400 && upstreamResponse.status < 500 ? 400 : 502
        });
      }

      const respRead = await readBoundedBytes(upstreamResponse.body, MIN_DNS_BYTES, MAX_DNS_RESPONSE_BYTES);
      if (!respRead.ok || !respRead.bytes) return secureResponse('Bad Gateway', { status: 502 });

      const finalBytes = await maybeInjectCloudflareEch(respRead.bytes, queryMeta, echPromise, deadlineMs);

      return secureResponse(finalBytes, { status: 200, headers: { 'Content-Type': 'application/dns-message' } });
    } catch (err) {
      if (!isAuthenticated) return stealthNotFound();
      const isTimeout = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      return secureResponse(isTimeout ? 'Gateway Timeout' : 'Bad Gateway', { status: isTimeout ? 504 : 502 });
    }
  }
};
