/**
 * LILITH's Paranoid-Grade Zero-Trust DoH & RFC 9460 ECH-Forcing Fortress
 * Architecture: ControlD (OS) -> WARP VPN (L3) -> Firefox DoH Tier-2 (Browser ECH)
 *
 * REQUIRED CLOUDFLARE DASHBOARD CONFIG:
 * 1) Workers -> Settings -> Variables and Secrets -> Add "Secret" (Encrypted):
 *    - AUTH_TOKEN        : High-entropy secret (min. 32 chars; recommended 64 hex chars / 256-bit)
 *    - ALLOWED_COUNTRIES : Optional comma-separated ISO codes (e.g. "ID,SG") — leave unset if WARP hops regions
 *    (NOTE: Do NOT enable IP whitelist when routing Firefox through WARP VPN; WARP egress IPs are dynamic)
 * 2) Workers -> Settings -> Observability -> Disable Workers Logs (prevents URL path/token logging)
 */

const MIN_TOKEN_LENGTH = 32;
const MIN_DNS_BYTES = 12;
const MAX_DNS_BYTES = 4096;
const UPSTREAM_TIMEOUT_MS = 4000;

// Set to true ONLY after confirming Firefox about:config `network.trr.useGET` = false
const STRICT_POST_ONLY = false;

// Separate regular DNS resolution (e.g. Mullvad zero-log) or use Cloudflare 1.1.1.1 for lowest latency
const UPSTREAM_DOH = 'https://dns.mullvad.net/dns-query';
const ECH_SOURCE_DOH = 'https://1.1.1.1/dns-query';

const ECH_CACHE_TTL_MS = 300 * 1000;      // 5 minutes fresh cache (matches cloudflare-ech.com TTL)
const ECH_STALE_MAX_MS = 3600 * 1000;     // 1 hour emergency stale fallback
const FORCED_ECH_TTL_SEC = 300;

const BASE64URL_DNS_REGEX = /^[A-Za-z0-9_-]{16,5464}$/;

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains; preload',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'; base-uri 'none';",
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Cross-Origin-Opener-Policy': 'same-origin'
};

// Official Cloudflare IPv4 & IPv6 Proxy Ranges + 1.1.1.1/1.0.0.1
const CF_V4_NETS = [
  '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
  '104.16.0.0/13',   '104.24.0.0/14',   '108.162.192.0/18',
  '131.0.72.0/22',   '141.101.64.0/18', '162.158.0.0/15',
  '172.64.0.0/13',   '173.245.48.0/20', '188.114.96.0/20',
  '190.93.240.0/20', '197.234.240.0/22','198.41.128.0/17',
  '1.1.1.1/32',      '1.0.0.1/32'
].map(cidr => {
  const [ip, pStr] = cidr.split('/');
  const p = Number(pStr);
  const b = ip.split('.').map(Number);
  const addr = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
  const mask = p === 0 ? 0 : ((0xFFFFFFFF << (32 - p)) >>> 0);
  return { net: (addr & mask) >>> 0, mask };
});

const CF_V6_NETS = [
  { prefix: [0x24, 0x00, 0xcb, 0x00], bits: 32 }, // 2400:cb00::/32
  { prefix: [0x26, 0x06, 0x47, 0x00], bits: 32 }, // 2606:4700::/32
  { prefix: [0x28, 0x03, 0xf8, 0x00], bits: 32 }, // 2803:f800::/32
  { prefix: [0x24, 0x05, 0xb5, 0x00], bits: 32 }, // 2405:b500::/32
  { prefix: [0x24, 0x05, 0x81, 0x00], bits: 32 }, // 2405:8100::/32
  { prefix: [0x2a, 0x06, 0x98, 0xc0], bits: 29 }, // 2a06:98c0::/29
  { prefix: [0x2c, 0x0f, 0xf2, 0x48], bits: 32 }, // 2c0f:f248::/32
  { prefix: [0x26,0x06,0x47,0x00,0x47,0x00,0,0,0,0,0,0,0,0,0x11,0x11], bits: 128 },
  { prefix: [0x26,0x06,0x47,0x00,0x47,0x00,0,0,0,0,0,0,0,0,0x10,0x01], bits: 128 }
];

// Isolate-scoped ephemeral ECH config cache
let cachedEchBytes = null;
let cachedEchTimestamp = 0;

function isCloudflareIPv4(bytes) {
  if (!bytes || bytes.length !== 4) return false;
  const val = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
  for (const { net, mask } of CF_V4_NETS) {
    if (((val & mask) >>> 0) === net) return true;
  }
  return false;
}

function isCloudflareIPv6(bytes) {
  if (!bytes || bytes.length !== 16) return false;
  for (const { prefix, bits } of CF_V6_NETS) {
    const fullBytes = bits >> 3;
    const remBits = bits & 7;
    let match = true;
    for (let i = 0; i < fullBytes; i++) {
      if (bytes[i] !== prefix[i]) {
        match = false;
        break;
      }
    }
    if (match && remBits > 0) {
      const mask = (0xFF << (8 - remBits)) & 0xFF;
      if ((bytes[fullBytes] & mask) !== (prefix[fullBytes] & mask)) {
        match = false;
      }
    }
    if (match) return true;
  }
  return false;
}

function secureResponse(body, init = {}) {
  const headers = new Headers(init.headers || {});
  if (!headers.has('Content-Type')) {
    headers.set('Content-Type', 'text/plain; charset=utf-8');
  }
  headers.set('Cache-Control', 'private, no-store');
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    headers.set(key, value);
  }
  return new Response(body, { ...init, headers });
}

function stealthNotFound() {
  return secureResponse('Not Found', { status: 404 });
}

async function constantTimeVerify(candidate, target) {
  const encoder = new TextEncoder();
  const safeCandidate = typeof candidate === 'string' && candidate.length > 0
    ? candidate
    : '00000000000000000000000000000000';
  const [hashCandidate, hashTarget] = await Promise.all([
    crypto.subtle.digest('SHA-512', encoder.encode(safeCandidate)),
    crypto.subtle.digest('SHA-512', encoder.encode(target))
  ]);
  const equal = crypto.subtle.timingSafeEqual(hashCandidate, hashTarget);
  return Boolean(candidate && candidate.length > 0 && equal);
}

function decodeBase64Url(b64u) {
  const b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
  if (b64.length % 4 === 1) return null;
  const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
  const bin = atob(b64 + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// =========================================================================
// STRICT DNS WIRE-FORMAT PARSER & RFC 9460 SERIALIZER
// =========================================================================

function encodeDomainLabels(labels) {
  const parts = [];
  for (const label of labels) {
    parts.push(label.length, ...label);
  }
  parts.push(0);
  return new Uint8Array(parts);
}

function asciiLabels(domain) {
  const enc = new TextEncoder();
  return domain.split('.').filter(Boolean).map(s => enc.encode(s));
}

function labelsEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i].length !== b[i].length) return false;
    for (let j = 0; j < a[i].length; j++) {
      // ASCII case-insensitive comparison
      const ca = a[i][j] >= 65 && a[i][j] <= 90 ? a[i][j] + 32 : a[i][j];
      const cb = b[i][j] >= 65 && b[i][j] <= 90 ? b[i][j] + 32 : b[i][j];
      if (ca !== cb) return false;
    }
  }
  return true;
}

function readDnsName(buf, startOffset) {
  let pos = startOffset;
  let jumped = false;
  let nextOffset = -1;
  let jumps = 0;
  let totalLen = 0;
  const labels = [];

  while (true) {
    if (pos >= buf.length) throw new Error('DNS name OOB');
    const len = buf[pos];
    if (len === 0) {
      if (!jumped) nextOffset = pos + 1;
      break;
    }
    if ((len & 0xC0) === 0xC0) {
      if (pos + 1 >= buf.length) throw new Error('DNS ptr OOB');
      if (!jumped) nextOffset = pos + 2;
      const ptr = ((len & 0x3F) << 8) | buf[pos + 1];
      if (ptr >= buf.length) throw new Error('DNS bad ptr');
      if (++jumps > 16) throw new Error('DNS ptr loop');
      pos = ptr;
      jumped = true;
      continue;
    }
    if ((len & 0xC0) !== 0) throw new Error('DNS reserved label');
    pos += 1;
    if (pos + len > buf.length) throw new Error('DNS label OOB');
    totalLen += len + 1;
    if (totalLen > 255) throw new Error('DNS name > 255');
    labels.push(buf.slice(pos, pos + len));
    pos += len;
  }
  return { labels, nextOffset };
}

function validateInboundDnsQuery(buf) {
  if (buf.byteLength < MIN_DNS_BYTES || buf.byteLength > MAX_DNS_BYTES) return null;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const flags = view.getUint16(2, false);
  const qr = (flags >> 15) & 1;
  const opcode = (flags >> 11) & 0xF;
  const qdcount = view.getUint16(4, false);

  // Strict RFC 8484: Must be Standard Query (QR=0, OPCODE=0) with exactly 1 Question
  if (qr !== 0 || opcode !== 0 || qdcount !== 1) return null;

  try {
    const qname = readDnsName(buf, 12);
    if (qname.nextOffset + 4 > buf.byteLength) return null;
    const qtype = view.getUint16(qname.nextOffset, false);
    const qclass = view.getUint16(qname.nextOffset + 2, false);
    return { labels: qname.labels, qtype, qclass };
  } catch {
    return null;
  }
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

    const rdataStart = pos;
    const rdataEnd = pos + rdlength;
    if (rdataEnd > buf.length) throw new Error('RR RDATA OOB');

    let parsedData;
    if (type === 2 || type === 5 || type === 12) {
      const target = readDnsName(buf, rdataStart);
      if (target.nextOffset > rdataEnd) throw new Error('Domain RDATA OOB');
      parsedData = { kind: 'name', target: target.labels };
    } else if (type === 6) {
      const mname = readDnsName(buf, rdataStart);
      const rname = readDnsName(buf, mname.nextOffset);
      if (rname.nextOffset + 20 !== rdataEnd) throw new Error('SOA RDATA OOB');
      parsedData = {
        kind: 'soa',
        mname: mname.labels,
        rname: rname.labels,
        tail: buf.slice(rname.nextOffset, rdataEnd)
      };
    } else if (type === 15) {
      if (rdlength < 3) throw new Error('MX RDATA OOB');
      const pref = buf.slice(rdataStart, rdataStart + 2);
      const exch = readDnsName(buf, rdataStart + 2);
      if (exch.nextOffset > rdataEnd) throw new Error('MX exch OOB');
      parsedData = { kind: 'mx', pref, exchange: exch.labels };
    } else if (type === 65) {
      if (rdlength < 3) throw new Error('HTTPS RDATA OOB');
      const svcPriority = view.getUint16(rdataStart, false);
      const targetName = readDnsName(buf, rdataStart + 2);
      if (targetName.nextOffset > rdataEnd) throw new Error('HTTPS target OOB');

      if (svcPriority === 0) {
        parsedData = {
          kind: 'https-alias',
          svcPriority,
          targetName: targetName.labels,
          rawTail: buf.slice(targetName.nextOffset, rdataEnd)
        };
      } else {
        const params = [];
        let p = targetName.nextOffset;
        while (p < rdataEnd) {
          if (p + 4 > rdataEnd) throw new Error('SvcParam header OOB');
          const key = view.getUint16(p, false);
          const len = view.getUint16(p + 2, false);
          p += 4;
          if (p + len > rdataEnd) throw new Error('SvcParam val OOB');
          params.push({ key, value: buf.slice(p, p + len) });
          p += len;
        }
        parsedData = {
          kind: 'https',
          svcPriority,
          targetName: targetName.labels,
          params
        };
      }
    } else {
      parsedData = { kind: 'raw', raw: buf.slice(rdataStart, rdataEnd) };
    }

    records.push({ name: nameRes.labels, type, rrClass, ttl, data: parsedData });
    pos = rdataEnd;
  }
  return { records, nextOffset: pos };
}

function parseDnsMessage(buf) {
  if (buf.length < 12) throw new Error('DNS too short');
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const id = view.getUint16(0, false);
  const flags = view.getUint16(2, false);
  const qdcount = view.getUint16(4, false);
  const ancount = view.getUint16(6, false);
  const nscount = view.getUint16(8, false);
  const arcount = view.getUint16(10, false);

  let pos = 12;
  const questions = [];
  for (let i = 0; i < qdcount; i++) {
    const qn = readDnsName(buf, pos);
    pos = qn.nextOffset;
    if (pos + 4 > buf.length) throw new Error('Question OOB');
    questions.push({
      labels: qn.labels,
      qtype: view.getUint16(pos, false),
      qclass: view.getUint16(pos + 2, false)
    });
    pos += 4;
  }

  const ans = parseDnsRecordList(buf, view, pos, ancount);
  const auth = parseDnsRecordList(buf, view, ans.nextOffset, nscount);
  const add = parseDnsRecordList(buf, view, auth.nextOffset, arcount);

  return {
    id,
    flags,
    questions,
    answers: ans.records,
    authorities: auth.records,
    additionals: add.records
  };
}

function encodeRData(data) {
  if (data.kind === 'raw') return data.raw;
  if (data.kind === 'name') return encodeDomainLabels(data.target);
  if (data.kind === 'soa') {
    const m = encodeDomainLabels(data.mname);
    const r = encodeDomainLabels(data.rname);
    const out = new Uint8Array(m.length + r.length + data.tail.length);
    out.set(m, 0);
    out.set(r, m.length);
    out.set(data.tail, m.length + r.length);
    return out;
  }
  if (data.kind === 'mx') {
    const ex = encodeDomainLabels(data.exchange);
    const out = new Uint8Array(2 + ex.length);
    out.set(data.pref, 0);
    out.set(ex, 2);
    return out;
  }
  if (data.kind === 'https-alias') {
    const t = encodeDomainLabels(data.targetName);
    const out = new Uint8Array(2 + t.length + data.rawTail.length);
    new DataView(out.buffer).setUint16(0, 0, false);
    out.set(t, 2);
    out.set(data.rawTail, 2 + t.length);
    return out;
  }
  if (data.kind === 'https') {
    const t = encodeDomainLabels(data.targetName);
    // RFC 9460 mandatory invariant: SvcParamKeys MUST be unique and strictly ascending
    const map = new Map();
    for (const p of data.params) map.set(p.key, p.value);
    const sorted = Array.from(map.entries()).sort((a, b) => a[0] - b[0]);

    let paramsLen = 0;
    for (const [, v] of sorted) paramsLen += 4 + v.length;

    const out = new Uint8Array(2 + t.length + paramsLen);
    const dv = new DataView(out.buffer);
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
  const hdr = new Uint8Array(12);
  const hdv = new DataView(hdr.buffer);
  hdv.setUint16(0, msg.id, false);
  hdv.setUint16(2, msg.flags, false);
  hdv.setUint16(4, msg.questions.length, false);
  hdv.setUint16(6, msg.answers.length, false);
  hdv.setUint16(8, msg.authorities.length, false);
  hdv.setUint16(10, msg.additionals.length, false);
  chunks.push(hdr);

  for (const q of msg.questions) {
    chunks.push(encodeDomainLabels(q.labels));
    const qt = new Uint8Array(4);
    const qv = new DataView(qt.buffer);
    qv.setUint16(0, q.qtype, false);
    qv.setUint16(2, q.qclass, false);
    chunks.push(qt);
  }

  for (const list of [msg.answers, msg.authorities, msg.additionals]) {
    for (const rr of list) {
      chunks.push(encodeDomainLabels(rr.name));
      const rdata = encodeRData(rr.data);
      const meta = new Uint8Array(10);
      const mv = new DataView(meta.buffer);
      mv.setUint16(0, rr.type, false);
      mv.setUint16(2, rr.rrClass, false);
      mv.setUint32(4, rr.ttl, false);
      mv.setUint16(8, rdata.length, false);
      chunks.push(meta, rdata);
    }
  }

  let total = 0;
  for (const c of chunks) total += c.length;
  const result = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    result.set(c, pos);
    pos += c.length;
  }
  return result;
}

function buildDnsQueryPacket(labels, qtype) {
  return serializeDnsMessage({
    id: 0,
    flags: 0x0100, // Standard recursive query (RD=1)
    questions: [{ labels, qtype, qclass: 1 }],
    answers: [],
    authorities: [],
    additionals: []
  });
}

// =========================================================================
// DYNAMIC CLOUDFLARE ECH & IP VERIFICATION ENGINE
// =========================================================================

async function queryDohRaw(endpoint, queryBytes) {
  const resp = await fetch(endpoint, {
    method: 'POST',
    headers: {
      'Accept': 'application/dns-message',
      'Content-Type': 'application/dns-message'
    },
    body: queryBytes,
    signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS)
  });
  if (!resp.ok) throw new Error('Upstream non-200');
  return new Uint8Array(await resp.arrayBuffer());
}

async function getLiveCloudflareEch() {
  const now = Date.now();
  if (cachedEchBytes && now - cachedEchTimestamp < ECH_CACHE_TTL_MS) {
    return cachedEchBytes;
  }

  try {
    const qBytes = buildDnsQueryPacket(asciiLabels('cloudflare-ech.com'), 65);
    const rBytes = await queryDohRaw(ECH_SOURCE_DOH, qBytes);
    const parsed = parseDnsMessage(rBytes);

    for (const rr of parsed.answers) {
      if (rr.type === 65 && rr.data.kind === 'https' && rr.data.svcPriority > 0) {
        const echParam = rr.data.params.find(p => p.key === 5);
        if (echParam && echParam.value.length > 4) {
          cachedEchBytes = echParam.value;
          cachedEchTimestamp = now;
          return cachedEchBytes;
        }
      }
    }
  } catch {
    // Fall back to bounded stale cache on transient network blip
  }

  if (cachedEchBytes && now - cachedEchTimestamp < ECH_STALE_MAX_MS) {
    return cachedEchBytes;
  }
  return null;
}

function hintsContainCloudflareIp(params) {
  for (const p of params) {
    if (p.key === 4 && p.value.length >= 4) {
      for (let i = 0; i + 4 <= p.value.length; i += 4) {
        if (isCloudflareIPv4(p.value.slice(i, i + 4))) return true;
      }
    } else if (p.key === 6 && p.value.length >= 16) {
      for (let i = 0; i + 16 <= p.value.length; i += 16) {
        if (isCloudflareIPv6(p.value.slice(i, i + 16))) return true;
      }
    }
  }
  return false;
}

async function lookupCloudflareIps(qLabels) {
  const [resV4, resV6] = await Promise.allSettled([
    queryDohRaw(UPSTREAM_DOH, buildDnsQueryPacket(qLabels, 1)),
    queryDohRaw(UPSTREAM_DOH, buildDnsQueryPacket(qLabels, 28))
  ]);

  let isCf = false;
  const v4Addrs = [];
  const v6Addrs = [];
  const cnameRecords = [];

  if (resV4.status === 'fulfilled') {
    try {
      const m = parseDnsMessage(resV4.value);
      for (const rr of m.answers) {
        if (rr.type === 5 && rr.data.kind === 'name') {
          cnameRecords.push({ ...rr, ttl: Math.min(rr.ttl, FORCED_ECH_TTL_SEC) });
        } else if (rr.type === 1 && rr.data.kind === 'raw' && rr.data.raw.length === 4) {
          v4Addrs.push(rr.data.raw);
          if (isCloudflareIPv4(rr.data.raw)) isCf = true;
        }
      }
    } catch {}
  }

  if (resV6.status === 'fulfilled') {
    try {
      const m = parseDnsMessage(resV6.value);
      for (const rr of m.answers) {
        if (rr.type === 5 && rr.data.kind === 'name' && cnameRecords.length === 0) {
          cnameRecords.push({ ...rr, ttl: Math.min(rr.ttl, FORCED_ECH_TTL_SEC) });
        } else if (rr.type === 28 && rr.data.kind === 'raw' && rr.data.raw.length === 16) {
          v6Addrs.push(rr.data.raw);
          if (isCloudflareIPv6(rr.data.raw)) isCf = true;
        }
      }
    } catch {}
  }

  return { isCf, v4Addrs, v6Addrs, cnameRecords };
}

function resolveCanonicalOwner(startLabels, answers) {
  let current = startLabels;
  let hops = 0;
  while (hops++ < 8) {
    const next = answers.find(
      rr => rr.type === 5 && rr.data.kind === 'name' && labelsEqual(rr.name, current)
    );
    if (!next) break;
    current = next.data.target;
  }
  return current;
}

async function maybeInjectCloudflareEch(upstreamBytes, queryMeta) {
  if (!queryMeta || queryMeta.qtype !== 65 || queryMeta.qclass !== 1) {
    return upstreamBytes;
  }

  let msg;
  try {
    msg = parseDnsMessage(upstreamBytes);
  } catch {
    return upstreamBytes;
  }

  const rcode = msg.flags & 0x0F;
  if (rcode !== 0 || msg.questions.length !== 1) {
    return upstreamBytes;
  }

  const echBytes = await getLiveCloudflareEch();
  if (!echBytes) return upstreamBytes;

  let modified = false;
  let hasServiceHttps = false;
  let cfLookupCache = null;

  for (const rr of msg.answers) {
    if (rr.type === 65 && rr.data.kind === 'https' && rr.data.svcPriority > 0) {
      hasServiceHttps = true;
      const alreadyHasEch = rr.data.params.some(p => p.key === 5);
      if (alreadyHasEch) continue;

      let belongsToCf = hintsContainCloudflareIp(rr.data.params);
      if (!belongsToCf) {
        cfLookupCache = cfLookupCache || (await lookupCloudflareIps(queryMeta.labels));
        belongsToCf = cfLookupCache.isCf;
      }

      if (belongsToCf) {
        rr.data.params.push({ key: 5, value: echBytes });
        rr.ttl = Math.min(rr.ttl || FORCED_ECH_TTL_SEC, FORCED_ECH_TTL_SEC);
        modified = true;
      }
    }
  }

  // Handle Cloudflare domains that return NODATA or only CNAME for Type 65 HTTPS queries
  if (!hasServiceHttps) {
    const hasAliasHttps = msg.answers.some(rr => rr.type === 65 && rr.data.kind === 'https-alias');
    if (!hasAliasHttps) {
      cfLookupCache = cfLookupCache || (await lookupCloudflareIps(queryMeta.labels));
      if (cfLookupCache.isCf) {
        let ownerLabels = resolveCanonicalOwner(queryMeta.labels, msg.answers);
        const hadCnameInHttps = msg.answers.some(rr => rr.type === 5);
        if (!hadCnameInHttps && cfLookupCache.cnameRecords.length > 0) {
          for (const c of cfLookupCache.cnameRecords) msg.answers.push(c);
          ownerLabels = resolveCanonicalOwner(queryMeta.labels, cfLookupCache.cnameRecords);
        }

        const params = [
          // ALPN "h2" (safe universal baseline for proxied Cloudflare zones)
          { key: 1, value: new Uint8Array([0x02, 0x68, 0x32]) },
          { key: 5, value: echBytes }
        ];

        if (cfLookupCache.v4Addrs.length > 0) {
          const buf4 = new Uint8Array(cfLookupCache.v4Addrs.length * 4);
          cfLookupCache.v4Addrs.forEach((ip, idx) => buf4.set(ip, idx * 4));
          params.push({ key: 4, value: buf4 });
        }
        if (cfLookupCache.v6Addrs.length > 0) {
          const buf6 = new Uint8Array(cfLookupCache.v6Addrs.length * 16);
          cfLookupCache.v6Addrs.forEach((ip, idx) => buf6.set(ip, idx * 16));
          params.push({ key: 6, value: buf6 });
        }

        msg.answers.push({
          name: ownerLabels,
          type: 65,
          rrClass: 1,
          ttl: FORCED_ECH_TTL_SEC,
          data: {
            kind: 'https',
            svcPriority: 1,
            targetName: [], // "." (root target -> use owner name)
            params
          }
        });
        msg.authorities = []; // Clear NODATA SOA authority section
        modified = true;
      }
    }
  }

  if (!modified) return upstreamBytes;

  // Strip AD bit (0x0020) and stale DNSSEC signatures after modifying answer bytes
  msg.flags &= ~0x0020;
  const isDnssecType = t => t === 46 || t === 47 || t === 50;
  msg.answers = msg.answers.filter(rr => !isDnssecType(rr.type));
  msg.authorities = msg.authorities.filter(rr => !isDnssecType(rr.type));
  msg.additionals = msg.additionals.filter(rr => !isDnssecType(rr.type));

  return serializeDnsMessage(msg);
}

// =========================================================================
// EDGE GATEWAY ENTRYPOINT
// =========================================================================

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);

      // --- GATE 0: Fail-Closed Transport & Configuration Guard ---
      if (url.protocol !== 'https:') return stealthNotFound();

      const tlsVersion = request.cf?.tlsVersion;
      if (tlsVersion && tlsVersion !== 'TLSv1.3' && tlsVersion !== 'TLSv1.2') {
        return stealthNotFound();
      }

      const secretToken = env?.AUTH_TOKEN;
      if (typeof secretToken !== 'string' || secretToken.length < MIN_TOKEN_LENGTH) {
        return stealthNotFound();
      }

      // --- GATE 1: Optional Geo-Fencing ---
      const clientCountry = (request.cf?.country || '').toUpperCase();
      const allowedCountriesRaw = env?.ALLOWED_COUNTRIES;
      if (typeof allowedCountriesRaw === 'string' && allowedCountriesRaw.trim().length > 0) {
        const countryList = allowedCountriesRaw.split(',').map(c => c.trim().toUpperCase()).filter(Boolean);
        if (countryList.length > 0 && (!clientCountry || !countryList.includes(clientCountry))) {
          return stealthNotFound();
        }
      }

      // --- GATE 2: Tier-2 Path Authentication Only (Constant-Time SHA-512) ---
      const pathSegments = url.pathname.split('/').filter(Boolean);
      const candidateToken = pathSegments.length === 2 && pathSegments[1] === 'dns-query'
        ? pathSegments[0]
        : null;

      if (!(await constantTimeVerify(candidateToken, secretToken))) {
        return stealthNotFound();
      }

      // --- GATE 3: Strict RFC 8484 & DNS Wire Validation ---
      if (STRICT_POST_ONLY && request.method !== 'POST') {
        return secureResponse('Method Not Allowed', { status: 405 });
      }
      if (request.method !== 'GET' && request.method !== 'POST') {
        return secureResponse('Method Not Allowed', { status: 405 });
      }

      let rawQueryBytes;
      let upstreamUrl = UPSTREAM_DOH;
      let upstreamMethod = request.method;

      if (request.method === 'GET') {
        const dnsParams = url.searchParams.getAll('dns');
        if (dnsParams.length !== 1 || !BASE64URL_DNS_REGEX.test(dnsParams[0])) {
          return secureResponse('Bad Request', { status: 400 });
        }
        rawQueryBytes = decodeBase64Url(dnsParams[0]);
        if (!rawQueryBytes) return secureResponse('Bad Request', { status: 400 });
        upstreamUrl = `${UPSTREAM_DOH}?dns=${dnsParams[0]}`;
      } else {
        const contentType = (request.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
        if (contentType !== 'application/dns-message') {
          return secureResponse('Unsupported Media Type', { status: 415 });
        }

        const clHeader = request.headers.get('content-length');
        if (clHeader !== null) {
          const cl = Number(clHeader);
          if (!Number.isInteger(cl) || cl < MIN_DNS_BYTES || cl > MAX_DNS_BYTES) {
            return secureResponse('Payload Too Large', { status: 413 });
          }
        }

        rawQueryBytes = new Uint8Array(await request.arrayBuffer());
      }

      const queryMeta = validateInboundDnsQuery(rawQueryBytes);
      if (!queryMeta) {
        return secureResponse('Bad Request', { status: 400 });
      }

      // --- FORWARD: Zero-Header-Leakage Upstream Query ---
      const upstreamResponse = await fetch(upstreamUrl, {
        method: upstreamMethod,
        headers: {
          'Accept': 'application/dns-message',
          ...(upstreamMethod === 'POST' ? { 'Content-Type': 'application/dns-message' } : {})
        },
        body: upstreamMethod === 'POST' ? rawQueryBytes : null,
        signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS)
      });

      if (!upstreamResponse.ok) {
        return secureResponse('Upstream Error', {
          status: upstreamResponse.status >= 400 && upstreamResponse.status < 500 ? 400 : 502
        });
      }

      const rawRespBytes = new Uint8Array(await upstreamResponse.arrayBuffer());
      const finalBytes = await maybeInjectCloudflareEch(rawRespBytes, queryMeta);

      return secureResponse(finalBytes, {
        status: 200,
        headers: {
          'Content-Type': 'application/dns-message'
        }
      });
    } catch {
      return stealthNotFound();
    }
  }
};