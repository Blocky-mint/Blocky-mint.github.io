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

const UPSTREAM_DOH = 'https://cloudflare-dns.com/dns-query';
const ECH_CACHE_MAX_TTL_SEC = 300;
const EDNS_PAD_BLOCK_BYTES = 468;

const BASE64URL_DNS_RE = /^[A-Za-z0-9_-]{16,5462}$/;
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

// Cloudflare Proxy ranges only (excludes 1.1.1.1 / 1.0.0.1 resolver anycast)
const isCfV4 = v4Matcher([
  '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '104.16.0.0/13',   '104.24.0.0/14',
  '108.162.192.0/18','131.0.72.0/22',   '141.101.64.0/18','162.158.0.0/15',  '172.64.0.0/13',
  '173.245.48.0/20', '188.114.96.0/20', '190.93.240.0/20','197.234.240.0/22','198.41.128.0/17'
]);
const isBadV4 = v4Matcher([
  '0.0.0.0/8',     '10.0.0.0/8',    '100.64.0.0/10',  '127.0.0.0/8',     '169.254.0.0/16',
  '172.16.0.0/12', '192.0.0.0/24',  '192.0.2.0/24',   '192.168.0.0/16',  '198.18.0.0/15',
  '198.51.100.0/24','203.0.113.0/24','224.0.0.0/4',   '240.0.0.0/4'
]);
const isCfV6 = v6Matcher([
  ['2400cb00', 32], ['26064700', 32], ['2803f800', 32], ['2405b500', 32],
  ['24058100', 32], ['2a0698c0', 29], ['2c0ff248', 32]
]);
const isBadV6 = v6Matcher([
  ['00000000000000000000000000000000', 128], ['00000000000000000000000000000001', 128],
  ['00000000000000000000ffff', 96], ['0100000000000000', 64], ['20010db8', 32],
  ['fc00', 7], ['fe80', 10], ['ff', 8]
]);
const isPublicV4 = b => Boolean(b && b.length === 4 && !isBadV4(b));
const isPublicV6 = b => Boolean(b && b.length === 16 && !isBadV6(b));

let cachedEch = null;
let cachedEchExp = 0;
let echInFlight = null;

const reply = (body, status = 200, type = 'text/plain; charset=utf-8') =>
  new Response(body, { status, headers: { ...HEADERS, 'Content-Type': type } });
const deny = () => reply('Not Found', 404);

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
  return bearer ? bearer[1].trim() : trimmed;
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
  } catch {
    return { ok: false, status: 400, bytes: null };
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
  if ((f & 0xf84f) !== 0 || qd !== 1 || an !== 0 || ns !== 0 || ar > 1) return null;
  try {
    const msg = parseDns(buf, true);
    if (ar === 1 && (!msg.additionals[0] || msg.additionals[0].type !== 41 || msg.additionals[0].name.length !== 0)) return null;
    const q = msg.questions[0];
    return { labels: q.labels, qtype: q.qtype, qclass: q.qclass };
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
  m.questions.length === 1 && (qtype === undefined || m.questions[0].qtype === qtype) &&
  labelsEqual(m.questions[0].labels, labels);

function isValidEchList(bytes) {
  if (!bytes || bytes.length < 8 || ((bytes[0] << 8) | bytes[1]) + 2 !== bytes.length) return false;
  let pos = 2, hasV13 = false;
  while (pos < bytes.length) {
    if (pos + 4 > bytes.length) return false;
    const ver = (bytes[pos] << 8) | bytes[pos + 1], len = (bytes[pos + 2] << 8) | bytes[pos + 3];
    pos += 4;
    if (len === 0 || pos + len > bytes.length) return false;
    if (ver === 0xfe0d) hasV13 = true;
    pos += len;
  }
  return pos === bytes.length && hasV13;
}

async function postDoh(queryBytes, timeoutMs) {
  const resp = await fetch(UPSTREAM_DOH, {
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
  return body.ok ? { ok: true, status: 200, bytes: body.bytes } : { ok: false, status: 502, bytes: null };
}

async function getLiveEch(deadline) {
  const now = Date.now();
  if (cachedEch && now < cachedEchExp) {
    return { bytes: cachedEch, ttlSec: Math.max(1, Math.floor((cachedEchExp - now) / 1000)) };
  }
  const rem = deadline - now;
  if (rem < 250) return null;

  if (!echInFlight) {
    const t = Math.min(HELPER_TIMEOUT_MS, rem);
    echInFlight = (async () => {
      const target = asciiLabels('cloudflare-ech.com');
      const up = await postDoh(buildQuery(target, 65), t);
      if (!up.ok) throw new Error('ECH upstream fail');
      const parsed = parseDns(up.bytes, true);
      if (!isValidAnswerMsg(parsed, target, 65)) throw new Error('Bad ECH hdr');
      for (const rr of parsed.answers) {
        if (rr.type === 65 && rr.data.kind === 'https' && rr.data.svcPriority > 0 && labelsEqual(rr.name, target)) {
          const ech = rr.data.params.find(p => p.key === 5);
          if (ech && isValidEchList(ech.value)) {
            const safeTtl = Math.max(10, Math.min(rr.ttl, ECH_CACHE_MAX_TTL_SEC));
            cachedEch = ech.value;
            cachedEchExp = Date.now() + safeTtl * 1000;
            return { bytes: cachedEch, ttlSec: safeTtl };
          }
        }
      }
      throw new Error('No ECHConfigList');
    })().finally(() => { echInFlight = null; });
  }
  try { return await echInFlight; } catch { return null; }
}

function evaluateHints(params) {
  let cf = 0, nonCf = 0, unsafe = false;
  for (const p of params) {
    if (p.key !== 4 && p.key !== 6) continue;
    const step = p.key === 4 ? 4 : 16;
    if (p.value.length === 0 || p.value.length % step !== 0) return { hasHints: true, allCf: false };
    for (let i = 0; i < p.value.length; i += step) {
      const ip = p.value.subarray(i, i + step);
      const ok = p.key === 4 ? isPublicV4(ip) : isPublicV6(ip);
      const isCf = p.key === 4 ? isCfV4(ip) : isCfV6(ip);
      if (!ok) unsafe = true;
      else if (isCf) cf++;
      else nonCf++;
    }
  }
  return { hasHints: cf > 0 || nonCf > 0 || unsafe, allCf: !unsafe && cf > 0 && nonCf === 0 };
}

function collectCnames(start, answers, maxTtl) {
  let cur = start;
  const chain = [], seen = new Set([labelsKey(cur)]);
  for (let hops = 0; hops < 8; hops++) {
    const next = answers.find(rr => rr.type === 5 && rr.data.kind === 'name' && labelsEqual(rr.name, cur));
    if (!next) break;
    const key = labelsKey(next.data.target);
    if (seen.has(key)) break;
    seen.add(key);
    chain.push({ ...next, ttl: Math.min(next.ttl, maxTtl) });
    cur = next.data.target;
  }
  return { owner: cur, chain };
}

function parseAddrResp(settled, target, rrType, expectedLen, maxTtl) {
  const addrs = [];
  let minTtl = Infinity;
  if (settled.status !== 'fulfilled' || !settled.value.ok) return { owner: null, chain: [], addrs, minTtl };
  try {
    const m = parseDns(settled.value.bytes, true);
    if (!isValidAnswerMsg(m, target)) return { owner: null, chain: [], addrs, minTtl };
    const { owner, chain } = collectCnames(target, m.answers, maxTtl);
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

async function lookupCfIps(target, deadline, maxTtl) {
  const empty = { allCf: false, v4: [], v6: [], cnames: [], owner: target, ttl: maxTtl };
  const rem = deadline - Date.now();
  if (rem < 250) return empty;
  const t = Math.min(HELPER_TIMEOUT_MS, rem);

  const [r4, r6] = await Promise.allSettled([
    postDoh(buildQuery(target, 1), t),
    postDoh(buildQuery(target, 28), t)
  ]);
  const v4 = parseAddrResp(r4, target, 1, 4, maxTtl);
  const v6 = parseAddrResp(r6, target, 28, 16, maxTtl);
  const has4 = v4.chain.length > 0 || v4.addrs.length > 0;
  const has6 = v6.chain.length > 0 || v6.addrs.length > 0;
  if (has4 && has6 && v4.owner && v6.owner && !labelsEqual(v4.owner, v6.owner)) return empty;

  let cf = 0, nonCf = 0, unsafe = false;
  for (const ip of v4.addrs) (!isPublicV4(ip) ? (unsafe = true) : isCfV4(ip) ? cf++ : nonCf++);
  for (const ip of v6.addrs) (!isPublicV6(ip) ? (unsafe = true) : isCfV6(ip) ? cf++ : nonCf++);
  const minAddrTtl = Math.min(v4.minTtl, v6.minTtl);

  return {
    allCf: !unsafe && cf > 0 && nonCf === 0,
    v4: v4.addrs,
    v6: v6.addrs,
    cnames: v4.chain.length > 0 ? v4.chain : v6.chain,
    owner: (has4 ? v4.owner : has6 ? v6.owner : null) || target,
    ttl: Number.isFinite(minAddrTtl) ? Math.min(maxTtl, minAddrTtl) : maxTtl
  };
}

// Preserve RFC 8467 468-byte block alignment if upstream originally padded the response.
function reapplyPadding(msg, hadPadding) {
  if (!hadPadding) return serializeDns(msg);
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

async function injectEch(upstreamBytes, qMeta, echPromise, deadline) {
  if (!qMeta || qMeta.qtype !== 65 || qMeta.qclass !== 1) return upstreamBytes;

  let msg;
  try { msg = parseDns(upstreamBytes, true); } catch { return upstreamBytes; }
  if (!isValidAnswerMsg(msg, qMeta.labels, 65)) return upstreamBytes;

  const ech = await (echPromise || getLiveEch(deadline));
  if (!ech) return upstreamBytes;

  const hadPadding = msg.additionals.some(rr => rr.type === 41 && rr.data.kind === 'opt' && rr.data.options.some(o => o.code === 12));
  let modified = false, hasServiceHttps = false;
  const memo = new Map();
  const lookup = async labels => {
    const k = labelsKey(labels);
    if (!memo.has(k)) memo.set(k, await lookupCfIps(labels, deadline, ech.ttlSec));
    return memo.get(k);
  };

  for (const rr of msg.answers) {
    if (rr.type === 65 && rr.data.kind === 'https' && rr.data.svcPriority > 0) {
      hasServiceHttps = true;
      if (rr.data.params.some(p => p.key === 5)) continue;
      const hints = evaluateHints(rr.data.params);
      // RFC 9460 §2.5.2: root TargetName (".") resolves relative to the RR's own owner name.
      const target = rr.data.targetName.length > 0 ? rr.data.targetName : rr.name;
      const isCf = hints.hasHints ? hints.allCf : (await lookup(target)).allCf;
      if (isCf) {
        rr.data.params.push({ key: 5, value: ech.bytes });
        rr.ttl = Math.min(rr.ttl, ech.ttlSec);
        modified = true;
      }
    }
  }

  if (!hasServiceHttps && !msg.answers.some(rr => rr.type === 65 && rr.data.kind === 'https-alias')) {
    const canonOwner = collectCnames(qMeta.labels, msg.answers, 0xffffffff).owner;
    const res = await lookup(canonOwner);
    if (res.allCf) {
      msg.answers.push(...res.cnames);
      const params = [{ key: 1, value: new Uint8Array([0x02, 0x68, 0x32]) }, { key: 5, value: ech.bytes }];
      if (res.v4.length > 0) params.push({ key: 4, value: concat(res.v4) });
      if (res.v6.length > 0) params.push({ key: 6, value: concat(res.v6) });
      msg.answers.push({ name: res.owner, type: 65, rrClass: 1, ttl: res.ttl, data: { kind: 'https', svcPriority: 1, targetName: [], params } });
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

  try { return reapplyPadding(msg, hadPadding); } catch { return upstreamBytes; }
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

      const primary = env?.AUTH_TOKEN;
      if (typeof primary !== 'string' || primary.length < MIN_TOKEN_LEN) return deny();
      const nextRaw = env?.AUTH_TOKEN_NEXT;
      const next = typeof nextRaw === 'string' && nextRaw.length >= MIN_TOKEN_LEN ? nextRaw : null;

      // Always execute verifyToken so missing headers or wrong paths match invalid-token timing.
      const headerToken = extractToken(request.headers.get('authorization'));
      const authOk = await verifyToken(url.pathname === '/dns-query' ? headerToken : null, primary, next);

      let countryOk = true;
      const allowedRaw = env?.ALLOWED_COUNTRIES;
      if (typeof allowedRaw === 'string' && allowedRaw.trim().length > 0) {
        const list = allowedRaw.split(',').map(c => c.trim().toUpperCase()).filter(Boolean);
        const country = String(cf?.country || '').toUpperCase();
        if (list.length > 0 && (!country || !list.includes(country))) countryOk = false;
      }

      if (!authOk || !countryOk) return deny();
      authed = true;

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
      const echPromise = (queryMeta.qtype === 65 && queryMeta.qclass === 1) ? getLiveEch(deadline).catch(() => null) : null;
      const up = await postDoh(rawQuery, Math.min(PRIMARY_TIMEOUT_MS, Math.max(400, deadline - Date.now())));
      if (!up.ok) return reply(up.status === 400 ? 'Upstream Error' : 'Bad Gateway', up.status);

      const finalBytes = await injectEch(up.bytes, queryMeta, echPromise, deadline);
      return reply(finalBytes, 200, 'application/dns-message');
    } catch (err) {
      if (!authed) return deny();
      const timeout = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
      return reply(timeout ? 'Gateway Timeout' : 'Bad Gateway', timeout ? 504 : 502);
    }
  }
};
