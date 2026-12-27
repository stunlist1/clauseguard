// ClauseGuard service layer: text audits, SSRF-protected URL audits, preview vs full reports, zero-PII scorecards.

import { analyze, negotiationEmail, htmlToText, DISCLAIMER, MAX_TEXT_CHARS, lawyerBenchmark } from "./engine.js";
import { incrementStat, site, stripePacks } from "./payments.js";

const MAX_FETCH_BYTES = 2_000_000;
const FETCH_TIMEOUT_MS = 9000;
const MAX_REDIRECTS = 4;

function kv(env) { return env.CLAUSEGUARD_KV; }

function randomId(len = 12) {
  const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < len; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

function cleanLabel(s, max = 80) {
  return String(s || "").replace(/[^\w .,:;()\/&+-]/g, "").trim().slice(0, max);
}

export function extractText(body) {
  if (typeof body === "string") body = { text: body };
  if (!body || typeof body !== "object") return { error: "Provide JSON { text } with the contract, MSA, NDA, SOW, or ToS text." };
  let text = body.text ?? body.contract ?? body.contract_text ?? body.content;
  if (text !== undefined && typeof text !== "string") {
    try { text = JSON.stringify(text); } catch { text = undefined; }
  }
  if (typeof text !== "string" || !text.trim()) return { error: "Provide non-empty { text } with the contract, MSA, NDA, SOW, or ToS text." };
  if (text.length > MAX_TEXT_CHARS) return { error: "text too large (max " + MAX_TEXT_CHARS + " characters)." };
  if (/<\s*(html|body|div|p|section)\b/i.test(text.slice(0, 5000))) text = htmlToText(text);
  if (text.replace(/\s+/g, " ").trim().length < 40) return { error: "Text is too short to analyze. Paste at least a few clauses (40+ characters)." };
  return { text };
}

// ---------------- SSRF protection ----------------

function ipv4ToInt(ip) {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}

function inCidr4(ipInt, base, bits) {
  const b = ipv4ToInt(base);
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (ipInt & mask) === (b & mask);
}

export function isPrivateIp(ip) {
  if (!ip) return true;
  let s = String(ip).toLowerCase().replace(/^\[|\]$/g, "");
  if (s.startsWith("::ffff:")) s = s.slice(7);
  if (/^\d+\.\d+\.\d+\.\d+$/.test(s)) {
    const n = ipv4ToInt(s);
    if (n === null) return true;
    const blocks = [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]];
    return blocks.some(([b, bits]) => inCidr4(n, b, bits));
  }
  if (s.includes(":")) {
    if (s === "::" || s === "::1") return true;
    if (/^f[cd]/.test(s)) return true; // unique local fc00::/7
    if (/^fe[89ab]/.test(s)) return true; // link local
    if (/^ff/.test(s)) return true;
    if (/^64:ff9b:/.test(s)) return true;
    if (/^2001:db8/.test(s)) return true;
    return false;
  }
  return true;
}

const BLOCKED_HOST_RE = /(^|\.)(localhost|local|internal|intranet|lan|home|corp|localdomain)$/i;
const BLOCKED_HOSTS = new Set(["metadata.google.internal", "metadata", "instance-data", "kubernetes", "kubernetes.default", "host.docker.internal"]);

async function dohResolve(host) {
  const out = [];
  for (const type of ["A", "AAAA"]) {
    try {
      const r = await fetch("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(host) + "&type=" + type, { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(4000) });
      if (!r.ok) continue;
      const d = await r.json();
      for (const a of d.Answer || []) if (a.type === 1 || a.type === 28) out.push(a.data);
    } catch {}
  }
  return out;
}

export async function validatePublicUrl(raw) {
  let u;
  try { u = new URL(String(raw || "").trim()); } catch { return { error: "Invalid URL." }; }
  if (!/^https?:$/.test(u.protocol)) return { error: "Only http:// and https:// URLs are supported." };
  if (u.username || u.password) return { error: "URLs with embedded credentials are not allowed." };
  if (u.port && !["80", "443", ""].includes(u.port)) return { error: "Only standard web ports (80/443) are allowed." };
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || BLOCKED_HOSTS.has(host) || BLOCKED_HOST_RE.test(host) || !host.includes(".") && !host.includes(":")) return { error: "That host is not allowed (private or internal host)." };
  const literal = host.replace(/^\[|\]$/g, "");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(literal) || literal.includes(":")) {
    if (isPrivateIp(literal)) return { error: "That host is not allowed (private, loopback, or metadata IP)." };
    return { url: u };
  }
  if (/^(0x[0-9a-f]+|\d+)$/i.test(literal)) return { error: "Numeric host encodings are not allowed." };
  const ips = await dohResolve(host);
  if (!ips.length) return { error: "Could not resolve host." };
  if (ips.some((ip) => isPrivateIp(ip))) return { error: "That host resolves to a private or reserved IP and is not allowed." };
  return { url: u };
}

async function readCapped(resp, cap) {
  const reader = resp.body?.getReader?.();
  if (!reader) {
    const t = await resp.text();
    return t.slice(0, cap);
  }
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.byteLength;
    if (total >= cap) { try { await reader.cancel(); } catch {} break; }
  }
  const buf = new Uint8Array(Math.min(total, cap));
  let off = 0;
  for (const c of chunks) {
    const take = Math.min(c.byteLength, buf.length - off);
    buf.set(c.subarray(0, take), off);
    off += take;
    if (off >= buf.length) break;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(buf);
}

export async function fetchPublicDocument(rawUrl) {
  let current = String(rawUrl || "").trim();
  if (current && !/^https?:\/\//i.test(current)) current = "https://" + current;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const v = await validatePublicUrl(current);
    if (v.error) return { error: v.error, status: 400 };
    let resp;
    try {
      resp = await fetch(v.url.toString(), {
        redirect: "manual",
        headers: { "User-Agent": "ClauseGuard/1.0 (+https://clauseguard.stunlist.com; contract risk scanner)", Accept: "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5" },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
    } catch (e) {
      return { error: "Could not fetch URL (timeout or network error).", status: 422 };
    }
    if ([301, 302, 303, 307, 308].includes(resp.status)) {
      const loc = resp.headers.get("location");
      if (!loc) return { error: "Redirect without Location header.", status: 422 };
      current = new URL(loc, v.url).toString();
      continue;
    }
    if (!resp.ok) return { error: "URL returned HTTP " + resp.status + ".", status: 422 };
    const ct = (resp.headers.get("content-type") || "").toLowerCase();
    if (ct && !/(text\/html|text\/plain|application\/xhtml|application\/json|text\/markdown)/.test(ct)) return { error: "Unsupported content type: " + ct.split(";")[0] + ". Provide an HTML or text page.", status: 415 };
    const len = parseInt(resp.headers.get("content-length") || "0", 10);
    if (len > MAX_FETCH_BYTES * 3) return { error: "Document too large.", status: 413 };
    const raw = await readCapped(resp, MAX_FETCH_BYTES);
    const text = /html|xhtml/.test(ct) || /<\s*html/i.test(raw.slice(0, 2000)) ? htmlToText(raw) : raw;
    const titleM = raw.match(/<title[^>]*>([\s\S]{0,200}?)<\/title>/i);
    return { text, final_url: v.url.toString(), domain: v.url.hostname.replace(/^www\./, ""), title: titleM ? htmlToText(titleM[1]).trim().slice(0, 120) : null };
  }
  return { error: "Too many redirects.", status: 422 };
}

// ---------------- scorecards (zero PII) ----------------

export async function saveScorecard(env, result, label) {
  if (!kv(env)) return null;
  const id = randomId(12);
  const card = {
    id,
    created_at: new Date().toISOString(),
    contract_type: result.contract_type,
    source_domain_or_label: cleanLabel(label) || "Pasted contract text",
    risk_score: result.risk_score,
    grade: result.grade,
    severity_counts: result.severity_counts,
    domains_flagged: result.domains_flagged.map((d) => d.name),
  };
  await kv(env).put("score:" + id, JSON.stringify(card));
  await incrementStat(env, "scorecards", 1);
  return { ...card, url: site(env) + "/score/" + id, badge_url: site(env) + "/api/badge.svg?id=" + id };
}

export async function loadScorecard(env, id) {
  if (!kv(env) || !/^[A-Za-z0-9]{6,20}$/.test(id || "")) return null;
  const raw = await kv(env).get("score:" + id);
  return raw ? JSON.parse(raw) : null;
}

// ---------------- reports ----------------

function upgradeBlock(env, locked) {
  const packs = stripePacks(env);
  return {
    locked_findings: locked,
    message: locked > 0
      ? locked + " more trap(s) plus every copy-paste redline, negotiation fallback, and a ready-to-send negotiation email are locked. Unlock with the $49 Full Redline Pack (5 full audits) or $149 Pro Pack (50 full audits), or pay $0.05 USDC per call via x402 at /api/x402/audit."
      : "Unlock every copy-paste redline, negotiation fallback, and a ready-to-send negotiation email with the $49 Full Redline Pack or $149 Pro Pack, or pay $0.05 USDC per call via x402.",
    full_redline_pack_usd: 49,
    full_redline_pack_url: packs.full_redline_49usd.url,
    pro_pack_usd: 149,
    pro_pack_url: packs.pro_149usd.url,
    x402_price_usdc: 0.05,
    x402_endpoint: site(env) + "/api/x402/audit",
  };
}

function previewFinding(f) {
  return {
    id: f.id,
    title: f.title,
    domain: f.domain,
    domain_name: f.domain_name,
    severity: f.severity,
    detection: f.detection,
    matched_excerpt: f.matched_excerpt,
    explanation: f.explanation,
    redline_preview: f.redline.length > 160 ? f.redline.slice(0, 157) + "… [full redline in paid report]" : f.redline,
  };
}

export async function buildReport(env, text, body, full, source = {}) {
  const result = analyze(text, { contract_type: body?.contract_type });
  await incrementStat(env, source.kind === "url" ? "url_audits" : "audits", 1);
  await incrementStat(env, "traps_found", result.total_traps);
  const base = {
    ok: true,
    service: "clauseguard",
    report_level: full ? "full" : "free_preview",
    source: source.kind === "url" ? { type: "url", url: source.url, domain: source.domain, title: source.title } : { type: "text" },
    contract_type: result.contract_type,
    risk_score: result.risk_score,
    grade: result.grade,
    severity_counts: result.severity_counts,
    total_traps: result.total_traps,
    domains_flagged: result.domains_flagged,
    estimated_lawyer_review_saved_usd: lawyerBenchmark(result.total_traps),
    estimated_lawyer_review_saved_note: "Typical market benchmark range for outside-counsel review of a comparable agreement; an estimate, not a quote or guarantee.",
    chars_analyzed: result.chars_analyzed,
    words_analyzed: result.words_analyzed,
    detectors_evaluated: result.detectors_evaluated,
    processing_ms: result.processing_ms,
    zero_retention: true,
    retention_note: "Contract text is analyzed in memory and discarded. It is never stored.",
  };
  if (full) {
    await incrementStat(env, "full_reports", 1);
    base.findings = result.findings;
    base.negotiation_email = negotiationEmail(result, { label: source.domain || cleanLabel(body?.label) });
  } else {
    base.top_findings = result.findings.slice(0, 2).map(previewFinding);
    base.locked_findings_count = Math.max(0, result.findings.length - 2);
    base.locked_summary = result.findings.slice(2).map((f) => ({ domain: f.domain, domain_name: f.domain_name, severity: f.severity }));
    base.upgrade = upgradeBlock(env, base.locked_findings_count);
  }
  const wantCard = body && (body.scorecard === true || body.scorecard === "true" || body.share === true);
  if (wantCard) {
    const label = source.domain || body?.label || "Pasted contract text";
    const card = await saveScorecard(env, result, label);
    if (card) base.scorecard = card;
  }
  base.disclaimer = DISCLAIMER;
  return base;
}

export async function doAudit(env, body, full) {
  const ex = extractText(body);
  if (ex.error) return { ok: false, status: 400, error: ex.error };
  return { ok: true, response: await buildReport(env, ex.text, body, full, { kind: "text" }) };
}

export async function doUrlAudit(env, body, full) {
  if (!body || typeof body !== "object" || !(body.url || body.link)) return { ok: false, status: 400, error: "Provide JSON { url } with a public Terms of Service, Privacy Policy, or MSA URL." };
  const doc = await fetchPublicDocument(body.url || body.link);
  if (doc.error) return { ok: false, status: doc.status || 400, error: doc.error };
  if (!doc.text || doc.text.replace(/\s+/g, " ").trim().length < 200) return { ok: false, status: 422, error: "The page did not contain enough readable text to analyze (it may be rendered by JavaScript or block automated fetches). Paste the text into /api/audit instead." };
  const text = doc.text.length > MAX_TEXT_CHARS ? doc.text.slice(0, MAX_TEXT_CHARS) : doc.text;
  const report = await buildReport(env, text, body, full, { kind: "url", url: doc.final_url, domain: doc.domain, title: doc.title });
  return { ok: true, response: report };
}
