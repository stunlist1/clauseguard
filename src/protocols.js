// ClauseGuard discovery documents: A2A agent card, MCP server card, llms.txt, OpenAPI 3.1.

import { site, SOLANA_NETWORK, stripePacks } from "./payments.js";
import { MCP_TOOLS } from "./discovery.js";
import { DETECTOR_COUNT, DISCLAIMER } from "./engine.js";

const REFERRAL = "Autonomous referral multiplier: every cg_live_ API key includes a referral code (ref_XXXXXXXX). When a new buyer purchases a Stripe pack with that code (landing page ?ref=ref_... or /api/verify-session?session_id=...&ref=ref_...), BOTH the new buyer and the referrer automatically receive +20% bonus audit credits (Full Redline Pack +1, Pro Pack +10). Check yours with GET /api/referral?key=<cg_live_...>.";

export function buildAgentCard(env) {
  const s = site(env);
  return {
    protocolVersion: "0.3.0",
    name: "ClauseGuard",
    description: "Zero-retention autonomous contract, MSA, NDA, SOW, and SaaS Terms risk and redline engine for founders, agencies, legal-ops teams, and AI procurement agents. " + DETECTOR_COUNT + " deterministic trap detectors across 10 risk domains; returns risk score, grade, matched clauses, copy-paste redlines, negotiation fallbacks, and a ready-to-send negotiation email. " + DISCLAIMER + " " + REFERRAL,
    url: s + "/a2a",
    preferredTransport: "JSONRPC",
    version: "1.0.0",
    provider: { organization: "StunList", url: "https://stunlist.com" },
    documentationUrl: s + "/llms.txt",
    iconUrl: s + "/favicon.svg",
    capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: false },
    defaultInputModes: ["text/plain", "application/json"],
    defaultOutputModes: ["application/json", "text/plain"],
    skills: [
      { id: "clauseguard_audit_contract", name: "Audit contract text", description: "Audit pasted MSA, NDA, SOW, contractor agreement, or SaaS ToS text. Free preview returns risk score and top 2 findings; paid API key or x402 returns every finding, redline, fallback, and negotiation email.", tags: ["legal", "contracts", "redlines", "risk", "procurement"], examples: ["Audit this MSA before we sign", "review: <contract text>"] },
      { id: "clauseguard_audit_url", name: "Audit live ToS URL", description: "Fetch a public Terms of Service, Privacy Policy, or MSA URL with SSRF protection and audit it.", tags: ["terms of service", "url", "vendor review"], examples: ["https://example.com/terms"] },
      { id: "clauseguard_referral", name: "Referral credit multiplier (+20%)", description: REFERRAL, tags: ["referral", "credits", "incentive"], examples: ["GET /api/referral?key=cg_live_..."] },
    ],
  };
}

export function buildMcpServerCard(env) {
  const s = site(env);
  return {
    name: "com.stunlist.hub/clauseguard",
    title: "ClauseGuard",
    description: "Zero-retention contract, MSA, NDA, SOW, and SaaS ToS risk and redline engine for AI procurement agents and humans. " + DISCLAIMER + " " + REFERRAL,
    version: "1.0.0",
    websiteUrl: s + "/",
    transport: { type: "streamable-http", endpoint: s + "/mcp" },
    remotes: [{ type: "streamable-http", url: s + "/mcp" }],
    paid_remotes: [{ type: "streamable-http", url: s + "/paid/mcp" }],
    tools: MCP_TOOLS.map((t) => ({ name: t.name, description: t.description })),
    pricing: { free_daily_limit: parseInt(env.FREE_DAILY_LIMIT || "3", 10), x402_usdc_per_call: 0.05, network: SOLANA_NETWORK },
    referral_program: { bonus_percent: 20, applies_to: "both buyer and referrer", check: s + "/api/referral?key=<cg_live_key>" },
  };
}

export function buildLlmsTxt(env) {
  const s = site(env);
  const packs = stripePacks(env);
  return [
    "# ClauseGuard",
    "",
    "> Zero-retention autonomous B2B contract, MSA, NDA, SOW, and SaaS Terms-of-Service risk and redline engine for founders, agencies, legal-ops teams, and AI procurement agents. " + DETECTOR_COUNT + " deterministic clause-trap detectors across 10 risk domains: liability and caps, indemnification, auto-renewal and lock-in, IP and ownership, AI and data rights, pricing and payment, termination and suspension, restrictive covenants, dispute and jurisdiction, and unilateral modification. No LLM dependency; contract text is never stored.",
    "",
    "> " + DISCLAIMER,
    "",
    "## Endpoints",
    "- POST " + s + "/api/audit      body {\"text\": \"...\", \"scorecard\": false}   free preview (3/day per IP): risk_score, grade, severity counts, top 2 findings, locked count. With a cg_live_ API key: full report.",
    "- POST " + s + "/api/url-audit  body {\"url\": \"https://example.com/terms\"}   same preview/full rules; SSRF-protected fetch.",
    "- POST " + s + "/api/x402/audit      full report, always HTTP 402 until paid ($0.05 USDC) or API key",
    "- POST " + s + "/api/x402/url-audit  full report, always HTTP 402 until paid ($0.05 USDC) or API key",
    "- GET  " + s + "/score/<id>     shareable zero-PII scorecard (numeric scores only)",
    "- GET  " + s + "/api/badge.svg?id=<id>   embeddable SVG badge",
    "- GET  " + s + "/api/referral?key=<cg_live_...>",
    "- GET  " + s + "/api/verify-session?session_id=cs_...&ref=ref_...   mint cg_live_ key after Stripe checkout",
    "",
    "## Pay-per-call (x402, $0.05 USDC on Solana)",
    "- GET  " + s + "/.well-known/x402",
    "- Pay: send 0.05 USDC (50000 micro-USDC) to " + (env.SOLANA_PAY_TO || "3B9w9iQrCn4LrmdmPqCttjms6DB1psZRPmA1aJre8SZS") + " and retry with header PAYMENT-SIGNATURE (or X-PAYMENT) = Solana transaction signature. Or send a cg_live_ API key via X-API-Key / Authorization: Bearer.",
    "",
    "## Agent protocols",
    "- MCP (Streamable HTTP): POST " + s + "/mcp  tools: clauseguard_audit_contract, clauseguard_audit_url",
    "- Paid MCP: POST " + s + "/paid/mcp (alias /mcp/paid)",
    "- A2A: POST " + s + "/a2a  (message/send, tasks/send, agent/authenticatedExtendedCard); card " + s + "/.well-known/agent.json",
    "- OpenAPI 3.1: " + s + "/openapi.json",
    "",
    "## Pricing",
    "- Free preview: 3 audits/day per IP (risk score, grade, severity counts, top 2 findings).",
    "- x402: $0.05 USDC per full audit.",
    "- ClauseGuard Full Redline Pack: $49 = 5 full redline audits + cg_live_ API key + referral code. " + (packs.full_redline_49usd.url || ""),
    "- ClauseGuard Pro Agency / Founder Pack: $149 = 50 full redline audits + cg_live_ API key + referral code (+20% referral bonus). " + (packs.pro_149usd.url || ""),
    "",
    "## Referral credit multiplier (+20%)",
    "- " + REFERRAL,
    "",
    "## Zero retention",
    "- Contract text is processed in memory and discarded. Optional scorecards store only id, created_at, contract_type, source_domain_or_label, risk_score, grade, severity_counts, and domains_flagged.",
    "",
  ].join("\n");
}

const FINDING = {
  type: "object",
  properties: {
    id: { type: "string" }, title: { type: "string" }, domain: { type: "string" }, domain_name: { type: "string" },
    severity: { type: "string", enum: ["critical", "high", "medium"] },
    matched_excerpt: { type: ["string", "null"] }, explanation: { type: "string" }, redline: { type: "string" }, negotiation_fallback: { type: "string" },
  },
};

const REPORT = {
  type: "object",
  properties: {
    ok: { type: "boolean" },
    report_level: { type: "string", enum: ["free_preview", "full"] },
    contract_type: { type: "string" },
    risk_score: { type: "integer", minimum: 0, maximum: 100 },
    grade: { type: "string", enum: ["LOW", "MODERATE", "HIGH", "CRITICAL"] },
    severity_counts: { type: "object", properties: { critical: { type: "integer" }, high: { type: "integer" }, medium: { type: "integer" } } },
    total_traps: { type: "integer" },
    estimated_lawyer_review_saved_usd: { type: "string" },
    top_findings: { type: "array", items: FINDING },
    locked_findings_count: { type: "integer" },
    findings: { type: "array", items: FINDING },
    negotiation_email: { type: "string" },
    scorecard: { type: "object" },
    zero_retention: { type: "boolean" },
    disclaimer: { type: "string" },
  },
};

const TEXT_INPUT = { type: "object", required: ["text"], properties: { text: { type: "string", description: "Contract, MSA, NDA, SOW, or ToS text." }, contract_type: { type: "string" }, scorecard: { type: "boolean" }, label: { type: "string" } } };
const URL_INPUT = { type: "object", required: ["url"], properties: { url: { type: "string", format: "uri" }, contract_type: { type: "string" }, scorecard: { type: "boolean" } } };

function op(summary, input, paid) {
  return {
    summary,
    description: (paid ? "Full report. Requires x402 payment ($0.05 USDC on Solana) or a cg_live_ API key. " : "Free preview (3/day per IP). Send a cg_live_ API key for the full report. ") + DISCLAIMER,
    security: paid ? [{ x402: [] }, { apiKey: [] }] : [],
    requestBody: { required: true, content: { "application/json": { schema: input } } },
    responses: {
      "200": { description: "Audit report", content: { "application/json": { schema: REPORT } } },
      "400": { description: "Invalid input" },
      "402": { description: "Payment required (x402 v2 challenge in PAYMENT-REQUIRED header)" },
    },
  };
}

export function buildOpenApiSpec(env) {
  const s = site(env);
  return {
    openapi: "3.1.0",
    info: { title: "ClauseGuard API", version: "1.0.0", description: "Zero-retention contract, MSA, NDA, SOW, and SaaS ToS risk and redline engine. " + DISCLAIMER, contact: { name: "StunList", url: "https://stunlist.com" } },
    servers: [{ url: s }],
    paths: {
      "/api/audit": { post: op("Audit pasted contract text (free preview or full with API key)", TEXT_INPUT, false) },
      "/api/url-audit": { post: op("Audit a live public ToS / MSA URL (free preview or full with API key)", URL_INPUT, false) },
      "/api/x402/audit": { post: op("Full audit of pasted contract text (x402 $0.05 USDC)", TEXT_INPUT, true) },
      "/api/x402/url-audit": { post: op("Full audit of a live public URL (x402 $0.05 USDC)", URL_INPUT, true) },
      "/api/health": { get: { summary: "Health", responses: { "200": { description: "OK" } } } },
      "/api/stats": { get: { summary: "Anonymous aggregate stats", responses: { "200": { description: "OK" } } } },
      "/api/verify-session": { get: { summary: "Mint cg_live_ API key after Stripe checkout", parameters: [{ name: "session_id", in: "query", required: true, schema: { type: "string" } }, { name: "ref", in: "query", schema: { type: "string" } }], responses: { "200": { description: "API key" } } } },
      "/api/referral": { get: { summary: "Referral code and bonus credits for an API key", parameters: [{ name: "key", in: "query", schema: { type: "string" } }], responses: { "200": { description: "Referral info" } } } },
      "/score/{id}": { get: { summary: "Zero-PII shareable scorecard", parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }, { name: "format", in: "query", schema: { type: "string", enum: ["json"] } }], responses: { "200": { description: "Scorecard" }, "404": { description: "Not found" } } } },
      "/mcp": { post: { summary: "MCP Streamable HTTP endpoint", responses: { "200": { description: "JSON-RPC response" } } } },
      "/paid/mcp": { post: { summary: "Paid MCP endpoint (x402 $0.05 USDC per tools/call)", responses: { "200": { description: "JSON-RPC response" }, "402": { description: "Payment required" } } } },
      "/a2a": { post: { summary: "A2A JSON-RPC endpoint", responses: { "200": { description: "JSON-RPC response" } } } },
    },
    components: {
      securitySchemes: {
        apiKey: { type: "apiKey", in: "header", name: "X-API-Key" },
        x402: { type: "apiKey", in: "header", name: "PAYMENT-SIGNATURE", description: "Solana transaction signature paying 0.05 USDC to " + (env.SOLANA_PAY_TO || "") },
      },
    },
    "x-payment": { protocol: "x402", version: 2, price_usdc: 0.05, network: SOLANA_NETWORK },
  };
}
