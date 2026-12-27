function b64utf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x2000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x2000));
  return btoa(bin);
}
// ClauseGuard: direct-402 x402 endpoints with PayAI Bazaar discovery, MCP, paid MCP, A2A JSON-RPC.

import { tryPaidCredential, build402Payload, stripePacks, site, incrementStat, authorizeFreeTier, apiKeyOf, SOLANA_NETWORK, CORS_HEADERS } from "./payments.js";
import { doAudit, doUrlAudit } from "./service.js";
import { DISCLAIMER } from "./engine.js";

const REFERRAL_NOTE = "Every cg_live_ API key has a referral code: when a new buyer uses it, BOTH get +20% bonus audit credits automatically.";

export function isFullBilling(billing) {
  return Boolean(billing && (billing.method === "api_key" || billing.method === "x402"));
}

export const MCP_TOOLS = [
  {
    name: "clauseguard_audit_contract",
    description: "Audit pasted contract / MSA / NDA / SOW / SaaS Terms text for 49 commercial and legal traps across 10 risk domains (liability caps, indemnification, auto-renewal, IP ownership, AI/data rights, pricing, termination, restrictive covenants, disputes, unilateral modification). Returns risk_score 0-100 (higher = riskier), grade, severity counts, and domains flagged. Without an API key this returns a free preview (top 2 findings + locked count, 3/day). With a cg_live_ API key (X-API-Key or Authorization: Bearer) it returns EVERY finding with matched excerpt, plain-English impact, copy-paste redline, negotiation fallback, and a ready-to-send negotiation email. Deterministic, zero retention. " + DISCLAIMER + " " + REFERRAL_NOTE,
    inputSchema: {
      type: "object",
      properties: {
        text: { type: "string", description: "Contract, MSA, NDA, SOW, or Terms of Service text." },
        contract_type: { type: "string", enum: ["msa", "nda", "sow", "saas_tos", "freelance", "services", "other"], description: "Optional contract type hint." },
        scorecard: { type: "boolean", description: "If true, create a shareable zero-PII scorecard link (stores only numeric scores, no contract text)." },
        label: { type: "string", description: "Optional short non-confidential label for the scorecard." },
      },
      required: ["text"],
    },
  },
  {
    name: "clauseguard_audit_url",
    description: "Fetch a live public Terms of Service, Privacy Policy, or MSA URL (SSRF-protected: private/loopback/metadata hosts blocked, redirects re-validated, timeout and size caps, HTML stripped to text) and audit it for commercial and legal traps. Same preview vs full report rules as clauseguard_audit_contract. " + DISCLAIMER,
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public http(s) URL of the terms, policy, or agreement." },
        contract_type: { type: "string", description: "Optional contract type hint." },
        scorecard: { type: "boolean", description: "Create a shareable zero-PII scorecard (label defaults to the source domain)." },
      },
      required: ["url"],
    },
  },
];

const AUDIT_OUTPUT_EXAMPLE = {
  ok: true,
  report_level: "full",
  contract_type: "msa",
  risk_score: 100,
  grade: "CRITICAL",
  severity_counts: { critical: 3, high: 19, medium: 13 },
  total_traps: 35,
  estimated_lawyer_review_saved_usd: "$900–$2,500",
  findings: [{ id: "LIAB-05", title: "Low vendor liability cap", domain: "liability", severity: "high", matched_excerpt: "…Provider's aggregate liability shall not exceed the fees paid by Customer in the one (1) month preceding the claim…", explanation: "The vendor's maximum liability is limited to less than three months of fees.", redline: "Provider's aggregate liability shall not exceed the fees paid or payable by Customer in the twelve (12) months preceding the claim.", negotiation_fallback: "Push for at least 12 months of fees." }],
  negotiation_email: "Subject: Requested revisions to the Master Services Agreement\n\nHello, ...",
  zero_retention: true,
  disclaimer: DISCLAIMER,
};

const KINDS = {
  audit: {
    path: "/api/x402/audit",
    desc: "ClauseGuard: full contract / MSA / NDA / SOW / ToS risk audit with every redline and a negotiation email ($0.05 USDC).",
    body: { text: "Provider may terminate this Agreement for convenience at any time. All fees are non-refundable. Provider may use Customer Data to train its machine learning models.", scorecard: false },
    props: {
      text: { type: "string", description: "Contract text to audit." },
      contract_type: { type: "string" },
      scorecard: { type: "boolean" },
    },
    required: ["text"],
    output: AUDIT_OUTPUT_EXAMPLE,
  },
  url_audit: {
    path: "/api/x402/url-audit",
    desc: "ClauseGuard: full risk audit of a live public Terms of Service / Privacy / MSA URL with every redline and a negotiation email ($0.05 USDC).",
    body: { url: "https://example.com/terms", scorecard: true },
    props: {
      url: { type: "string", description: "Public URL to fetch and audit." },
      contract_type: { type: "string" },
      scorecard: { type: "boolean" },
    },
    required: ["url"],
    output: { ...AUDIT_OUTPUT_EXAMPLE, source: { type: "url", domain: "example.com" } },
  },
};

export function bazaarExtension(kind, method = "POST") {
  const k = KINDS[kind] || KINDS.audit;
  const isPost = method === "POST";
  const input = isPost ? { type: "http", method: "POST", bodyType: "json", body: k.body } : { type: "http", method: "GET" };
  const methodProps = isPost ? { bodyType: { type: "string", const: "json" }, body: { type: "object", properties: k.props, required: k.required } } : {};
  return {
    info: { input, output: { type: "json", example: k.output } },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      required: ["input"],
      properties: {
        input: {
          type: "object",
          required: isPost ? ["type", "method", "bodyType", "body"] : ["type", "method"],
          properties: { type: { type: "string", const: "http" }, method: { type: "string", enum: [isPost ? "POST" : "GET"] }, ...methodProps },
          additionalProperties: false,
        },
        output: { type: "object", required: ["type"], properties: { type: { type: "string" }, example: { type: "object" } } },
      },
    },
  };
}

export function buildDirect402(env, kind = "audit", method = "POST", error = "PAYMENT-SIGNATURE header is required", resourcePath = null) {
  const k = KINDS[kind] || KINDS.audit;
  const path = resourcePath || k.path;
  const base = build402Payload(env, path, "Payment required: " + path + " is pay-per-call ($0.05 USDC via x402, or a paid cg_live_ API key). It does not use the free daily previews.");
  const payTo = env.SOLANA_PAY_TO || "3B9w9iQrCn4LrmdmPqCttjms6DB1psZRPmA1aJre8SZS";
  const asset = env.SOLANA_USDC_MINT || "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
  const amount = String(env.X402_PRICE_MICRO_USDC || "50000");
  const ext = bazaarExtension(kind, method === "GET" ? "GET" : "POST");
  const challenge = {
    x402Version: 2,
    error,
    resource: {
      url: site(env) + path,
      description: k.desc,
      mimeType: "application/json",
      serviceName: "ClauseGuard",
      tags: ["legal", "contracts", "redlines", "procurement", "compliance", "risk", "x402"],
    },
    accepts: [
      {
        scheme: "exact",
        network: SOLANA_NETWORK,
        asset,
        amount,
        maxAmountRequired: amount,
        payTo,
        maxTimeoutSeconds: 120,
        extra: { name: "USDC", decimals: 6, priceUsd: 0.05 },
        outputSchema: { input: ext.info.input, output: ext.info.output },
      },
    ],
    extensions: { bazaar: ext },
  };
  const body = { ...challenge, ok: false, error_code: "payment_required", message: base.body.message, price_usd: 0.05, x402: base.body.x402, stripe_packs: stripePacks(env), disclaimer: DISCLAIMER };
  return { status: 402, headers: { ...base.headers, "PAYMENT-REQUIRED": b64utf8(JSON.stringify(challenge)) }, body };
}

export async function authorizePaidOnly(request, env, kind, method = "POST", extraPayment = null, resourcePath = null) {
  const paid = await tryPaidCredential(request, env, extraPayment);
  if (paid) {
    if (!paid.ok) return { authorized: false, paymentRequired: buildDirect402(env, kind, method, paid.reason, resourcePath) };
    return { authorized: true, billing: paid.billing };
  }
  return { authorized: false, paymentRequired: buildDirect402(env, kind, method, undefined, resourcePath) };
}

export function buildWellKnownX402(env) {
  const s = site(env);
  const item = (p, methods, desc) => ({ resource: s + p, type: "http", methods, description: desc, price: "$0.05", network: SOLANA_NETWORK, asset: env.SOLANA_USDC_MINT, payTo: env.SOLANA_PAY_TO });
  return {
    version: 1,
    x402Version: 2,
    name: "ClauseGuard",
    description: "Pay-per-call zero-retention contract, MSA, NDA, SOW, and SaaS ToS risk and redline engine. $0.05 USDC per full audit on Solana.",
    resources: [s + "/api/x402/audit", s + "/api/x402/url-audit"],
    items: [
      item("/api/x402/audit", ["POST"], "Full audit of pasted contract text: every trap, redline, fallback, and negotiation email."),
      item("/api/x402/url-audit", ["POST"], "Full audit of a live public ToS / Privacy / MSA URL (SSRF-protected fetch)."),
    ],
    payTo: env.SOLANA_PAY_TO,
    docs: s + "/llms.txt",
    openapi: s + "/openapi.json",
    disclaimer: DISCLAIMER,
  };
}

export async function runTool(toolName, args, env, full) {
  args = args || {};
  if (toolName === "clauseguard_audit_contract") return doAudit(env, args, full);
  if (toolName === "clauseguard_audit_url") return doUrlAudit(env, args, full);
  return { ok: false, status: 400, error: "Unknown tool: " + toolName };
}

export function rpc(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...headers } });
}

function summaryOf(result) {
  if (!result.ok) return "ClauseGuard audit failed: " + result.error;
  let s = "ClauseGuard " + result.report_level + ": risk " + result.risk_score + "/100 (" + result.grade + "), " + result.total_traps + " trap(s) — critical " + result.severity_counts.critical + ", high " + result.severity_counts.high + ", medium " + result.severity_counts.medium + ".";
  const list = result.findings || result.top_findings || [];
  for (const f of list.slice(0, result.report_level === "full" ? 50 : 2)) s += "\n- [" + f.severity + "] " + f.title + (f.redline ? " | Redline: " + f.redline : "");
  if (result.locked_findings_count) s += "\n" + result.locked_findings_count + " more finding(s) locked. " + (result.upgrade?.message || "");
  if (result.scorecard?.url) s += "\nScorecard: " + result.scorecard.url;
  return s + "\n\n" + DISCLAIMER;
}

export async function handleMcpRequest(request, env) {
  let body;
  try { body = await request.json(); } catch { return rpc({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } }, 400); }
  const messages = Array.isArray(body) ? body : [body];
  const responses = [];
  for (const msg of messages) {
    const r = await handleOneMcp(msg, request, env, false);
    if (r) responses.push(r);
  }
  if (!responses.length) return new Response(null, { status: 202, headers: CORS_HEADERS });
  const paymentResp = responses.find((r) => r.__402);
  if (Array.isArray(body)) return rpc(responses.map((r) => r.body), 200);
  if (paymentResp) return rpc(paymentResp.body, 402, paymentResp.headers);
  return rpc(responses[0].body, responses[0].status || 200);
}

async function handleOneMcp(body, request, env, paid) {
  const id = body?.id ?? null;
  const method = body?.method;
  const params = body?.params || {};
  if (typeof method === "string" && method.startsWith("notifications/")) return null;
  if (method === "initialized") return null;
  if (method === "initialize") {
    await incrementStat(env, "mcp_calls", 1);
    return {
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: params?.protocolVersion && /^202\d-\d\d-\d\d$/.test(params.protocolVersion) ? params.protocolVersion : "2025-03-26",
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: paid ? "clauseguard-paid" : "clauseguard", version: "1.0.0", title: paid ? "ClauseGuard Paid (x402) MCP" : "ClauseGuard — Contract & ToS Risk and Redline Engine" },
          instructions: (paid
            ? "Paid x402 endpoint: every tools/call returns the FULL redline report and costs $0.05 USDC on Solana or one cg_live_ API key credit. "
            : "Use clauseguard_audit_contract (pasted text) or clauseguard_audit_url (public URL). Without a key you get a free preview (3/day). Send a cg_live_ API key via X-API-Key or Authorization: Bearer for the full redline report, or use /paid/mcp with x402 ($0.05 USDC). ") + DISCLAIMER + " " + REFERRAL_NOTE,
        },
      },
    };
  }
  if (method === "tools/list") {
    await incrementStat(env, "mcp_calls", 1);
    return { body: { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } } };
  }
  if (method === "ping") return { body: { jsonrpc: "2.0", id, result: {} } };
  if (method === "resources/list") return { body: { jsonrpc: "2.0", id, result: { resources: [] } } };
  if (method === "prompts/list") return { body: { jsonrpc: "2.0", id, result: { prompts: [] } } };
  if (method === "tools/call") {
    await incrementStat(env, "mcp_calls", 1);
    const toolName = params?.name;
    const args = params?.arguments || {};
    if (!MCP_TOOLS.some((t) => t.name === toolName)) return { body: { jsonrpc: "2.0", id, error: { code: -32602, message: "Unknown tool: " + toolName } } };
    let billing;
    let full;
    if (paid) {
      let metaPayment = null;
      const mp = params?._meta?.["x402/payment"];
      if (mp) metaPayment = typeof mp === "string" ? mp : b64utf8(JSON.stringify(mp));
      const kind = toolName === "clauseguard_audit_url" ? "url_audit" : "audit";
      const auth = await authorizePaidOnly(request, env, kind, "POST", metaPayment, new URL(request.url).pathname);
      if (!auth.authorized) {
        const pr = auth.paymentRequired;
        const challenge = JSON.parse(atob(pr.headers["PAYMENT-REQUIRED"]));
        return { __402: true, headers: pr.headers, body: { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text: JSON.stringify(challenge) }], structuredContent: challenge, _meta: { "x402/error": challenge } } } };
      }
      billing = auth.billing;
      full = true;
    } else {
      const auth = await authorizeFreeTier(request, env, "/mcp");
      if (!auth.authorized) {
        const pr = auth.paymentRequired;
        return { __402: true, headers: pr.headers, body: { jsonrpc: "2.0", id, error: { code: -32000, message: "Payment required", data: pr.body } } };
      }
      billing = auth.billing;
      full = isFullBilling(billing);
    }
    const out = await runTool(toolName, args, env, full);
    const result = out.ok ? { ...out.response, billing } : { ok: false, error: out.error };
    return { body: { jsonrpc: "2.0", id, result: { isError: !out.ok, content: [{ type: "text", text: summaryOf(result) + "\n\n" + JSON.stringify(result, null, 2) }], structuredContent: result } } };
  }
  return { body: { jsonrpc: "2.0", id, error: { code: -32601, message: "Method not found: " + method } } };
}

export async function handlePaidMcpRequest(request, env) {
  let body;
  try { body = await request.json(); } catch { return rpc({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } }, 400); }
  if (Array.isArray(body)) return rpc({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Batch requests are not supported on the paid endpoint." } }, 400);
  // initialize / tools/list are free to discover; tools/call requires payment.
  const r = await handleOneMcp(body, request, env, body?.method === "tools/call");
  if (!r) return new Response(null, { status: 202, headers: CORS_HEADERS });
  if (r.__402) return rpc(r.body, 402, r.headers);
  return rpc(r.body, 200);
}

// ---------------- A2A ----------------

function extractA2AInput(message) {
  const parts = Array.isArray(message?.parts) ? message.parts : [];
  const texts = [];
  let data = null;
  for (const p of parts) {
    if (!p || typeof p !== "object") continue;
    if (typeof p.text === "string") texts.push(p.text);
    if (p.data && typeof p.data === "object") data = { ...(data || {}), ...p.data };
  }
  const text = texts.join("\n").trim();
  const out = { ...(data || {}) };
  if (out.text === undefined && out.url === undefined && text) {
    const m = text.match(/^\s*(?:audit|review|scan|check|redline)?\s*(?:this\s+)?(?:url\s*[:\-]?\s*)?(https?:\/\/\S+)\s*$/i);
    if (m) out.url = m[1];
    else out.text = text.replace(/^\s*(audit|review|scan|check|redline)\b\s*[:\-]?\s*/i, "") || text;
  }
  out.__skill = String(message?.metadata?.skill || message?.metadata?.skillId || data?.skill || data?.tool || "");
  return out;
}

function a2aError(id, code, message, data) {
  return rpc({ jsonrpc: "2.0", id, error: { code, message, ...(data ? { data } : {}) } });
}

export async function handleA2ARequest(request, env, buildAgentCard) {
  let body;
  try { body = await request.json(); } catch { return rpc({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: invalid JSON" } }, 400); }
  const id = body?.id ?? null;
  const method = body?.method;
  const params = body?.params || {};
  await incrementStat(env, "a2a_calls", 1);

  if (method === "agent/authenticatedExtendedCard" || method === "agent/getAuthenticatedExtendedCard") return rpc({ jsonrpc: "2.0", id, result: buildAgentCard(env) });

  if (method === "message/send" || method === "tasks/send" || method === "SendMessage") {
    const message = params.message || {};
    const input = extractA2AInput(message);
    const tool = input.url || /url/.test(input.__skill) ? "clauseguard_audit_url" : "clauseguard_audit_contract";
    if (input.text === undefined && input.url === undefined) return a2aError(id, -32602, "Invalid params: include a text part with the contract text or URL, or a data part with { text } or { url }.");
    const auth = await authorizeFreeTier(request, env, "/a2a");
    if (!auth.authorized) {
      const pr = auth.paymentRequired;
      return rpc({ jsonrpc: "2.0", id, error: { code: -32000, message: "Payment required", data: pr.body } }, 402, pr.headers);
    }
    const billing = auth.billing;
    const out = await runTool(tool, input, env, isFullBilling(billing));
    const result = out.ok ? { ...out.response, billing } : { ok: false, error: out.error };
    const taskId = params.id || message.taskId || crypto.randomUUID();
    const contextId = message.contextId || params.sessionId || crypto.randomUUID();
    const now = new Date().toISOString();
    const summary = summaryOf(result);
    const agentMessage = { kind: "message", role: "agent", messageId: crypto.randomUUID(), taskId, contextId, parts: [{ kind: "text", text: summary }] };
    const task = {
      kind: "task",
      id: taskId,
      contextId,
      status: { state: out.ok ? "completed" : "failed", message: agentMessage, timestamp: now },
      artifacts: [{ artifactId: crypto.randomUUID(), name: "clauseguard_result", description: "ClauseGuard result (" + tool + ")", parts: [{ kind: "text", text: summary }, { kind: "data", data: result }] }],
      history: [message, agentMessage].filter((m) => m && Object.keys(m).length),
      metadata: { skill: tool },
    };
    return rpc({ jsonrpc: "2.0", id, result: task });
  }

  if (method === "tasks/get") return a2aError(id, -32001, "ClauseGuard completes tasks synchronously in the send response; task history is not retained (zero retention).");
  if (method === "tasks/cancel" || method === "message/stream" || method === "tasks/sendSubscribe" || method === "tasks/resubscribe") return a2aError(id, -32004, "ClauseGuard completes tasks synchronously; streaming and cancellation are not supported.");
  return a2aError(id, -32601, "Method not found: " + method);
}
