// ClauseGuard Cloudflare Worker — main entrypoint.

import { authorizeFreeTier, verifyStripeSessionAndMintKey, referralInfo, apiKeyOf, incrementStat, getStats, CORS_HEADERS, site } from "./payments.js";
import { buildAgentCard, buildMcpServerCard, buildLlmsTxt, buildOpenApiSpec } from "./protocols.js";
import { authorizePaidOnly, buildWellKnownX402, handlePaidMcpRequest, handleA2ARequest, handleMcpRequest, isFullBilling } from "./discovery.js";
import { doAudit, doUrlAudit, loadScorecard } from "./service.js";
import { DETECTOR_COUNT, DOMAINS, DISCLAIMER } from "./engine.js";
import { renderHomeHtml, renderScoreHtml, renderNotFoundHtml, renderBadgeSvg, LOGO_SVG } from "./ui.js";

function jsonRes(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj, null, 2), { status, headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extraHeaders } });
}

function payRes(pr) {
  return new Response(JSON.stringify(pr.body, null, 2), { status: 402, headers: pr.headers });
}

async function readBody(request, url) {
  if (request.method === "GET") {
    const o = {};
    for (const k of ["text", "url", "contract_type", "scorecard", "label"]) if (url.searchParams.has(k)) o[k] = url.searchParams.get(k);
    return o;
  }
  const ct = request.headers.get("content-type") || "";
  const raw = await request.text();
  if (raw.length > 1_500_000) return null;
  if (!raw.trim()) return {};
  if (ct.includes("application/x-www-form-urlencoded")) return Object.fromEntries(new URLSearchParams(raw));
  if (ct.startsWith("text/plain")) return { text: raw };
  try { return JSON.parse(raw); } catch { return null; }
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const m = request.method;

    try {
      if (path === "/" && m === "GET") {
        ctx.waitUntil(incrementStat(env, "visits", 1));
        const stats = await getStats(env);
        return new Response(renderHomeHtml(env, stats), { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
      }

      if (path === "/favicon.ico" || path === "/favicon.svg" || path === "/apple-touch-icon.png") {
        return new Response(LOGO_SVG, { status: 200, headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=86400" } });
      }

      if (path === "/robots.txt") return new Response("User-agent: *\nAllow: /\n", { headers: { "Content-Type": "text/plain; charset=utf-8" } });

      if (path === "/api/health" || path === "/health") {
        return jsonRes({
          ok: true,
          service: "clauseguard",
          version: "1.0.0",
          zero_retention: true,
          detectors: DETECTOR_COUNT,
          risk_domains: Object.keys(DOMAINS).length,
          stripe_configured: Boolean(env.STRIPE_SECRET_KEY),
          kv_configured: Boolean(env.CLAUSEGUARD_KV),
          x402_enabled: true,
          x402_price_usdc: 0.05,
          x402_amount_micro_usdc: String(env.X402_PRICE_MICRO_USDC || "50000"),
          solana_pay_to: env.SOLANA_PAY_TO,
          free_daily_limit: parseInt(env.FREE_DAILY_LIMIT || "3", 10),
          referral_bonus_percent: 20,
          disclaimer: DISCLAIMER,
          timestamp: new Date().toISOString(),
        });
      }

      if (path === "/api/stats") return jsonRes({ ok: true, stats: await getStats(env), note: "Anonymous aggregate counters only. No contract text is stored." });

      if (path === "/.well-known/agent.json" || path === "/.well-known/agent-card.json") return jsonRes(buildAgentCard(env), 200, { "Cache-Control": "public, max-age=300" });
      if (path === "/.well-known/mcp.json" || path === "/.well-known/mcp/server-card.json") return jsonRes(buildMcpServerCard(env), 200, { "Cache-Control": "public, max-age=300" });
      if (path === "/llms.txt") return new Response(buildLlmsTxt(env), { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS, "Cache-Control": "public, max-age=300" } });
      if (path === "/openapi.json") return jsonRes(buildOpenApiSpec(env), 200, { "Cache-Control": "public, max-age=300" });
      if (path === "/.well-known/x402" || path === "/.well-known/x402.json") return jsonRes(buildWellKnownX402(env), 200, { "Cache-Control": "public, max-age=300" });

      // Free preview tier (full report if a paid API key or x402 payment is supplied)
      const freeOps = { "/api/audit": doAudit, "/api/url-audit": doUrlAudit };
      if (freeOps[path] && (m === "POST" || m === "GET")) {
        const body = await readBody(request, url);
        if (body === null) return jsonRes({ ok: false, error: "Invalid or too large request body." }, 400);
        const auth = await authorizeFreeTier(request, env, path);
        if (!auth.authorized) return payRes(auth.paymentRequired);
        const out = await freeOps[path](env, body, isFullBilling(auth.billing));
        if (!out.ok) return jsonRes({ ok: false, error: out.error, disclaimer: DISCLAIMER }, out.status || 400);
        return jsonRes({ ...out.response, billing: auth.billing });
      }

      // Direct-402 x402 full reports
      const paidOps = { "/api/x402/audit": ["audit", doAudit], "/api/x402/url-audit": ["url_audit", doUrlAudit] };
      if (paidOps[path]) {
        if (m !== "POST" && m !== "GET") return jsonRes({ ok: false, error: "Method not allowed" }, 405);
        const auth = await authorizePaidOnly(request, env, paidOps[path][0], m);
        if (!auth.authorized) return payRes(auth.paymentRequired);
        const body = await readBody(request, url);
        if (body === null) return jsonRes({ ok: false, error: "Invalid or too large request body." }, 400);
        const out = await paidOps[path][1](env, body, true);
        if (!out.ok) return jsonRes({ ok: false, error: out.error, disclaimer: DISCLAIMER }, out.status || 400);
        return jsonRes({ ...out.response, billing: auth.billing });
      }

      if (path.startsWith("/score/") && m === "GET") {
        const id = path.slice(7);
        const card = await loadScorecard(env, id);
        if (!card) {
          if (url.searchParams.get("format") === "json") return jsonRes({ ok: false, error: "Scorecard not found" }, 404);
          return new Response(renderNotFoundHtml(env, id), { status: 404, headers: { "Content-Type": "text/html; charset=utf-8" } });
        }
        if (url.searchParams.get("format") === "json") return jsonRes({ ok: true, scorecard: card, disclaimer: DISCLAIMER }, 200, { "Cache-Control": "public, max-age=300" });
        return new Response(renderScoreHtml(env, card), { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=300" } });
      }

      if (path === "/api/badge.svg" && m === "GET") {
        const card = await loadScorecard(env, url.searchParams.get("id") || "");
        return new Response(renderBadgeSvg(card), { status: 200, headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=600", ...CORS_HEADERS } });
      }

      if (path === "/api/verify-session" && (m === "GET" || m === "POST")) {
        let sid = url.searchParams.get("session_id") || "";
        let ref = url.searchParams.get("ref") || "";
        if (m === "POST" && !sid) {
          const b = await readBody(request, url);
          sid = b?.session_id || "";
          ref = ref || b?.ref || "";
        }
        const out = await verifyStripeSessionAndMintKey(env, sid, ref);
        return jsonRes(out, out.ok ? 200 : 400);
      }

      if (path === "/api/referral" && (m === "GET" || m === "POST")) {
        const key = apiKeyOf(request, url);
        const out = await referralInfo(env, key);
        return jsonRes(out, out.ok ? 200 : (out.error === "Invalid API key." ? 404 : 400));
      }

      if (path === "/mcp") {
        if (m === "GET") return jsonRes(buildMcpServerCard(env), 200);
        if (m === "POST") return handleMcpRequest(request, env);
        return jsonRes({ ok: false, error: "Method not allowed" }, 405);
      }
      if (path === "/paid/mcp" || path === "/mcp/paid" || path === "/paid") {
        if (m === "GET") return jsonRes({ ...buildMcpServerCard(env), name: "clauseguard-paid", endpoint: site(env) + path, pricing: { free_daily_limit: 0, x402_usdc_per_call: 0.05 } }, 200);
        if (m === "POST") return handlePaidMcpRequest(request, env);
        return jsonRes({ ok: false, error: "Method not allowed" }, 405);
      }

      if (path === "/a2a") {
        if (m === "GET") return jsonRes(buildAgentCard(env), 200);
        if (m === "POST") return handleA2ARequest(request, env, buildAgentCard);
        return jsonRes({ ok: false, error: "Method not allowed" }, 405);
      }

      return jsonRes({ ok: false, error: "Not found", docs: site(env) + "/llms.txt" }, 404);
    } catch (err) {
      return jsonRes({ ok: false, error: "Internal error: " + (err?.message || String(err)) }, 500);
    }
  },
};
