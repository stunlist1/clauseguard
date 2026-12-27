import { CLIENT_JS } from "./client.js";
// ClauseGuard UI: dark editorial executive legal-tech aesthetic.
import { DISCLAIMER, DETECTOR_COUNT, DOMAINS } from "./engine.js";
import { SAMPLE_SAAS_MSA, SAMPLE_FREELANCE } from "./samples.js";
import { stripePacks, site } from "./payments.js";

export const LOGO_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#14161c"/><path d="M32 10l18 7v13c0 12-7.6 20.6-18 24-10.4-3.4-18-12-18-24V17z" fill="none" stroke="#d4a64a" stroke-width="3.5"/><path d="M23 32l6.5 6.5L42 25" fill="none" stroke="#f1d28a" stroke-width="4" stroke-linecap="round" stroke-linejoin="round"/></svg>';

function esc(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

const CSS = [
":root{--bg:#0e1014;--panel:#161920;--panel2:#1c2029;--line:#2a2f3a;--text:#ece7dc;--muted:#9a958a;--gold:#d4a64a;--gold2:#f1d28a;--crit:#e2574c;--high:#e8954a;--med:#d9c26a;--low:#6fbf8a}",
"*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:'Inter',ui-sans-serif,system-ui,-apple-system,'Segoe UI',sans-serif;line-height:1.55}",
"a{color:var(--gold2)} .wrap{max-width:1120px;margin:0 auto;padding:0 22px}",
"header{border-bottom:1px solid var(--line);background:rgba(14,16,20,.9);position:sticky;top:0;backdrop-filter:blur(8px);z-index:5}",
".nav{display:flex;align-items:center;justify-content:space-between;height:66px}.brand{display:flex;gap:10px;align-items:center;font-family:'Playfair Display',Georgia,serif;font-size:22px;letter-spacing:.3px}.brand img{width:34px;height:34px}",
".nav nav a{color:var(--muted);text-decoration:none;margin-left:20px;font-size:14px}.nav nav a:hover{color:var(--gold2)}",
".hero{padding:54px 0 18px;display:grid;grid-template-columns:1.1fr .9fr;gap:36px;align-items:center}",
".eyebrow{color:var(--gold);letter-spacing:.18em;text-transform:uppercase;font-size:12px;font-weight:600}",
"h1{font-family:'Playfair Display',Georgia,serif;font-weight:600;font-size:46px;line-height:1.1;margin:12px 0 14px}h1 em{color:var(--gold2);font-style:italic}",
".lead{color:#c9c3b6;font-size:17px;max-width:560px}",
".pills{display:flex;flex-wrap:wrap;gap:8px;margin-top:18px}.pill{border:1px solid var(--line);border-radius:999px;padding:5px 12px;font-size:12.5px;color:#cfc8ba;background:var(--panel)}",
".card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px}",
".scanner{box-shadow:0 20px 60px rgba(0,0,0,.35)}",
".tabs{display:flex;gap:6px;background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:4px;margin-bottom:14px}.tab{flex:1;border:0;background:transparent;color:var(--muted);padding:9px;border-radius:8px;cursor:pointer;font-size:14px}.tab.on{background:var(--panel2);color:var(--gold2)}",
"textarea,input[type=text],input[type=url]{width:100%;background:#0b0d11;border:1px solid var(--line);border-radius:10px;color:var(--text);padding:12px;font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;resize:vertical}textarea{min-height:190px}",
".row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:12px}",
".btn{border:1px solid var(--gold);background:linear-gradient(180deg,#e0b65c,#c2943a);color:#1a1408;font-weight:700;border-radius:10px;padding:11px 18px;cursor:pointer;font-size:14.5px;text-decoration:none;display:inline-block}.btn:hover{filter:brightness(1.06)}",
".btn.ghost{background:transparent;color:var(--gold2);border-color:var(--line);font-weight:600}.btn.ghost:hover{border-color:var(--gold)}",
".small{font-size:12.5px;color:var(--muted)}",
".samples{margin-top:10px;display:flex;gap:8px;flex-wrap:wrap}",
"#result{margin-top:26px;display:none}",
".resgrid{display:grid;grid-template-columns:280px 1fr;gap:20px}",
".gauge{position:relative;width:210px;height:210px;margin:0 auto}.gauge svg{transform:rotate(-90deg)}.gauge .val{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}.gauge .num{font-family:'Playfair Display',Georgia,serif;font-size:54px;line-height:1}.gauge .lbl{font-size:12px;color:var(--muted);letter-spacing:.14em}",
".grade{display:inline-block;margin-top:10px;padding:5px 14px;border-radius:999px;font-weight:700;letter-spacing:.12em;font-size:13px;border:1px solid}",
".g-CRITICAL{color:var(--crit);border-color:var(--crit)}.g-HIGH{color:var(--high);border-color:var(--high)}.g-MODERATE{color:var(--med);border-color:var(--med)}.g-LOW{color:var(--low);border-color:var(--low)}",
".sev{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:6px 0 16px}.sev div{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:10px;text-align:center}.sev b{display:block;font-size:24px}",
".finding{border:1px solid var(--line);border-left:4px solid var(--gold);border-radius:12px;padding:14px 16px;margin:12px 0;background:var(--panel2)}",
".finding.critical{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}.finding.medium{border-left-color:var(--med)}",
".finding h4{margin:0 0 6px;font-size:16px}.tag{font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);margin-left:8px}",
"blockquote{margin:8px 0;padding:8px 12px;border-left:2px solid var(--line);color:#cfc8ba;font-family:Georgia,serif;font-size:14px;background:#11141a}",
".redline{background:#121a14;border:1px dashed #3f6b4c;border-radius:8px;padding:10px 12px;font-size:13.5px;color:#d7ecd9;white-space:pre-wrap}",
".locked{border:1px dashed var(--gold);border-radius:12px;padding:16px;margin-top:14px;background:repeating-linear-gradient(135deg,#1a1d25 0 12px,#181b22 12px 24px)}",
".locked ul{margin:6px 0 0 18px;color:#cfc8ba}",
"pre{background:#0b0d11;border:1px solid var(--line);border-radius:10px;padding:14px;overflow:auto;font-size:12.5px;white-space:pre-wrap}",
".grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:18px}.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px}",
"section{padding:38px 0}h2{font-family:'Playfair Display',Georgia,serif;font-weight:600;font-size:32px;margin:0 0 8px}",
".price{font-family:'Playfair Display',Georgia,serif;font-size:40px;color:var(--gold2)}.price small{font-size:15px;color:var(--muted)}",
".domains{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}.domains div{border:1px solid var(--line);border-radius:10px;padding:12px;background:var(--panel);font-size:13.5px}",
".keybar{display:flex;gap:8px;margin-top:10px}.keybar input{flex:1}",
".unlock{border:1px solid #3f6b4c;background:#121a14;border-radius:12px;padding:14px;margin:14px 0}",
"footer{border-top:1px solid var(--line);padding:26px 0;color:var(--muted);font-size:13px;margin-top:30px}",
".disc{border:1px solid var(--line);border-radius:10px;padding:10px 14px;color:var(--muted);font-size:13px;margin-top:16px}",
"@media(max-width:860px){.hero,.resgrid,.grid3,.grid2{grid-template-columns:1fr}.domains{grid-template-columns:repeat(2,1fr)}h1{font-size:36px}.nav nav{display:none}}",
].join("");

export function renderHomeHtml(env, stats) {
  const packs = stripePacks(env);
  const s = site(env);
  const domains = Object.values(DOMAINS).map((d) => "<div>" + esc(d) + "</div>").join("");
  const samplesJson = JSON.stringify({ saas: SAMPLE_SAAS_MSA, freelance: SAMPLE_FREELANCE }).replace(/</g, "\\u003c");
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
  '<title>ClauseGuard — Contract, MSA, NDA &amp; ToS Risk and Redline Engine</title>' +
  '<meta name="description" content="Instant, zero-retention contract risk scan: ' + DETECTOR_COUNT + ' clause-trap detectors, copy-paste redlines, and a negotiation email. Not legal advice.">' +
  '<link rel="icon" href="/favicon.svg"><link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Playfair+Display:ital,wght@0,600;1,600&family=Inter:wght@400;600;700&display=swap" rel="stylesheet">' +
  '<style>' + CSS + '</style></head><body>' +
  '<header><div class="wrap nav"><div class="brand"><img src="/favicon.svg" alt="">ClauseGuard</div><nav><a href="#scanner">Scanner</a><a href="#pricing">Pricing</a><a href="#agents">AI agents</a><a href="/llms.txt">Docs</a></nav></div></header>' +
  '<main class="wrap">' +
  '<div class="hero"><div><div class="eyebrow">Autonomous contract risk &amp; redlines</div>' +
  '<h1>Find the traps in any contract <em>before</em> you sign.</h1>' +
  '<p class="lead">Paste an MSA, NDA, SOW, contractor agreement, or scan a live SaaS Terms URL. ClauseGuard runs ' + DETECTOR_COUNT + ' deterministic detectors across 10 risk domains and returns a risk score, plain-English impact, copy-paste redlines, and a ready-to-send negotiation email.</p>' +
  '<div class="pills"><span class="pill">Zero retention — text never stored</span><span class="pill">No LLM dependency</span><span class="pill">3 free previews / day</span><span class="pill">Full redlines from $49</span><span class="pill">x402 $0.05 USDC</span></div>' +
  '<div class="disc">' + esc(DISCLAIMER) + '</div></div>' +
  '<div class="card scanner" id="scanner"><div class="tabs"><button class="tab on" id="tabText" type="button">Paste Contract Text</button><button class="tab" id="tabUrl" type="button">Scan Live ToS URL</button></div>' +
  '<div id="paneText"><textarea id="text" placeholder="Paste your contract, MSA, NDA, SOW, or Terms of Service here…"></textarea>' +
  '<div class="samples"><span class="small" style="align-self:center">Try a sample:</span><button class="btn ghost" type="button" id="sSaas">Aggressive SaaS MSA</button><button class="btn ghost" type="button" id="sFree">Freelance IP-Grab Agreement</button></div></div>' +
  '<div id="paneUrl" style="display:none"><input type="url" id="url" placeholder="https://example.com/terms"><p class="small">Public pages only. Private, localhost, and metadata addresses are blocked. If a site renders terms with JavaScript, paste the text instead.</p></div>' +
  '<div class="row"><button class="btn" type="button" id="run">Scan for risks</button><label class="small"><input type="checkbox" id="card"> Create shareable zero-PII scorecard</label><span class="small" id="status"></span></div>' +
  '<div class="keybar"><input type="text" id="key" placeholder="cg_live_ API key (unlocks full redlines)"><button class="btn ghost" type="button" id="saveKey">Use key</button></div>' +
  '</div></div>' +
  '<div id="unlock"></div>' +
  '<section id="result"></section>' +
  '<section><h2>Ten risk domains, ' + DETECTOR_COUNT + ' detectors</h2><p class="small">Liability caps, indemnity, renewals, IP, AI and data rights, pricing, termination, restrictive covenants, disputes, and unilateral changes.</p><div class="domains">' + domains + '</div></section>' +
  '<section id="pricing"><h2>Pricing</h2><p class="small">Free preview shows your risk score and the top 2 red flags. Full reports include every matched clause, copy-paste redline, negotiation fallback, and the negotiation email.</p><div class="grid3" style="margin-top:16px">' +
  '<div class="card"><div class="eyebrow">Free preview</div><div class="price">$0</div><p>3 scans per day. Risk score, grade, severity breakdown, and top 2 findings with redline preview.</p><a class="btn ghost" href="#scanner">Scan now</a></div>' +
  '<div class="card" style="border-color:var(--gold)"><div class="eyebrow">Full Redline Pack</div><div class="price">$49 <small>one-time</small></div><p>5 full contract redline audits, every copy-paste redline, negotiation fallbacks, negotiation emails, and an instant API key.</p>' + (packs.full_redline_49usd.url ? '<a class="btn" data-buy="1" href="' + esc(packs.full_redline_49usd.url) + '">Get the $49 Full Redline Pack</a>' : '') + '</div>' +
  '<div class="card"><div class="eyebrow">Pro Agency / Founder Pack</div><div class="price">$149 <small>one-time</small></div><p>50 full contract redline audits, API key, and a +20% referral credit bonus for you and anyone you refer.</p>' + (packs.pro_149usd.url ? '<a class="btn" data-buy="1" href="' + esc(packs.pro_149usd.url) + '">Get the $149 Pro Pack</a>' : '') + '</div>' +
  '</div><p class="small" style="margin-top:12px">AI agents can pay per full audit: $0.05 USDC via x402 on Solana at <code>/api/x402/audit</code> and <code>/api/x402/url-audit</code>.</p></section>' +
  '<section id="agents"><h2>Built for AI procurement agents</h2><div class="grid2">' +
  '<div class="card"><b>MCP (Streamable HTTP)</b><pre>{"mcpServers":{"clauseguard":{"url":"' + s + '/mcp"}}}</pre><p class="small">Tools: clauseguard_audit_contract, clauseguard_audit_url. Paid: ' + s + '/paid/mcp</p></div>' +
  '<div class="card"><b>x402 pay-per-call</b><pre>curl -X POST ' + s + '/api/x402/audit \\\n  -H "Content-Type: application/json" \\\n  -H "PAYMENT-SIGNATURE: &lt;solana_tx_signature&gt;" \\\n  -d \'{"text":"..."}\'</pre></div>' +
  '<div class="card"><b>A2A</b><pre>POST ' + s + '/a2a\n{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","messageId":"m1","parts":[{"kind":"text","text":"https://example.com/terms"}]}}}\n\nAgent card: ' + s + '/.well-known/agent.json</pre></div>' +
  '<div class="card"><b>OpenAPI &amp; discovery</b><p class="small"><a href="/openapi.json">openapi.json</a> · <a href="/.well-known/x402">/.well-known/x402</a> · <a href="/llms.txt">/llms.txt</a> · <a href="/.well-known/mcp.json">MCP server card</a></p><p class="small">Anonymous usage: ' + (stats?.audits || 0) + ' text audits · ' + (stats?.url_audits || 0) + ' URL audits · ' + (stats?.traps_found || 0) + ' traps flagged.</p></div>' +
  '</div></section>' +
  '</main><footer><div class="wrap">' + esc(DISCLAIMER) + '<br>ClauseGuard by StunList · <a href="https://stunlist.com">stunlist.com</a></div></footer>' +
  '<script>window.CG_SAMPLES=' + samplesJson + ';window.CG_PACKS=' + JSON.stringify({ full: packs.full_redline_49usd.url, pro: packs.pro_149usd.url }) + ';<\/script>' +
  '<script>' + CLIENT_JS + '<\/script></body></html>';
}


export function renderScoreHtml(env, card) {
  const color = { CRITICAL: "#e2574c", HIGH: "#e8954a", MODERATE: "#d9c26a", LOW: "#6fbf8a" }[card.grade] || "#d4a64a";
  const sev = card.severity_counts || {};
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ClauseGuard Scorecard — ' + esc(card.grade) + ' ' + card.risk_score + '/100</title><link rel="icon" href="/favicon.svg"><style>' + CSS + '</style></head><body><main class="wrap" style="padding-top:40px;max-width:760px">' +
  '<div class="brand" style="margin-bottom:18px"><img src="/favicon.svg" alt="" style="width:34px">ClauseGuard Scorecard</div>' +
  '<div class="card"><div class="eyebrow">Zero-PII contract risk scorecard</div>' +
  '<h1 style="color:' + color + ';margin-bottom:4px">' + card.risk_score + '<span style="font-size:22px;color:var(--muted)"> / 100</span></h1><span class="grade g-' + esc(card.grade) + '">' + esc(card.grade) + '</span>' +
  '<p class="small">Contract type: ' + esc(card.contract_type) + ' · Source: ' + esc(card.source_domain_or_label) + ' · Issued ' + esc(card.created_at) + '</p>' +
  '<div class="sev"><div><b style="color:var(--crit)">' + (sev.critical || 0) + '</b><span class="small">Critical</span></div><div><b style="color:var(--high)">' + (sev.high || 0) + '</b><span class="small">High</span></div><div><b style="color:var(--med)">' + (sev.medium || 0) + '</b><span class="small">Medium</span></div></div>' +
  '<p><b>Risk domains flagged:</b> ' + (card.domains_flagged?.length ? card.domains_flagged.map(esc).join(", ") : "None") + '</p>' +
  '<p class="small">This scorecard stores only numeric scores and domain names. No contract text, party names, or personal information is stored.</p>' +
  '<p><img alt="ClauseGuard badge" src="/api/badge.svg?id=' + esc(card.id) + '"></p>' +
  '<a class="btn" href="/">Scan your own contract</a><div class="disc">' + esc(DISCLAIMER) + '</div></div></main></body></html>';
}

export function renderNotFoundHtml(env, id) {
  return '<!doctype html><html><head><meta charset="utf-8"><title>Scorecard not found</title><style>' + CSS + '</style></head><body><main class="wrap" style="padding-top:60px"><div class="card"><h2>Scorecard not found</h2><p class="small">No scorecard with id ' + esc(id) + '.</p><a class="btn" href="/">Go to ClauseGuard</a></div></main></body></html>';
}

export function renderBadgeSvg(card) {
  const label = "clauseguard";
  const value = card ? card.grade + " " + card.risk_score + "/100" : "unknown";
  const color = card ? ({ CRITICAL: "#e2574c", HIGH: "#e8954a", MODERATE: "#b89b3e", LOW: "#4f9d6a" }[card.grade] || "#555") : "#555";
  const lw = 92, vw = 12 + value.length * 7;
  return '<svg xmlns="http://www.w3.org/2000/svg" width="' + (lw + vw) + '" height="22" role="img" aria-label="' + label + ": " + esc(value) + '"><rect width="' + lw + '" height="22" fill="#161920"/><rect x="' + lw + '" width="' + vw + '" height="22" fill="' + color + '"/><g fill="#fff" font-family="Verdana,Geneva,sans-serif" font-size="11"><text x="8" y="15" fill="#f1d28a">' + label + '</text><text x="' + (lw + 6) + '" y="15">' + esc(value) + '</text></g></svg>';
}
