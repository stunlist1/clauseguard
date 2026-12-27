# ClauseGuard — Contract, MSA, NDA, SOW & SaaS ToS Risk and Redline Engine
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-stunlist1-clauseguard-7ce649c0/badge.svg)](https://www.tensorblock.co/mcp/servers/github-stunlist1-clauseguard-7ce649c0)


**Live app & API:** [https://clauseguard.stunlist.com](https://clauseguard.stunlist.com)  
**MCP endpoint (Streamable HTTP):** `https://clauseguard.stunlist.com/mcp`  
**OpenAPI 3.1:** [openapi.json](https://clauseguard.stunlist.com/openapi.json) · **A2A agent card:** [agent.json](https://clauseguard.stunlist.com/.well-known/agent.json) · **x402:** [.well-known/x402](https://clauseguard.stunlist.com/.well-known/x402) · **LLM guide:** [llms.txt](https://clauseguard.stunlist.com/llms.txt)  
**Official MCP Registry:** [com.stunlist.hub/clauseguard](https://registry.modelcontextprotocol.io/v0/servers/com.stunlist.hub%2Fclauseguard/versions/latest)

ClauseGuard is a zero-retention, deterministic contract risk and redline engine for founders, agencies, legal-ops teams, and AI procurement agents. It checks pasted contract text or a live public Terms of Service / MSA URL against 49 clause-trap detectors in 10 risk domains.

> Automated commercial clause risk analysis and negotiation prep — not legal advice and does not create an attorney-client relationship.

## Risk domains

1. Liability & Caps — uncapped liability, one-sided or missing consequential-damages waiver, super-cap carve-outs, low vendor caps
2. Indemnification — broad one-sided indemnity, uncapped indemnity, defense-control traps, indemnity for the other party's negligence
3. Auto-Renewal & Lock-In — auto-renewal, 60/90/120-day notice windows, multi-year lock-in, non-refundable payments, early termination fees
4. IP & Ownership — work-for-hire without background-IP carve-out, perpetual licenses to content/feedback, ownership before full payment
5. AI & Data Rights — AI/ML training on customer data, data sharing/selling, no deletion on termination, missing or slow breach notice
6. Pricing & Payment — unilateral price increases, Net-60/90/120, punitive late fees, audit overreach
7. Termination & Suspension — termination for convenience without refund, suspension without cure, no termination for cause
8. Restrictive Covenants — non-compete, non-solicit over 12 months, exclusivity, MFN
9. Dispute & Jurisdiction — binding arbitration, class-action waiver, distant/foreign venue, one-sided fee shifting, shortened claims periods, jury waiver
10. Unilateral Modification — terms changeable at any time, continued-use acceptance, changeable incorporated policies, order-of-precedence traps

## Output

- `risk_score` 0–100 (higher = riskier) and `grade`: LOW, MODERATE, HIGH, CRITICAL
- Severity counts (critical / high / medium) and domains flagged
- `estimated_lawyer_review_saved_usd`: a typical market benchmark range, not a quote
- **Free preview** (3/day per IP): top 2 findings with matched excerpt, plain-English explanation, and redline preview, plus the locked count
- **Full report** (API key or x402): every finding with matched excerpt, severity, domain, commercial impact, copy-paste redline, negotiation fallback, and a ready-to-send negotiation email
- Optional shareable scorecard `/score/<id>` storing only id, created_at, contract_type, source_domain_or_label, risk_score, grade, severity_counts, domains_flagged — no contract text, party names, or PII

## Quick REST example

```bash
# Free preview
curl -s -X POST https://clauseguard.stunlist.com/api/audit \
  -H "Content-Type: application/json" \
  -d '{"text":"Provider may terminate this Agreement for convenience at any time. All fees are non-refundable. This Agreement will automatically renew unless Customer gives notice at least ninety (90) days prior. Provider may use Customer Data to train its machine learning models."}'

# Live public ToS URL (SSRF-protected)
curl -s -X POST https://clauseguard.stunlist.com/api/url-audit \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com/terms","scorecard":true}'

# Full report with an API key
curl -s -X POST https://clauseguard.stunlist.com/api/audit \
  -H "Content-Type: application/json" -H "X-API-Key: cg_live_..." \
  -d '{"text":"..."}'
```

## MCP tools

- `clauseguard_audit_contract`
- `clauseguard_audit_url`

`/mcp` returns a free preview unless a `cg_live_` API key is sent. `/paid/mcp` returns the full report and requires x402 payment ($0.05 USDC) or an API key.

## Agents

- MCP: `POST https://clauseguard.stunlist.com/mcp`
- Paid MCP: `POST https://clauseguard.stunlist.com/paid/mcp`
- A2A: `POST https://clauseguard.stunlist.com/a2a` (`message/send`, `tasks/send`)
- x402: `/api/x402/audit` and `/api/x402/url-audit` return HTTP 402 until paid with $0.05 USDC (50000 micro-USDC) on Solana

## Pricing

- Free preview: 3 audits/day per IP
- x402: $0.05 USDC per full audit
- [ClauseGuard Full Redline Pack — $49](https://buy.stripe.com/4gMeVc3Ple21dPg4kg0Fi0g): 5 full redline audits + instant API key
- [ClauseGuard Pro Agency / Founder Pack — $149](https://buy.stripe.com/fZubJ03Pl2jj26y1840Fi0h): 50 full redline audits + API key + referral code

Every `cg_live_` key gets a `ref_...` code. When a new buyer uses it, both sides receive +20% bonus audit credits.

## Zero retention

Contract text is analyzed in memory and discarded. KV stores only anonymous aggregate counters, API key credit balances, redeemed payment signatures, and optional zero-PII scorecards.

## License

MIT
