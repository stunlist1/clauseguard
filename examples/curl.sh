#!/bin/sh
# Free preview
curl -s -X POST https://clauseguard.stunlist.com/api/audit -H 'Content-Type: application/json' -d '{"text":"This Agreement will automatically renew unless Customer provides written notice of non-renewal at least ninety (90) days prior to the end of the term. All fees are non-refundable."}'

# x402 full report challenge (HTTP 402, 0.05 USDC)
curl -s -i -X POST https://clauseguard.stunlist.com/api/x402/audit -H 'Content-Type: application/json' -d '{"text":"...contract text..."}'

# MCP tools/list
curl -s -X POST https://clauseguard.stunlist.com/mcp -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
