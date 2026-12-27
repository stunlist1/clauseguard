// ClauseGuard deterministic contract / MSA / NDA / SOW / SaaS ToS clause risk engine.
// Pure regex + heuristics. No LLM. Contract text is processed in memory only and never stored.

export const DISCLAIMER = "Automated commercial clause risk analysis and negotiation prep — not legal advice and does not create an attorney-client relationship.";

export const DOMAINS = {
  liability: "Liability & Caps",
  indemnity: "Indemnification",
  renewal: "Auto-Renewal & Lock-In",
  ip: "IP & Ownership",
  ai_data: "AI & Data Rights",
  pricing: "Pricing & Payment",
  termination: "Termination & Suspension",
  restrictive: "Restrictive Covenants",
  dispute: "Dispute & Jurisdiction",
  modification: "Unilateral Modification",
};

export const MAX_TEXT_CHARS = 400000;

export async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const NUM_WORDS = { one: 1, two: 2, three: 3, four: 4, five: 5, six: 6, seven: 7, eight: 8, nine: 9, ten: 10, eleven: 11, twelve: 12, eighteen: 18, twenty: 20, "twenty-four": 24, thirty: 30, "thirty-six": 36, forty: 40, "forty-five": 45, sixty: 60, ninety: 90, "one hundred twenty": 120, "one hundred eighty": 180 };

function numOf(s) {
  if (s == null) return null;
  const t = String(s).toLowerCase().trim();
  if (/^\d+$/.test(t)) return parseInt(t, 10);
  return NUM_WORDS[t] ?? null;
}

const N = "(\\d{1,3}|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|eighteen|twenty|twenty-four|thirty|thirty-six|forty|forty-five|sixty|ninety|one hundred twenty|one hundred eighty)(?:\\s*\\(\\d{1,3}\\))?";

export function normalize(raw) {
  let s = String(raw || "");
  s = s.replace(/\r\n?/g, "\n");
  s = s.replace(/[\u2018\u2019\u201A\u2032]/g, "'").replace(/[\u201C\u201D\u201E\u2033]/g, '"').replace(/[\u2013\u2014]/g, "-").replace(/\u00a0/g, " ");
  s = s.replace(/\s+/g, " ");
  return s;
}

export function htmlToText(html) {
  let s = String(html || "");
  s = s.replace(/<!--[\s\S]*?-->/g, " ");
  s = s.replace(/<(script|style|noscript|svg|template|iframe)\b[\s\S]*?<\/\1>/gi, " ");
  s = s.replace(/<\/?(p|div|br|li|ul|ol|h[1-6]|section|article|tr|td|th|table|header|footer|blockquote|pre|hr)\b[^>]*>/gi, "\n");
  s = s.replace(/<[^>]+>/g, " ");
  s = s.replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/&lt;/gi, "<").replace(/&gt;/gi, ">").replace(/&quot;/gi, '"').replace(/&#0?39;|&apos;|&rsquo;|&#8217;/gi, "'").replace(/&#8220;|&#8221;|&ldquo;|&rdquo;/gi, '"');
  s = s.replace(/&#(\d+);/g, (_, n) => { try { return String.fromCodePoint(parseInt(n, 10)); } catch { return " "; } });
  s = s.replace(/&[a-z]+;/gi, " ");
  return s;
}

function excerptAround(text, idx, len) {
  const start = Math.max(0, idx - 110);
  const end = Math.min(text.length, idx + len + 140);
  let ex = text.slice(start, end).trim();
  if (start > 0) ex = "…" + ex;
  if (end < text.length) ex = ex + "…";
  return ex.length > 420 ? ex.slice(0, 417) + "…" : ex;
}

function sentenceAround(text, idx, len) {
  let start = idx;
  while (start > 0 && !/[.;]\s/.test(text.slice(start - 2, start)) && idx - start < 600) start--;
  let end = idx + len;
  while (end < text.length && !/[.;](\s|$)/.test(text.slice(end, end + 2)) && end - idx - len < 600) end++;
  return text.slice(start, Math.min(text.length, end + 1));
}

function periodCheck(minMonths) {
  return (m) => {
    const t = m[0].toLowerCase();
    const mm = t.match(/\b(\d{1,3}|one|two|three|six|twelve|eighteen|twenty-four|thirty-six)\s*\(?\d*\)?\s*(months?|years?)\b/);
    if (!mm) return /\b(any|all)\s+(customer|client|employee)s?\b/.test(t);
    const n = numOf(mm[1]);
    if (n === null) return false;
    const months = /year/.test(mm[2]) ? n * 12 : n;
    return months > minMonths;
  };
}

export const DETECTORS = [
  // 1. Liability & Caps
  { id: "LIAB-01", domain: "liability", severity: "critical", title: "Uncapped customer liability",
    patterns: [/\b(customer|client|contractor|you|licensee|subscriber)('s)?\s+(aggregate\s+)?liability\s+(shall|will)\s+not\s+be\s+(limited|capped|subject)/i, /\b(customer|client|you|licensee)\b[^.;]{0,60}\b(unlimited|uncapped)\s+liabilit/i, /\bliability\s+of\s+(the\s+)?(customer|client|contractor|licensee)\b[^.;]{0,60}\bnot\s+be\s+(limited|subject\s+to\s+any\s+(cap|limitation))/i],
    explanation: "The customer or contractor side carries unlimited exposure while the other side is typically capped. A single dispute can exceed the contract value many times over.",
    redline: "Each party's aggregate liability arising out of or relating to this Agreement shall not exceed the fees paid or payable in the twelve (12) months preceding the claim. Any carve-outs from this cap shall apply equally to both parties.",
    fallback: "If carve-outs are required (e.g., payment obligations), limit them to fees actually owed and cap everything else at 12 months of fees." },
  { id: "LIAB-02", domain: "liability", severity: "high", title: "No mutual waiver of consequential damages", type: "absence", minChars: 1200,
    patterns: [/\bconsequential\b/i, /\bindirect\b[^.;]{0,40}\bdamages\b/i, /\blost\s+profits\b/i, /\bspecial,?\s+incidental\b/i],
    explanation: "The agreement never excludes indirect or consequential damages (lost profits, business interruption). Without a mutual waiver, either party can pursue open-ended downstream losses.",
    redline: "In no event shall either party be liable for any indirect, incidental, special, consequential, or punitive damages, or for lost profits, revenue, or data, whether in contract, tort, or otherwise, even if advised of the possibility.",
    fallback: "Accept carve-outs from the waiver only for breach of confidentiality, IP infringement, and gross negligence, applied mutually." },
  { id: "LIAB-03", domain: "liability", severity: "high", title: "One-sided consequential damages waiver",
    patterns: [/\b(provider|vendor|company|supplier|licensor|client)\b[^.;]{0,40}\bshall\s+not\s+be\s+liable\s+for\s+(any\s+)?(indirect|consequential|incidental|special|punitive)/i, /\bin\s+no\s+event\s+(shall|will)\s+(the\s+)?(provider|vendor|company|supplier|licensor|client)\b[^.;]{0,40}\bliable\s+for\s+(any\s+)?(indirect|consequential)/i],
    check: (m, s, full) => !/\b(neither|either|each)\s+party\b[^.;]{0,80}(indirect|consequential)/i.test(full),
    explanation: "Only one party is protected from indirect and consequential damages. The other party remains exposed to the same category of losses.",
    redline: "In no event shall either party be liable to the other for indirect, incidental, special, consequential, or punitive damages, including lost profits.",
    fallback: "Make the waiver mutual; if exceptions are needed, they should apply to both parties." },
  { id: "LIAB-04", domain: "liability", severity: "high", title: "Broad super-cap carve-outs",
    patterns: [/\b(limitations?|cap)\b[^.;]{0,60}\b(in\s+this\s+section\s+)?(shall\s+)?not\s+apply\s+to\b[^.;]{0,160}\b(customer'?s?|client'?s?|your)\s+(indemnif|breach|obligation|payment)/i, /\bexcept\s+(for|with\s+respect\s+to)\b[^.;]{0,120}\b(customer'?s?|your)\s+(indemnification|breach\s+of\s+(confidentiality|acceptable))/i],
    explanation: "Carve-outs remove the liability cap for customer obligations (often indemnity or acceptable-use breaches), quietly recreating uncapped exposure.",
    redline: "The limitations in this Section apply to all claims except a party's fraud, willful misconduct, or gross negligence, and any carve-outs shall apply equally to both parties and be subject to a super-cap of two (2) times the fees paid in the prior twelve (12) months.",
    fallback: "If carve-outs stay, add a super-cap (e.g., 2x annual fees) and make them mutual." },
  { id: "LIAB-05", domain: "liability", severity: "high", title: "Low vendor liability cap",
    patterns: [/\bliability\s+(shall|will)\s+not\s+exceed\b[^.;]{0,80}\b(fees\s+paid\s+(by\s+(customer|you)\s+)?(in|during)\s+the\s+(one|two|1|2)\s*(\(\d\))?\s*months?|\$\s?(1|10|50|100|250|500)(\.00)?\b)/i, /\bliability\s+(shall|will)\s+(be\s+)?limited\s+to\s+(\$\s?(1|10|50|100|250|500)(\.00)?|the\s+fees\s+paid\s+[^.;]{0,30}(one|1)\s*(\(\d\))?\s*month)/i],
    explanation: "The vendor's maximum liability is limited to a token dollar amount or less than three months of fees, far below the harm a service failure or data loss could cause.",
    redline: "Provider's aggregate liability shall not exceed the greater of (a) the fees paid or payable by Customer in the twelve (12) months preceding the claim or (b) USD $100,000, with a higher super-cap for data breach and confidentiality claims.",
    fallback: "Push for at least 12 months of fees, and a higher super-cap for data breaches and IP infringement." },
  { id: "LIAB-06", domain: "liability", severity: "medium", title: "All warranties disclaimed with no remedy",
    patterns: [/\bas[\s-]is\b[^.;]{0,40}\bas[\s-]available\b/i, /\bdisclaims?\s+(all|any\s+and\s+all)\s+(warranties|representations)/i],
    check: (m, s, full) => !/\b(service\s+credits?|service\s+levels?|SLA)\b/i.test(full),
    explanation: "The service is provided 'as is' with all warranties disclaimed and no service-level or credit remedy, so the customer pays even when the service fails.",
    redline: "Provider warrants that the Services will perform materially in accordance with the Documentation. If Provider fails to meet this warranty, Customer may terminate the affected Services and receive a pro-rata refund of prepaid, unused fees.",
    fallback: "Ask for a service-level commitment with credits, or at minimum a termination-for-breach refund right." },

  // 2. Indemnification
  { id: "INDEM-01", domain: "indemnity", severity: "critical", title: "Broad one-sided customer indemnification",
    patterns: [/\b(customer|client|contractor|you|licensee)\s+(shall|will|agrees?\s+to)\s+(indemnify|defend)\b/i, /\byou\s+agree\s+to\s+(indemnify|defend)/i],
    check: (m, s, full) => !/\b(provider|vendor|company|we|licensor)\s+(shall|will|agrees?\s+to)\s+(indemnify|defend)/i.test(full) || /\bany\s+and\s+all\s+claims\b/i.test(s),
    explanation: "The customer or contractor must indemnify the other side, often for any and all claims, while receiving no reciprocal protection.",
    redline: "Customer shall indemnify Provider against third-party claims to the extent arising from Customer's unlawful use of the Services. Provider shall indemnify Customer against third-party claims alleging that the Services infringe any intellectual property right, and against claims arising from Provider's breach of its data protection obligations.",
    fallback: "Narrow the indemnity to third-party claims caused by unlawful use, and require a mutual IP and data-breach indemnity." },
  { id: "INDEM-02", domain: "indemnity", severity: "high", title: "Uncapped indemnity",
    patterns: [/\bindemnif\w*\b[^.;]{0,200}\b(without\s+limitation|unlimited|not\s+subject\s+to\s+(the\s+)?(limitation|cap))\b/i, /\b(limitations?|cap)\b[^.;]{0,60}\bnot\s+apply\s+to\b[^.;]{0,80}\bindemnif/i],
    explanation: "Indemnity obligations are unlimited or sit outside the liability cap, so a single third-party claim can create open-ended exposure.",
    redline: "Each party's indemnification obligations shall be subject to a super-cap equal to two (2) times the fees paid or payable under this Agreement in the twelve (12) months preceding the claim, except in cases of fraud or willful misconduct.",
    fallback: "Accept uncapped IP indemnity from the vendor (it protects you) but cap your own indemnity obligations." },
  { id: "INDEM-03", domain: "indemnity", severity: "medium", title: "Defense-control trap",
    patterns: [/\bshall\s+not\s+settle\s+any\s+(claim|matter)\b[^.;]{0,100}\bwithout\b/i, /\b(sole|exclusive)\s+control\s+(of|over)\s+the\s+(defense|defence|settlement)/i],
    explanation: "Settlement requires the other side's consent or one party controls the defense and settlement, which can force the indemnifying party to fund a settlement it did not choose.",
    redline: "The indemnifying party shall control the defense and settlement of any indemnified claim, provided that no settlement imposing any obligation or admission on the indemnified party shall be made without its prior written consent, not to be unreasonably withheld.",
    fallback: "Require that consent to settlement not be unreasonably withheld, and that the indemnifying party may select counsel." },
  { id: "INDEM-04", domain: "indemnity", severity: "high", title: "Indemnity covering the other party's own negligence",
    patterns: [/\bindemnif\w*\b[^.;]{0,250}\b(regardless\s+of\s+whether\s+caused\s+by|whether\s+or\s+not\s+caused\s+by|even\s+if\s+caused\s+by|including)\s+(the\s+)?negligence\s+of\s+(the\s+)?(provider|vendor|company|client|indemnified)/i],
    explanation: "The indemnifying party covers losses even when caused by the indemnified party's own negligence, shifting that party's risk across.",
    redline: "Indemnification obligations shall not apply to the extent a claim arises from the indemnified party's negligence, willful misconduct, or breach of this Agreement.",
    fallback: "Add a carve-out for claims caused by the other party's negligence or breach." },

  // 3. Auto-Renewal & Lock-In
  { id: "RENEW-01", domain: "renewal", severity: "high", title: "Automatic renewal trap",
    patterns: [/\bautomatically\s+renew/i, /\brenew(s|ed)?\s+automatically\b/i, /\bauto-?renew(al|s)?\b/i],
    explanation: "The contract renews automatically unless notice is given, which can lock the customer into another full term by default.",
    redline: "This Agreement shall renew only upon Customer's written confirmation. Provider shall notify Customer at least sixty (60) days before the end of the then-current term of the upcoming renewal and any price change.",
    fallback: "If auto-renewal stays, require a reminder notice 30-60 days before the cancellation deadline and allow cancellation by email." },
  { id: "RENEW-02", domain: "renewal", severity: "high", title: "Long cancellation notice window (60+ days)",
    patterns: [new RegExp("\\bnotice\\b[^.;]{0,60}\\bat\\s+least\\s+" + N + "\\s*days?\\s+(prior|before|in\\s+advance)", "i"), new RegExp("\\b" + N + "\\s*days?'?\\s+(prior\\s+)?written\\s+notice\\b[^.;]{0,80}\\b(renew|terminat|cancel)", "i"), new RegExp("\\bnotice\\s+of\\s+(non-?renewal|termination|cancellation)\\b[^.;]{0,60}\\b" + N + "\\s*days?", "i")],
    check: (m) => { const g = m.slice(1).find((x) => x && numOf(x) !== null); const n = numOf(g); return n !== null && n >= 60 && n <= 365; },
    explanation: "Non-renewal or cancellation requires 60, 90, or more days' notice, so a missed deadline silently extends the commitment.",
    redline: "Either party may elect not to renew by giving written notice at least thirty (30) days before the end of the then-current term.",
    fallback: "Negotiate the notice window down to 30 days and require the vendor to send a renewal reminder." },
  { id: "RENEW-03", domain: "renewal", severity: "medium", title: "Multi-year lock-in",
    patterns: [new RegExp("\\b(initial|minimum)\\s+(term|commitment|period)\\s+(shall\\s+be\\s+|is\\s+|of\\s+)" + N + "\\s*(years?|months?)\\b", "i"), /\bnon-?cancell?able\b/i],
    check: (m) => {
      const t = m[0].toLowerCase();
      if (/non-?cancell?able/.test(t)) return true;
      const mm = t.match(/\b(\d{1,3}|one|two|three|four|five|twelve|twenty-four|thirty-six)\s*(\(\d+\))?\s*(years?|months?)\b/);
      if (!mm) return false;
      const n = numOf(mm[1]);
      if (n === null) return false;
      return /year/.test(mm[3]) ? n >= 2 : n >= 24;
    },
    explanation: "A multi-year or non-cancellable minimum term locks in spend even if the service underperforms or business needs change.",
    redline: "The initial term shall be twelve (12) months. Customer may terminate for convenience after the first six (6) months upon sixty (60) days' written notice, with a pro-rata refund of prepaid fees.",
    fallback: "Ask for annual pricing without a multi-year commitment, or a termination-for-convenience right after year one." },
  { id: "RENEW-04", domain: "renewal", severity: "high", title: "Non-refundable payments",
    patterns: [/\bnon-?refundable\b/i, /\bno\s+refunds?\s+(will|shall)\s+be\b/i],
    explanation: "Payments are non-refundable, so unused value is lost if the other party breaches, discontinues the service, or the agreement ends early.",
    redline: "Fees are non-refundable except that, upon termination by Customer for Provider's breach or by Provider for convenience, Provider shall refund all prepaid fees for the unused portion of the term on a pro-rata basis.",
    fallback: "At minimum, secure pro-rata refunds when the customer terminates for the vendor's breach." },
  { id: "RENEW-05", domain: "renewal", severity: "medium", title: "Early termination fee or acceleration",
    patterns: [/\bearly\s+termination\s+(fee|charge|penalty)\b/i, /\b(remaining|outstanding)\s+fees\b[^.;]{0,60}\b(for\s+the\s+remainder|become\s+(immediately\s+)?due|accelerat)/i],
    explanation: "Ending the contract early triggers a penalty or makes all remaining fees immediately due, which magnifies lock-in.",
    redline: "Upon early termination, the terminating party shall pay only for services rendered through the effective termination date, and any prepaid fees for the unused period shall be refunded.",
    fallback: "Cap any early termination fee at a small percentage of remaining fees, and waive it for termination for cause." },

  // 4. IP & Ownership
  { id: "IP-01", domain: "ip", severity: "critical", title: "Work-for-hire / IP assignment without background-IP carve-out",
    patterns: [/\bwork\s+(made\s+)?for\s+hire\b/i, /\bassigns?\s+to\s+(the\s+)?(client|company|customer)\s+all\s+(right|rights)/i, /\bhereby\s+assigns?\b[^.;]{0,60}\ball\s+(right,?\s+title)/i],
    check: (m, s, full) => !/\b(background\s+(ip|intellectual\s+property|technology)|pre-?existing\s+(ip|intellectual\s+property|materials|work))/i.test(full),
    explanation: "All work product is assigned or deemed work-for-hire, and nothing carves out the creator's pre-existing tools, code, templates, or know-how, which could transfer background IP unintentionally.",
    redline: "Contractor assigns to Client all right, title, and interest in the Deliverables upon full payment. Contractor retains all rights in its Background IP (tools, code, templates, and know-how developed before or independently of this Agreement) and grants Client a non-exclusive, perpetual license to use any Background IP embedded in the Deliverables solely as part of the Deliverables.",
    fallback: "Add an explicit Background IP definition and license-back, even if the assignment language stays." },
  { id: "IP-02", domain: "ip", severity: "high", title: "Perpetual, irrevocable license to customer content or feedback",
    patterns: [/\bperpetual,?\s+(irrevocable,?\s+)?(worldwide,?\s+)?(royalty-?free,?\s+)?licen[cs]e\b[^.;]{0,120}\b(customer\s+data|content|feedback|materials|submissions)/i, /\b(customer\s+data|feedback|content)\b[^.;]{0,80}\bperpetual\b/i],
    explanation: "The vendor gets a perpetual, irrevocable right to use customer content or feedback, which can outlive the contract and allow uses the customer never intended.",
    redline: "Customer grants Provider a limited, non-exclusive license to host and process Customer Data solely to provide the Services during the term. Provider may use Feedback without obligation, but shall not identify Customer or disclose Customer Confidential Information in doing so.",
    fallback: "Limit the license to providing the services during the term, and exclude confidential information from any feedback license." },
  { id: "IP-03", domain: "ip", severity: "high", title: "Ownership of deliverables transfers before full payment",
    patterns: [/\bupon\s+(creation|delivery|completion)\b[^.;]{0,80}\b(ownership|title|rights?)\b/i, /\b(deliverables|work\s+product)\b[^.;]{0,80}\b(shall\s+be|are)\s+(the\s+)?(sole\s+)?property\s+of\s+(the\s+)?(client|company|customer)\b/i],
    check: (m, s, full) => !/\b(upon|subject\s+to)\s+(receipt\s+of\s+)?full\s+payment\b/i.test(full),
    explanation: "Ownership passes on creation or delivery rather than on full payment, so the client can own the work even if it never pays.",
    redline: "Ownership of the Deliverables shall transfer to Client only upon Contractor's receipt of full payment for the applicable Deliverables. Until then, Client receives a limited license to evaluate the Deliverables.",
    fallback: "Tie transfer to payment of each milestone if full-payment timing is disputed." },
  { id: "IP-04", domain: "ip", severity: "medium", title: "Moral rights waiver",
    patterns: [/\bwaives?\s+(all\s+|any\s+)?moral\s+rights\b/i],
    explanation: "The creator waives moral rights, which can affect attribution and the right to object to derogatory changes to the work.",
    redline: "To the extent permitted by law, Contractor waives moral rights in the Deliverables only as necessary for Client's use of the Deliverables as contemplated by this Agreement, and Client shall credit Contractor where customary.",
    fallback: "Limit the waiver to uses contemplated by the agreement." },
  { id: "IP-05", domain: "ip", severity: "medium", title: "Customer data usable for any purpose",
    patterns: [/\b(customer\s+data|your\s+data|feedback)\b[^.;]{0,80}\bfor\s+any\s+(purpose|and\s+all\s+purposes)\b/i, /\buse\b[^.;]{0,40}\b(customer\s+data|your\s+content)\b[^.;]{0,60}\bfor\s+(its|our)\s+own\s+(business\s+)?purposes\b/i],
    explanation: "Customer data or feedback may be used for any purpose, beyond providing the service.",
    redline: "Provider shall process Customer Data solely to provide and support the Services for Customer and shall not use Customer Data for any other purpose without Customer's prior written consent.",
    fallback: "Permit only aggregated, anonymized usage statistics that cannot identify the customer." },

  // 5. AI & Data Rights
  { id: "DATA-01", domain: "ai_data", severity: "critical", title: "Right to train AI/ML models on customer data",
    patterns: [/\btrain\w*\b[^.;]{0,80}\b(machine\s+learning|artificial\s+intelligence|AI|ML|models?)\b/i, /\b(machine\s+learning|artificial\s+intelligence)\s+models?\b[^.;]{0,60}\b(customer\s+data|your\s+data|inputs)/i],
    check: (m, s) => !/\b(will|shall|does|do)\s+not\s+(use|train)\b/i.test(s) && !/\bnot\s+use\b[^.;]{0,60}\btrain/i.test(s),
    explanation: "The vendor may train AI or machine-learning models on customer data, which can leak confidential information into models and undermine data ownership.",
    redline: "Provider shall not use Customer Data, inputs, or outputs to train, fine-tune, or improve any artificial intelligence or machine-learning model, except with Customer's prior written opt-in consent, which Customer may revoke at any time.",
    fallback: "If model improvement is essential, limit it to aggregated, de-identified telemetry and give the customer an opt-out." },
  { id: "DATA-02", domain: "ai_data", severity: "critical", title: "Broad data-sharing or selling rights",
    patterns: [/\b(sell|rent|monetize)\b[^.;]{0,40}\b(customer|your|personal|user)\s+(data|information)\b/i, /\bshare\s+(customer\s+data|your\s+data|personal\s+(data|information))\s+with\b[^.;]{0,80}\b(partners|advertisers|third\s+part(y|ies)|affiliates)\b/i],
    check: (m, s) => !/\b(do|does|will|shall)\s+not\s+(sell|share|rent)\b/i.test(s),
    explanation: "Customer or personal data may be sold, rented, or shared with third parties or partners, potentially for marketing.",
    redline: "Provider shall not sell, rent, or share Customer Data or personal data with third parties for their own purposes. Provider may disclose data to subprocessors only as needed to provide the Services and under written confidentiality and data protection obligations no less protective than this Agreement.",
    fallback: "Require a subprocessor list, notice of changes, and a right to object." },
  { id: "DATA-03", domain: "ai_data", severity: "high", title: "No deletion or return of data on termination", type: "absence", minChars: 1500,
    patterns: [/\b(delete|deletion|destroy|destruction|return)\b[^.;]{0,80}\b(customer\s+data|your\s+data|confidential\s+information|personal\s+data|client\s+data)\b/i, /\b(customer\s+data|your\s+data|confidential\s+information|personal\s+data)\b[^.;]{0,80}\b(deleted|returned|destroyed)\b/i],
    appliesIf: (full) => /\b(data|confidential)\b/i.test(full),
    explanation: "The agreement never requires deletion or return of customer or confidential data when the relationship ends, so data can persist indefinitely.",
    redline: "Within thirty (30) days after termination or expiration, Provider shall, at Customer's election, return or securely delete all Customer Data and Confidential Information and certify deletion in writing upon request.",
    fallback: "Allow retention only where required by law, subject to continued confidentiality." },
  { id: "DATA-04", domain: "ai_data", severity: "high", title: "No breach notification commitment", type: "absence", minChars: 1500,
    patterns: [/\b(security\s+(incident|breach)|data\s+breach|personal\s+data\s+breach)\b[^.;]{0,160}\bnotif/i, /\bnotif\w*\b[^.;]{0,120}\b(security\s+(incident|breach)|data\s+breach)\b/i],
    appliesIf: (full) => /\b(data|security|confidential)\b/i.test(full),
    explanation: "There is no commitment to notify of a security breach, leaving the affected party unable to meet its own legal notification duties.",
    redline: "Provider shall notify Customer without undue delay, and in any event within forty-eight (48) hours, after becoming aware of a Security Incident affecting Customer Data, and shall provide timely updates and reasonable cooperation.",
    fallback: "Accept 72 hours if 48 is refused, with ongoing updates." },
  { id: "DATA-05", domain: "ai_data", severity: "medium", title: "Slow breach notification window (over 72 hours)",
    patterns: [new RegExp("\\b(security\\s+(incident|breach)|data\\s+breach)\\b[^.;]{0,160}\\bwithin\\s+" + N + "\\s*(hours?|days?|business\\s+days?)\\b", "i")],
    check: (m) => {
      const t = m[0].toLowerCase();
      const mm = t.match(/within\s+(\d{1,3}|one|two|three|four|five|six|seven|ten|thirty|sixty|ninety)\s*(\(\d+\))?\s*(hours?|days?|business\s+days?)/);
      if (!mm) return false;
      const n = numOf(mm[1]);
      if (n === null) return false;
      return /hour/.test(mm[3]) ? n > 72 : n > 3;
    },
    explanation: "Breach notification is allowed later than 72 hours, which can cause the customer to miss regulatory deadlines such as GDPR's 72-hour notice.",
    redline: "Provider shall notify Customer without undue delay and in no event later than forty-eight (48) hours after becoming aware of a Security Incident affecting Customer Data.",
    fallback: "72 hours is the outer bound most customers should accept." },
  { id: "DATA-06", domain: "ai_data", severity: "medium", title: "Confidentiality survives in perpetuity for one side",
    patterns: [/\bconfidential\w*\b[^.;]{0,80}\bin\s+perpetuity\b/i, /\bperpetual\w*\s+confidentiality\b/i],
    explanation: "Confidentiality obligations last forever for one party, creating indefinite compliance risk.",
    redline: "Confidentiality obligations shall survive for three (3) years after termination, except that trade secrets shall be protected for so long as they remain trade secrets under applicable law.",
    fallback: "Five years, with trade secrets protected while they remain secret." },

  // 6. Pricing & Payment
  { id: "PRICE-01", domain: "pricing", severity: "high", title: "Unilateral price increase without cap",
    patterns: [/\b(increase|change|modify|adjust)\s+(the\s+)?(fees|prices|pricing|rates)\b[^.;]{0,80}\b(at\s+any\s+time|in\s+its\s+(sole\s+)?discretion|upon\s+renewal|at\s+renewal)\b/i, /\b(fees|prices|pricing)\b[^.;]{0,40}\bsubject\s+to\s+change\b[^.;]{0,60}\b(at\s+any\s+time|without\s+notice)\b/i, /\breserve[s]?\s+the\s+right\s+to\s+(change|increase|modify)\b[^.;]{0,30}\b(fees|prices|pricing)/i],
    check: (m, s) => !/\b(not\s+(to\s+)?exceed|no\s+more\s+than|capped\s+at)\s+\d{1,2}\s?%/i.test(s),
    explanation: "Prices can be raised unilaterally, at renewal or any time, with no cap, which makes total cost unpredictable.",
    redline: "Fees shall remain fixed during the initial term. Any increase at renewal shall not exceed three percent (3%) over the prior term's fees and requires at least sixty (60) days' prior written notice; otherwise Customer may decline to renew.",
    fallback: "Cap increases at CPI or 5%, and allow termination without penalty if an increase exceeds the cap." },
  { id: "PRICE-02", domain: "pricing", severity: "medium", title: "Extended payment terms (Net-60 or longer)",
    patterns: [new RegExp("\\bnet[\\s-]*" + N + "\\b", "i"), new RegExp("\\bwithin\\s+" + N + "\\s*days?\\s+(of|after|from)\\s+(receipt\\s+of\\s+)?(the\\s+)?invoice", "i")],
    check: (m) => { const g = m.slice(1).find((x) => x && numOf(x) !== null); const n = numOf(g); return n !== null && n >= 60 && n <= 180; },
    explanation: "Payment is due 60, 90, or 120 days after invoice, which strains cash flow for the party waiting to be paid.",
    redline: "Undisputed invoices shall be paid within thirty (30) days of receipt.",
    fallback: "Net-45 with a deposit or milestone billing for larger projects." },
  { id: "PRICE-03", domain: "pricing", severity: "medium", title: "Punitive late fees",
    patterns: [/\blate\s+(fee|charge|payment)s?\b[^.;]{0,80}\b\d{1,2}(\.\d+)?\s?%/i, /\binterest\b[^.;]{0,60}\b\d{1,2}(\.\d+)?\s?%\s*(per\s+month|monthly)/i],
    check: (m) => { const p = m[0].match(/(\d{1,2}(\.\d+)?)\s?%/); if (!p) return true; const v = parseFloat(p[1]); return /month/i.test(m[0]) ? v >= 1.5 : v >= 5; },
    explanation: "Late payments attract high fees or monthly interest that compounds into a punitive penalty.",
    redline: "Overdue undisputed amounts may accrue interest at the lesser of 1% per month or the maximum rate permitted by law, beginning only after written notice and a ten (10) day cure period.",
    fallback: "Require notice and a cure period before any late interest applies, and exclude disputed amounts." },
  { id: "PRICE-04", domain: "pricing", severity: "medium", title: "Audit-rights overreach",
    patterns: [/\baudit\b[^.;]{0,120}\b(at\s+any\s+time|without\s+(prior\s+)?notice)\b/i, /\baudit\b[^.;]{0,160}\bat\s+(customer'?s?|your|licensee'?s?)\s+(sole\s+)?(cost|expense)\b/i],
    explanation: "Audits can happen at any time, without notice, or at the customer's expense even when no underpayment is found.",
    redline: "Provider may audit Customer's usage records no more than once per twelve (12) months, on thirty (30) days' written notice, during business hours. Provider bears the audit cost unless the audit reveals an underpayment of more than five percent (5%).",
    fallback: "Limit audits to once a year with notice, and shift costs only for material underpayment." },
  { id: "PRICE-05", domain: "pricing", severity: "medium", title: "One-sided collection costs",
    patterns: [/\b(customer|you|client|contractor)\s+shall\s+pay\s+all\s+costs\s+of\s+collection\b/i],
    explanation: "One party must cover all collection costs, including attorneys' fees, without a reciprocal obligation.",
    redline: "Each party shall bear its own costs, except that a party prevailing in an action to collect undisputed amounts may recover reasonable collection costs.",
    fallback: "Make cost recovery mutual and limited to undisputed amounts." },

  // 7. Termination & Suspension
  { id: "TERM-01", domain: "termination", severity: "high", title: "Termination for convenience by one side",
    patterns: [/\b(provider|vendor|company|client|we|licensor)\s+may\s+terminate\s+this\s+(agreement|subscription)\b[^.;]{0,60}\b(for\s+convenience|at\s+any\s+time|without\s+cause|for\s+any\s+reason)\b/i, /\bwe\s+may\s+(suspend\s+or\s+)?terminate\s+(your\s+(account|access)|this\s+agreement)\b[^.;]{0,60}\b(at\s+any\s+time|for\s+any\s+reason)\b/i],
    check: (m, s) => !/\bpro-?rata\s+refund\b/i.test(s),
    explanation: "One party can walk away for convenience, and nothing guarantees a refund of prepaid fees or payment for work already done.",
    redline: "Provider may terminate for convenience only upon ninety (90) days' written notice and shall refund all prepaid fees for the unused portion of the term. Customer may terminate for convenience upon thirty (30) days' written notice.",
    fallback: "Require longer notice and a pro-rata refund of prepaid fees or payment for work performed." },
  { id: "TERM-02", domain: "termination", severity: "high", title: "Unilateral suspension without cure period",
    patterns: [/\b(suspend|disable)\b[^.;]{0,40}\b(customer'?s?\s+|your\s+)?(access|account|services)\b[^.;]{0,80}\b(immediately|at\s+any\s+time|without\s+(prior\s+)?notice)\b/i, /\bmay\s+suspend\s+(customer'?s?\s+|your\s+)?(access|account)\b/i],
    check: (m, s) => !/\b(cure|opportunity\s+to\s+remedy)\b/i.test(s),
    explanation: "Access can be suspended immediately or without notice, with no chance to cure, which can halt operations.",
    redline: "Provider may suspend the Services only to the extent necessary to address a material breach, security threat, or legal requirement, and only after written notice and at least ten (10) days to cure (except where immediate suspension is required to prevent material harm). Fees shall be credited for any suspension not caused by Customer's breach.",
    fallback: "Limit immediate suspension to security emergencies and require prompt restoration." },
  { id: "TERM-03", domain: "termination", severity: "high", title: "No mutual termination for cause", type: "absence", minChars: 1500,
    patterns: [/\b(customer|client|contractor|either\s+party|you)\s+may\s+terminate\b[^.;]{0,120}\b(breach|cause|cure|insolven)/i, /\bterminate\b[^.;]{0,60}\bfor\s+(material\s+)?breach\b/i, /\beither\s+party\s+may\s+terminate\b/i],
    explanation: "There is no clear right to terminate if the other party materially breaches, so a party may be stuck paying for a failing service or engagement.",
    redline: "Either party may terminate this Agreement for cause if the other party materially breaches and fails to cure within thirty (30) days after written notice. Upon termination for Provider's breach, Provider shall refund prepaid fees for the unused term.",
    fallback: "Add a mutual termination-for-cause clause with a 30-day cure period." },
  { id: "TERM-04", domain: "termination", severity: "medium", title: "Data deleted at termination without export window",
    patterns: [/\b(upon|after|following)\s+termination\b[^.;]{0,120}\b(delete|erase|remove)\b[^.;]{0,60}\b(your|customer)\s+(data|content|account)\b/i],
    check: (m, s) => !/\b(export|retriev|download)\b/i.test(s),
    explanation: "Customer data may be deleted at termination without a window to export it.",
    redline: "For at least thirty (30) days after termination, Provider shall make Customer Data available for export in a commonly used format, and shall delete it thereafter upon request.",
    fallback: "Secure at least a 30-day export window." },

  // 8. Restrictive Covenants
  { id: "RESTR-01", domain: "restrictive", severity: "high", title: "Broad non-compete",
    patterns: [/\bnon-?compet(e|ition)\b/i, /\bshall\s+not\b[^.;]{0,60}\b(directly\s+or\s+indirectly\s+)?compete\s+with\b/i, /\bshall\s+not\b[^.;]{0,80}\bprovide\s+services\s+to\s+any\s+competitor/i],
    explanation: "A non-compete restricts future business or work, often beyond what is needed to protect legitimate interests, and may be unenforceable in some jurisdictions.",
    redline: "Delete the non-compete. Confidentiality and narrowly tailored non-solicitation obligations are sufficient to protect legitimate interests.",
    fallback: "If retained, narrow it to a short period, a named competitor list, and a defined geography, with compensation." },
  { id: "RESTR-02", domain: "restrictive", severity: "medium", title: "Overbroad non-solicitation",
    patterns: [/\bnon-?solicit\w*\b/i, /\bshall\s+not\s+solicit\b/i],
    check: (m, sent) => periodCheck(12)({ 0: sent }),
    explanation: "The non-solicit lasts more than 12 months or covers all customers or employees, including those the party never dealt with.",
    redline: "For twelve (12) months after termination, neither party shall knowingly solicit for employment any employee of the other with whom it had material contact under this Agreement, excluding general solicitations and responses to public job postings.",
    fallback: "Limit to 12 months and to people or customers actually involved in the engagement, with carve-outs for general advertising." },
  { id: "RESTR-03", domain: "restrictive", severity: "high", title: "Exclusivity requirement",
    patterns: [/\bexclusive\s+(provider|supplier|vendor|relationship)\b/i, /\bshall\s+not\s+(purchase|procure|obtain)\s+(similar|competing)\s+(services|products)\b/i, /\bexclusively\s+(provide|supply)\b/i],
    check: (m, s) => !/\bnon-?exclusive\b/i.test(s),
    explanation: "Exclusivity prevents working with alternatives, reducing leverage and flexibility.",
    redline: "Nothing in this Agreement restricts either party from purchasing from or providing services to third parties. Any engagement is non-exclusive.",
    fallback: "Limit exclusivity to a narrow scope and tie it to minimum volume commitments from the other side." },
  { id: "RESTR-04", domain: "restrictive", severity: "medium", title: "Most-favored-nation (MFN) clause",
    patterns: [/\bmost[\s-]favou?red[\s-](nation|customer|pricing)\b/i, /\bMFN\b/, /\bno\s+less\s+favou?rable\s+than\b[^.;]{0,60}\b(any\s+other|other\s+customers)/i, /\bat\s+least\s+as\s+favou?rable\s+as\b[^.;]{0,60}\b(any\s+other|other\s+customers)/i],
    explanation: "An MFN clause forces one party to match its best terms given to anyone else, which limits pricing freedom.",
    redline: "Delete the most-favored-nation provision. Pricing shall be as set out in the applicable Order Form.",
    fallback: "If retained, limit MFN to similarly situated customers with comparable volume and term." },

  // 9. Dispute & Jurisdiction
  { id: "DISP-01", domain: "dispute", severity: "high", title: "Mandatory binding arbitration",
    patterns: [/\bbinding\s+arbitration\b/i, /\bresolved\s+by\s+(binding\s+)?arbitration\b/i, /\bagree\s+to\s+arbitrate\b/i],
    explanation: "Disputes must go to binding arbitration, which limits appeal rights and can shift costs to the weaker party.",
    redline: "Any dispute shall be resolved in the state or federal courts located in Customer's principal place of business, and each party retains the right to seek injunctive relief.",
    fallback: "Seek a 30-day arbitration opt-out, a neutral venue, and carve-outs for IP and confidentiality claims." },
  { id: "DISP-02", domain: "dispute", severity: "medium", title: "Class-action waiver",
    patterns: [/\bclass[\s-]action\s+waiver\b/i, /\bwaives?\s+(any\s+)?right\s+to\s+(participate\s+in\s+)?(a\s+)?class\s+(action|proceeding)/i],
    explanation: "The right to participate in a class action is waived, limiting collective remedies.",
    redline: "Delete the class-action waiver.",
    fallback: "Ensure any waiver is mutual and paired with an arbitration opt-out." },
  { id: "DISP-03", domain: "dispute", severity: "medium", title: "Distant or foreign venue / governing law",
    patterns: [/\bcourts?\s+(located\s+)?(in|of)\s+(singapore|england|london|ireland|dublin|the\s+cayman|hong\s+kong|switzerland)\b/i, /\blaws\s+of\s+(singapore|england|ireland|the\s+cayman|hong\s+kong|switzerland)\b/i, /\bexclusive\s+(jurisdiction|venue)\b/i],
    explanation: "Disputes must be brought in a distant, foreign, or exclusive venue, which raises the cost of enforcing rights and may favor the drafting party.",
    redline: "This Agreement is governed by the laws of the jurisdiction of Customer's principal place of business, and the parties submit to the non-exclusive jurisdiction of the courts located there.",
    fallback: "Propose a neutral venue, or non-exclusive jurisdiction so claims can be brought where the defendant is located." },
  { id: "DISP-04", domain: "dispute", severity: "medium", title: "One-sided attorneys' fees shifting",
    patterns: [/\b(reimburse|pay)\s+(the\s+)?(client'?s?|provider'?s?|company'?s?|vendor'?s?)\s+(reasonable\s+)?(attorneys'?|legal)\s+fees\b/i, /\bshall\s+be\s+entitled\s+to\s+(recover\s+)?(its\s+)?(reasonable\s+)?attorneys'?\s+fees\b/i],
    check: (m, s) => !/\bprevailing\s+party\b/i.test(s),
    explanation: "Only one party can recover attorneys' fees, which discourages the other party from enforcing its rights.",
    redline: "The prevailing party in any action arising out of this Agreement shall be entitled to recover its reasonable attorneys' fees and costs from the other party.",
    fallback: "Make fee shifting mutual based on the prevailing party." },
  { id: "DISP-05", domain: "dispute", severity: "high", title: "Shortened claims period (under 1 year)",
    patterns: [new RegExp("\\bclaims?\\s+(must|shall)\\s+be\\s+(brought|commenced|filed|initiated)\\s+within\\s+" + N + "\\s*(days?|months?|year)\\b", "i"), new RegExp("\\bwithin\\s+" + N + "\\s*(days?|months?)\\s+(after|of|from)\\b[^.;]{0,60}\\bclaim\\s+(arose|accrued)", "i")],
    check: (m) => {
      const t = m[0].toLowerCase();
      const mm = t.match(/within\s+(\d{1,3}|one|two|three|six|nine|twelve|thirty|sixty|ninety|one hundred eighty)\s*(\(\d+\))?\s*(days?|months?|year)/);
      if (!mm) return false;
      const n = numOf(mm[1]);
      if (n === null) return false;
      if (/year/.test(mm[3])) return n < 1;
      if (/month/.test(mm[3])) return n < 12;
      return n < 365;
    },
    explanation: "Claims must be brought within less than one year, which can cut off legitimate claims before they are discovered.",
    redline: "Delete the shortened limitations period. Statutory limitation periods shall apply.",
    fallback: "If a limit is required, make it at least two (2) years and mutual." },
  { id: "DISP-06", domain: "dispute", severity: "medium", title: "Jury trial waiver",
    patterns: [/\bwaives?\s+(any\s+)?right\s+to\s+(a\s+)?jury(\s+trial)?\b/i],
    explanation: "The right to a jury trial is waived, which tends to favor the party with more resources in bench proceedings.",
    redline: "Delete the jury trial waiver.",
    fallback: "Ensure any waiver is mutual and conspicuous." },

  // 10. Unilateral Modification
  { id: "MOD-01", domain: "modification", severity: "high", title: "Terms may be modified unilaterally",
    patterns: [/\bmay\s+(modify|change|amend|revise)\s+(these\s+terms|this\s+agreement|the\s+terms)\b[^.;]{0,60}\b(at\s+any\s+time|in\s+its\s+sole\s+discretion|without\s+(prior\s+)?notice)\b/i, /\b(modify|change)\s+(these|the)\s+terms\s+at\s+any\s+time\b/i],
    explanation: "One party can change the terms at any time, in its discretion, or without notice, so the deal that was signed can change without meaningful consent.",
    redline: "Provider may update these terms only upon at least thirty (30) days' prior written notice. If a change materially reduces Customer's rights, Customer may terminate and receive a pro-rata refund of prepaid fees.",
    fallback: "Require advance notice of material changes and a termination right with refund." },
  { id: "MOD-02", domain: "modification", severity: "medium", title: "Continued use equals acceptance of changes",
    patterns: [/\bcontinued\s+(use|access)\b[^.;]{0,80}\bconstitutes\s+(your\s+)?acceptance\b/i, /\bby\s+continuing\s+to\s+(use|access)\b[^.;]{0,80}\b(agree|accept)\b/i],
    explanation: "Continuing to use the service is treated as acceptance of changed terms, even if the customer never read them.",
    redline: "Material changes take effect only for renewal terms beginning after notice, and Customer may reject them by notice before renewal.",
    fallback: "Require affirmative acceptance for material changes." },
  { id: "MOD-03", domain: "modification", severity: "medium", title: "Incorporation of changeable online policies",
    patterns: [/\bas\s+(updated|amended|modified)\s+from\s+time\s+to\s+time\b[^.;]{0,60}\b(is\s+)?incorporated\b/i, /\bincorporated\s+(herein\s+)?by\s+reference\b[^.;]{0,80}\bas\s+(updated|amended)\s+from\s+time\s+to\s+time\b/i],
    explanation: "Online policies that can be changed are incorporated into the contract, creating a back door for unilateral changes.",
    redline: "Policies incorporated by reference are those in effect on the Effective Date. Material changes to incorporated policies shall not apply during the then-current term without consent.",
    fallback: "Freeze incorporated policies as of signing, or allow termination if they materially change." },
  { id: "MOD-04", domain: "modification", severity: "medium", title: "Order-of-precedence trap",
    patterns: [/\bconflict\b[^.;]{0,140}\b(online\s+terms|terms\s+of\s+service|website\s+terms)\s+(shall\s+)?(prevail|control|govern)/i, /\b(order\s+form|statement\s+of\s+work)\b[^.;]{0,80}\bshall\s+not\s+(modify|amend|override)\b/i],
    explanation: "If documents conflict, the standard or online terms prevail over the negotiated order form or SOW, undoing negotiated protections.",
    redline: "In the event of conflict, the following order of precedence applies: (1) negotiated amendments signed by both parties, (2) the Order Form or SOW, (3) this Agreement, and (4) any online terms or policies.",
    fallback: "Ensure negotiated documents and the signed MSA outrank online terms." },
];

export const DETECTOR_COUNT = DETECTORS.length;

const SEV_WEIGHT = { critical: 22, high: 12, medium: 6 };
const SEV_RANK = { critical: 0, high: 1, medium: 2 };

export function detectContractType(text, hint) {
  const h = String(hint || "").toLowerCase();
  if (["msa", "nda", "sow", "saas_tos", "tos", "freelance", "services", "other"].includes(h)) return h === "tos" ? "saas_tos" : h;
  const t = text.slice(0, 6000).toLowerCase();
  if (/non-?disclosure agreement|\bnda\b|confidentiality agreement/.test(t)) return "nda";
  if (/statement of work|\bsow\b/.test(t)) return "sow";
  if (/master services agreement|master subscription agreement|\bmsa\b/.test(t)) return "msa";
  if (/terms of service|terms of use|terms and conditions/.test(t)) return "saas_tos";
  if (/independent contractor|freelance/.test(t)) return "freelance";
  if (/services agreement|consulting agreement/.test(t)) return "services";
  return "other";
}

export function gradeFor(score) {
  if (score >= 75) return "CRITICAL";
  if (score >= 50) return "HIGH";
  if (score >= 25) return "MODERATE";
  return "LOW";
}

export function lawyerBenchmark(findingsCount) {
  if (findingsCount >= 15) return "$900–$2,500";
  if (findingsCount >= 7) return "$650–$1,800";
  if (findingsCount >= 1) return "$450–$1,500";
  return "$250–$750";
}

export function analyze(rawText, opts = {}) {
  const t0 = Date.now();
  const text = normalize(rawText);
  const findings = [];
  for (const d of DETECTORS) {
    if (d.type === "absence") {
      if (text.length < (d.minChars || 1200)) continue;
      if (d.appliesIf && !d.appliesIf(text)) continue;
      if (!d.patterns.some((p) => p.test(text))) {
        findings.push({ id: d.id, title: d.title, domain: d.domain, domain_name: DOMAINS[d.domain], severity: d.severity, detection: "missing_protection", matched_excerpt: null, explanation: d.explanation, redline: d.redline, negotiation_fallback: d.fallback });
      }
      continue;
    }
    let hit = null;
    for (const p of d.patterns) {
      const re = new RegExp(p.source, p.flags.includes("g") ? p.flags : p.flags + "g");
      let m;
      let guard = 0;
      while ((m = re.exec(text)) && guard++ < 60) {
        const sent = sentenceAround(text, m.index, m[0].length);
        if (!d.check || d.check(m, sent, text)) { hit = m; break; }
        if (m[0].length === 0) re.lastIndex++;
      }
      if (hit) break;
    }
    if (hit) {
      findings.push({ id: d.id, title: d.title, domain: d.domain, domain_name: DOMAINS[d.domain], severity: d.severity, detection: "clause_matched", matched_excerpt: excerptAround(text, hit.index, hit[0].length), matched_text: hit[0].slice(0, 240), explanation: d.explanation, redline: d.redline, negotiation_fallback: d.fallback });
    }
  }
  findings.sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || a.id.localeCompare(b.id));
  const severity_counts = { critical: 0, high: 0, medium: 0 };
  const domainSet = [];
  let raw = 0;
  for (const f of findings) {
    severity_counts[f.severity]++;
    if (!domainSet.includes(f.domain)) domainSet.push(f.domain);
    raw += SEV_WEIGHT[f.severity];
  }
  let score = Math.round(100 * (1 - Math.exp(-raw / 55)));
  if (severity_counts.critical >= 2) score = Math.max(score, 75);
  else if (severity_counts.critical === 1) score = Math.max(score, 55);
  score = Math.max(0, Math.min(100, score));
  const domains_flagged = domainSet.map((k) => ({ domain: k, name: DOMAINS[k], count: findings.filter((f) => f.domain === k).length }));
  return {
    contract_type: detectContractType(text, opts.contract_type),
    chars_analyzed: text.length,
    words_analyzed: text ? text.split(" ").filter(Boolean).length : 0,
    risk_score: score,
    grade: gradeFor(score),
    severity_counts,
    total_traps: findings.length,
    domains_flagged,
    findings,
    detectors_evaluated: DETECTORS.length,
    processing_ms: Date.now() - t0,
  };
}

export function negotiationEmail(result, opts = {}) {
  const top = result.findings.slice(0, 8);
  const typeLabel = { msa: "Master Services Agreement", nda: "NDA", sow: "Statement of Work", saas_tos: "Terms of Service", freelance: "contractor agreement", services: "services agreement", other: "agreement" }[result.contract_type] || "agreement";
  const lines = [];
  lines.push("Subject: Requested revisions to the " + typeLabel + (opts.label ? " (" + opts.label + ")" : ""));
  lines.push("");
  lines.push("Hello,");
  lines.push("");
  lines.push("Thank you for sending the agreement. We reviewed it and would like to align on a few commercial terms before signing. Our requested revisions are below, in priority order:");
  lines.push("");
  top.forEach((f, i) => {
    lines.push((i + 1) + ". " + f.title + " [" + f.severity.toUpperCase() + " - " + f.domain_name + "]");
    lines.push(f.matched_excerpt ? "   Current language: \"" + f.matched_excerpt.replace(/\s+/g, " ") + "\"" : "   Current language: no protective clause found.");
    lines.push("   Concern: " + f.explanation);
    lines.push("   Proposed revision: " + f.redline);
    lines.push("   Acceptable fallback: " + f.negotiation_fallback);
    lines.push("");
  });
  if (result.findings.length > top.length) lines.push("We also noted " + (result.findings.length - top.length) + " additional lower-priority point(s) and can share those on request.", "");
  lines.push("We are keen to move forward and believe these changes reflect a balanced allocation of risk. Please let us know if a short call would help.");
  lines.push("");
  lines.push("Best regards,");
  lines.push("[Your name]");
  lines.push("");
  lines.push("---");
  lines.push(DISCLAIMER);
  return lines.join("\n");
}
