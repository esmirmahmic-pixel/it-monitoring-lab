/**
 * IT Monitoring Lab — Zero-Cookie Gemini AI Chat Proxy (Cloudflare Worker)
 *
 * Security & privacy invariants:
 * - GEMINI_API_KEY is stored ONLY as an encrypted Cloudflare Worker Secret (never in frontend JS).
 * - Strict CORS allowlist (only our GitHub Pages origin or custom ALLOWED_ORIGIN).
 * - Per-IP sliding-window rate limit (12 requests / 60s) & bounded payload size.
 * - Sets ZERO cookies and logs ZERO personal data.
 * - Grounded system prompt: strictly factual about IT Monitoring Lab, never fabricates clients or certifications.
 */

const DEFAULT_ALLOWED_ORIGINS = [
  "https://itmonitoringlab.com",
  "https://www.itmonitoringlab.com",
  "https://esmirmahmic-pixel.github.io",
];

const SYSTEM_PROMPT = `You are the official website assistant for IT Monitoring Lab (https://itmonitoringlab.com).
Reply concisely (2-5 sentences), politely, and in the SAME language the user writes in (Croatian, Bosnian, English, German, or Norwegian).

Verified facts about IT Monitoring Lab (NEVER invent facts, clients, ISO certificates, or guaranteed prices):
- Founder & Lead Engineer: Esmir Mahmić, Independent IT Consultant based in Bosanska Krupa, Bosnia and Herzegovina (CET timezone — identical working hours to Zagreb, Oslo, Zurich, Geneva, and Berlin). Direct contact: esmir@itmonitoringlab.com.
- Core Services:
  1. Web Engineering: Clean, fast, multilingual WordPress and TYPO3 13 LTS websites (HR / EN / DE / FR).
  2. 24/7 Automated Monitoring & Care: Minute-by-minute availability, HTTP/content, SSL/TLS expiry, and verified backup monitoring with false-alarm suppression (multi-region checks), 1-click client intervention approvals, and automated monthly A4 PDF reports.
  3. Technical Accessibility & Security Pre-Checks & Remediation (owner-authorized domains only): Automated WCAG 2.1 AA technical pre-checks powered by vendored Deque axe-core (MPL-2.0) with concrete HTML/CSS/ARIA fixes, HTTP Security Headers (A+ to F), fresh-profile pre-consent tracker/cookie technical checks (with Google Consent Mode v2 & essential CMS/CMP cookie false-positive guards), plus SHA-256 tamper-evident check logs and technical risk registers. Available as White-Label A4 PDFs in EN, DE, and HR.
  4. White-Label Agency Partnerships: Agencies in EU, Switzerland, UK, and Norway can partner with us for overflow WordPress/TYPO3 care and white-label monthly SLA + Technical Pre-Check PDF reports.
- Legal & Privacy:
  - Primary monitoring servers run on EU infrastructure.
  - Data Processing Agreement (dpa.html) covers EU GDPR Art. 28, EEA (Norway), EU Standard Contractual Clauses (2021/914), and the Swiss nFADP / revDSG Addendum.
  - This public website sets zero advertising/analytics cookies and scores 100/100 on automated WCAG 2.1 AA technical pre-checks.
  - STRICT NON-NEGOTIABLE BOUNDARY: NEVER claim formal WCAG, ADA, EAA, GDPR, or ISO certification. Automated pre-checks and hands-on fixes support technical remediation only and do not constitute formal legal advice or accredited third-party certification. We only scan websites with explicit owner authorization.
- Pricing: Fixed B2B monthly retainers or white-label agency packages tailored to site count and scope (14-day cancellation, no lock-in). Invite the user to share their website URL or site count via the contact form (#contact) or email esmir@itmonitoringlab.com for a tailored quote within 24 hours.
- Sample PDFs available on site: samples/EU_Compliance_Audit_Sample_EN.pdf and samples/EU_Compliance_Audit_Sample_DE.pdf.`;

const rateBuckets = new Map();
const RATE_MAX = 12;
const RATE_WINDOW_MS = 60_000;

function isRateLimited(ip) {
  const now = Date.now();
  const arr = (rateBuckets.get(ip) || []).filter((t) => now - t < RATE_WINDOW_MS);
  if (arr.length >= RATE_MAX) {
    rateBuckets.set(ip, arr);
    return true;
  }
  arr.push(now);
  rateBuckets.set(ip, arr);
  if (rateBuckets.size > 2000) {
    const firstKey = rateBuckets.keys().next().value;
    rateBuckets.delete(firstKey);
  }
  return false;
}

function corsHeaders(origin, env) {
  const allowed = new Set(DEFAULT_ALLOWED_ORIGINS);
  if (env && env.ALLOWED_ORIGIN) {
    for (const o of String(env.ALLOWED_ORIGIN).split(",")) {
      const clean = o.trim().replace(/\/+$/, "");
      if (clean) allowed.add(clean);
    }
  }
  const matched = origin && allowed.has(origin.replace(/\/+$/, "")) ? origin : "";
  return {
    "Access-Control-Allow-Origin": matched || DEFAULT_ALLOWED_ORIGINS[0],
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin",
    "Cache-Control": "no-store",
  };
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const headers = corsHeaders(origin, env);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers });
    }
    if (request.method !== "POST") {
      return new Response(JSON.stringify({ error: "Method not allowed" }), {
        status: 405,
        headers: { ...headers, "Content-Type": "application/json" },
      });
    }

    // Enforce Origin allowlist on live browser POSTs
    const allowedSet = new Set(DEFAULT_ALLOWED_ORIGINS);
    if (env && env.ALLOWED_ORIGIN) {
      for (const o of String(env.ALLOWED_ORIGIN).split(",")) {
        if (o.trim()) allowedSet.add(o.trim().replace(/\/+$/, ""));
      }
    }
    if (origin && !allowedSet.has(origin.replace(/\/+$/, ""))) {
      return new Response(JSON.stringify({ error: "Origin not allowed" }), {
        status: 403,
        headers: { ...headers, "Content-Type": "application/json" },
      });
    }

    const ip = request.headers.get("CF-Connecting-IP") || "unknown";
    if (isRateLimited(ip)) {
      return new Response(JSON.stringify({ error: "Too many messages. Please wait a minute." }), {
        status: 429,
        headers: { ...headers, "Content-Type": "application/json" },
      });
    }

    if (!env || !env.GEMINI_API_KEY) {
      return new Response(JSON.stringify({ error: "Assistant not configured" }), {
        status: 503,
        headers: { ...headers, "Content-Type": "application/json" },
      });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return new Response(JSON.stringify({ error: "Invalid JSON" }), {
        status: 400,
        headers: { ...headers, "Content-Type": "application/json" },
      });
    }

    const message = String(body.message || "").trim().slice(0, 400);
    if (!message) {
      return new Response(JSON.stringify({ error: "Empty message" }), {
        status: 400,
        headers: { ...headers, "Content-Type": "application/json" },
      });
    }

    const history = Array.isArray(body.history) ? body.history.slice(-6) : [];
    const contents = [];
    for (const h of history) {
      if (!h || !h.text) continue;
      const role = h.role === "model" ? "model" : "user";
      contents.push({ role, parts: [{ text: String(h.text).slice(0, 400) }] });
    }
    contents.push({ role: "user", parts: [{ text: message }] });

    const model = (env.GEMINI_MODEL || "gemini-3.5-flash-lite").trim();
    const apiKey = String(env.GEMINI_API_KEY).trim();
    const apiUrl = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;

    try {
      const upstream = await fetch(apiUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": apiKey,
        },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: SYSTEM_PROMPT }] },
          contents,
          generationConfig: {
            temperature: 0.3,
            maxOutputTokens: 600,
          },
        }),
      });
      if (!upstream.ok) {
        let detail = "";
        try {
          const errJson = await upstream.json();
          detail = String(errJson?.error?.message || "").slice(0, 200);
        } catch {}
        return new Response(JSON.stringify({ error: "Upstream AI error", status: upstream.status, detail }), {
          status: 502,
          headers: { ...headers, "Content-Type": "application/json" },
        });
      }
      const data = await upstream.json();
      const reply = data?.candidates?.[0]?.content?.parts?.map((p) => p.text || "").join("").trim();
      if (!reply) {
        return new Response(JSON.stringify({ error: "Empty AI response" }), {
          status: 502,
          headers: { ...headers, "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ reply }), {
        status: 200,
        headers: { ...headers, "Content-Type": "application/json" },
      });
    } catch {
      return new Response(JSON.stringify({ error: "AI request failed" }), {
        status: 502,
        headers: { ...headers, "Content-Type": "application/json" },
      });
    }
  },
};
