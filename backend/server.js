const express = require("express");
const cors = require("cors");
const rateLimit = require("express-rate-limit");

const app = express();
app.use(express.json());
app.use(cors({ origin: process.env.FRONTEND_ORIGIN || "*" }));
app.use(rateLimit({ windowMs: 60_000, max: 30 }));

const GSB_KEY = process.env.GSB_API_KEY;       // Google Safe Browsing
const URLHAUS_KEY = process.env.URLHAUS_AUTH_KEY; // abuse.ch

// ---------- 1. Heuristics ----------
function heuristics(raw) {
  const reasons = [];
  let score = 0;
  let u;
  try { u = new URL(raw); } catch { return { score: 0, reasons: ["Invalid URL"], invalid: true }; }

  const host = u.hostname.toLowerCase();
  const add = (pts, msg) => { score += pts; reasons.push(msg); };

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) add(30, "Uses an IP address instead of a domain");
  if (u.protocol !== "https:") add(10, "Not using HTTPS");
  if (raw.includes("@")) add(20, "Contains '@' (can hide the real destination)");
  if (host.startsWith("xn--") || host.includes(".xn--")) add(25, "Punycode domain (possible lookalike characters)");
  if (host.split(".").length > 4) add(15, "Too many subdomains");
  if (raw.length > 100) add(10, "Very long URL");
  if ((host.match(/-/g) || []).length >= 3) add(10, "Many hyphens in domain");
  if (/\.(zip|xyz|top|tk|ml|ga|cf|gq|click|country|work)$/.test(host)) add(15, "High-abuse TLD");
  if (/(login|verify|secure|update|account|banking|wallet|password|confirm|suspend|gift|prize|claim)/i.test(u.pathname + u.search + host))
    add(15, "Contains phishing-style keywords");
  if (/(paypal|google|apple|microsoft|amazon|netflix|facebook|instagram|sbi|hdfc|icici|paytm|whatsapp)/i.test(host) &&
      !/(^|\.)(paypal|google|apple|microsoft|amazon|netflix|facebook|instagram|paytm|whatsapp)\.(com|in|co\.in)$/.test(host))
    add(30, "Brand name used on an unofficial domain");
  if (/bit\.ly|tinyurl|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy/.test(host)) add(10, "URL shortener hides destination");

  return { score: Math.min(score, 100), reasons };
}

// ---------- 2. Google Safe Browsing ----------
async function safeBrowsing(url) {
  if (!GSB_KEY) return null;
  const r = await fetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${GSB_KEY}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client: { clientId: "phish-detector", clientVersion: "1.0" },
      threatInfo: {
        threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url }],
      },
    }),
  });
  const data = await r.json();
  return data.matches ? data.matches.map(m => m.threatType) : [];
}

// ---------- 3. URLhaus ----------
async function urlhaus(url) {
  if (!URLHAUS_KEY) return null;
  const r = await fetch("https://urlhaus-api.abuse.ch/v1/url/", {
    method: "POST",
    headers: { "Auth-Key": URLHAUS_KEY, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ url }),
  });
  const data = await r.json();
  return data.query_status === "ok" ? data : false;
}

// ---------- API ----------
app.post("/api/check", async (req, res) => {
  let { url } = req.body || {};
  if (!url || typeof url !== "string") return res.status(400).json({ error: "url required" });
  url = url.trim();
  if (!/^https?:\/\//i.test(url)) url = "http://" + url;

  const h = heuristics(url);
  if (h.invalid) return res.status(400).json({ error: "Invalid URL" });

  const [gsb, uh] = await Promise.allSettled([safeBrowsing(url), urlhaus(url)]);
  let score = h.score;
  const reasons = [...h.reasons];

  if (gsb.status === "fulfilled" && gsb.value?.length) {
    score = 100;
    reasons.unshift("Google Safe Browsing flagged: " + gsb.value.join(", "));
  }
  if (uh.status === "fulfilled" && uh.value) {
    score = 100;
    reasons.unshift("Listed in URLhaus as malicious (" + (uh.value.threat || "malware") + ")");
  }

  const verdict = score >= 70 ? "DANGEROUS" : score >= 35 ? "SUSPICIOUS" : "LIKELY SAFE";
  res.json({
    url, score, verdict, reasons,
    sources: {
      safeBrowsing: gsb.status === "fulfilled" && gsb.value !== null,
      urlhaus: uh.status === "fulfilled" && uh.value !== null,
    },
  });
});

app.get("/", (_, res) => res.send("Phish detector API running"));
app.listen(process.env.PORT || 3000, () => console.log("Listening"));
