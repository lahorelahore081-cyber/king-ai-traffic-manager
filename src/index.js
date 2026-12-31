/**
 * KING AI TRAFFIC MANAGER
 * Cloudflare Worker — ES Module
 *
 * Required bindings:
 *   DB      -> D1 database (king-ai-database)
 *   ASSETS  -> Static assets
 *   AI      -> Cloudflare Workers AI
 *
 * Required Worker Secrets:
 *   GOOGLE_CLIENT_ID
 *   GOOGLE_CLIENT_SECRET
 *   GOOGLE_TOKEN_ENCRYPTION_KEY
 *   KING_ADMIN_API_KEY
 */

const REDIRECT_URI = "https://king-ai-traffic-manager.lahorelahore081.workers.dev/api/oauth/google/callback";
const TARGET_BLOG_ID = "401016041786577347";
const SYSTEM_EMAIL = "owner@king-ai.local";
const AI_MODEL = "@cf/google/gemma-4-26b-a4b-it";
const GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const BLOGGER_BLOGS_URL = "https://www.googleapis.com/blogger/v3/users/self/blogs";
const BLOGGER_BLOG_URL = "https://www.googleapis.com/blogger/v3/blogs/";
const STATE_COOKIE = "king_google_state";
const STATE_COOKIE_PATH = "/api/oauth/google";

const RSS_FEEDS = [
  { name: "CoinDesk", url: "https://www.coindesk.com/arc/outboundfeeds/rss/" },
  { name: "Cointelegraph", url: "https://cointelegraph.com/rss" },
  { name: "Decrypt", url: "https://decrypt.co/feed" },
  { name: "The Block", url: "https://www.theblock.co/rss.xml" }
];

/* ------------------------------------------------------------------ */
/* Response, input and security helpers                               */
/* ------------------------------------------------------------------ */

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

function text(message, status = 200, extraHeaders = {}) {
  return new Response(message, {
    status,
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders
    }
  });
}

async function readJson(request, maxBytes = 60000) {
  const raw = await request.text();
  if (raw.length > maxBytes) throw new Error("Request is too large");
  try {
    return raw ? JSON.parse(raw) : {};
  } catch {
    throw new Error("Request body must be valid JSON");
  }
}

function safeString(value, maxLength = 20000) {
  return typeof value === "string" ? value.trim().slice(0, maxLength) : "";
}

function randomState() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";").map((x) => x.trim()).find((x) => x.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : null;
}

function stateCookie(value, maxAge) {
  return `${STATE_COOKIE}=${value}; HttpOnly; Secure; SameSite=Lax; Path=${STATE_COOKIE_PATH}; Max-Age=${maxAge}`;
}

function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const encoder = new TextEncoder();
  const aa = encoder.encode(a);
  const bb = encoder.encode(b);
  let diff = aa.length ^ bb.length;
  const length = Math.max(aa.length, bb.length);
  for (let i = 0; i < length; i++) {
    diff |= (aa[i % (aa.length || 1)] || 0) ^ (bb[i % (bb.length || 1)] || 0);
  }
  return diff === 0;
}

function isAdmin(request, env) {
  const expected = env.KING_ADMIN_API_KEY;
  const header = request.headers.get("Authorization") || "";
  const supplied = header.startsWith("Bearer ") ? header.slice(7) : "";
  return !!expected && constantTimeEqual(supplied, expected);
}

function requireAdmin(request, env) {
  if (!env.KING_ADMIN_API_KEY) {
    return json({ success: false, message: "Admin security is not configured. Add KING_ADMIN_API_KEY as a Worker Secret." }, 503);
  }
  if (!isAdmin(request, env)) {
    return json({ success: false, message: "Admin key is missing or incorrect." }, 401);
  }
  return null;
}

/* ------------------------------------------------------------------ */
/* AES-GCM token encryption                                            */
/* ------------------------------------------------------------------ */

async function getEncryptionKey(env) {
  if (!env.GOOGLE_TOKEN_ENCRYPTION_KEY) throw new Error("Encryption secret is missing");
  const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(env.GOOGLE_TOKEN_ENCRYPTION_KEY));
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

async function encryptToken(value, env) {
  const key = await getEncryptionKey(env);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(value));
  const combined = new Uint8Array(12 + encrypted.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(encrypted), 12);
  return toBase64(combined);
}

async function decryptToken(value, env) {
  const key = await getEncryptionKey(env);
  const bytes = Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
  if (bytes.length < 29) throw new Error("Stored token data is invalid");
  const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12) }, key, bytes.slice(12));
  return new TextDecoder().decode(decrypted);
}

/* ------------------------------------------------------------------ */
/* Blogger connection and OAuth                                        */
/* ------------------------------------------------------------------ */

async function getBloggerAccount(env) {
  return env.DB.prepare(
    `SELECT * FROM social_accounts
     WHERE platform = 'blogger' AND status = 'connected'
     ORDER BY id DESC LIMIT 1`
  ).first();
}

async function saveBloggerConnection(env, blog, tokens) {
  await env.DB.prepare(
    `INSERT INTO users (name, email) VALUES ('KING AI Owner', ?)
     ON CONFLICT(email) DO NOTHING`
  ).bind(SYSTEM_EMAIL).run();

  const user = await env.DB.prepare("SELECT id FROM users WHERE email = ?").bind(SYSTEM_EMAIL).first();
  if (!user || !user.id) throw new Error("Could not resolve the KING AI owner account");

  const accessEncrypted = await encryptToken(tokens.access_token, env);
  const refreshEncrypted = tokens.refresh_token ? await encryptToken(tokens.refresh_token, env) : null;
  const existing = await env.DB.prepare(
    `SELECT id, refresh_token_encrypted FROM social_accounts
     WHERE user_id = ? AND platform = 'blogger' AND external_account_id = ? LIMIT 1`
  ).bind(user.id, String(blog.id)).first();

  if (existing) {
    await env.DB.prepare(
      `UPDATE social_accounts SET account_name = ?, status = 'connected',
       access_token_encrypted = ?, refresh_token_encrypted = ? WHERE id = ?`
    ).bind(blog.name, accessEncrypted, refreshEncrypted || existing.refresh_token_encrypted, existing.id).run();
  } else {
    await env.DB.prepare(
      `INSERT INTO social_accounts
       (user_id, platform, account_name, external_account_id, status,
        access_token_encrypted, refresh_token_encrypted)
       VALUES (?, 'blogger', ?, ?, 'connected', ?, ?)`
    ).bind(user.id, blog.name, String(blog.id), accessEncrypted, refreshEncrypted).run();
  }
}

async function startGoogleOAuth(env) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return json({ success: false, message: "Google OAuth secrets are missing" }, 500);
  }
  const state = randomState();
  const googleUrl = new URL(GOOGLE_AUTH_URL);
  googleUrl.search = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    response_type: "code",
    scope: "https://www.googleapis.com/auth/blogger",
    access_type: "offline",
    prompt: "consent",
    state
  }).toString();
  return new Response(null, {
    status: 302,
    headers: { Location: googleUrl.toString(), "Set-Cookie": stateCookie(state, 600) }
  });
}

async function googleCallback(request, env) {
  const url = new URL(request.url);
  const clearCookie = stateCookie("", 0);
  const state = url.searchParams.get("state");
  const savedState = getCookie(request, STATE_COOKIE);
  if (!state || !savedState || state !== savedState) {
    return text("Google security check failed. Please reconnect.", 400, { "Set-Cookie": clearCookie });
  }
  if (url.searchParams.get("error")) {
    return text("Google authorization was cancelled.", 400, { "Set-Cookie": clearCookie });
  }
  const code = url.searchParams.get("code");
  if (!code) return text("Google authorization code is missing.", 400, { "Set-Cookie": clearCookie });
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return text("Google OAuth secrets are missing.", 500, { "Set-Cookie": clearCookie });
  }

  const tokenResponse = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      code,
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      redirect_uri: REDIRECT_URI,
      grant_type: "authorization_code"
    })
  });
  const tokens = await tokenResponse.json();
  if (!tokenResponse.ok || !tokens.access_token) {
    return text("Google token exchange failed. Check OAuth settings.", 400, { "Set-Cookie": clearCookie });
  }

  const blogResponse = await fetch(BLOGGER_BLOGS_URL, { headers: { Authorization: `Bearer ${tokens.access_token}` } });
  const blogData = await blogResponse.json();
  if (!blogResponse.ok) return text("Could not access your Blogger blogs.", 400, { "Set-Cookie": clearCookie });
  const blogs = Array.isArray(blogData.items) ? blogData.items : [];
  const blog = blogs.find((item) => String(item.id) === TARGET_BLOG_ID);
  if (!blog) {
    return text(`Blogger blog ID ${TARGET_BLOG_ID} was not found in this Google account.`, 404, { "Set-Cookie": clearCookie });
  }
  await saveBloggerConnection(env, blog, tokens);
  return text("SUCCESS! Blogger account connected.", 200, { "Set-Cookie": clearCookie });
}

async function refreshAccessToken(account, env) {
  if (!account.refresh_token_encrypted) throw new Error("Reconnect Blogger to obtain a refresh token");
  const refreshToken = await decryptToken(account.refresh_token_encrypted, env);
  const response = await fetch(GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      refresh_token: refreshToken,
      grant_type: "refresh_token"
    })
  });
  const result = await response.json();
  if (!response.ok || !result.access_token) throw new Error("Google token refresh failed");
  const encrypted = await encryptToken(result.access_token, env);
  await env.DB.prepare("UPDATE social_accounts SET access_token_encrypted = ? WHERE id = ?").bind(encrypted, account.id).run();
  return result.access_token;
}

async function getUsableBloggerToken(account, env) {
  let accessToken = await decryptToken(account.access_token_encrypted, env);
  const blogUrl = BLOGGER_BLOG_URL + encodeURIComponent(String(account.external_account_id));
  let response = await fetch(blogUrl, { headers: { Authorization: `Bearer ${accessToken}` } });
  if (response.status === 401) {
    accessToken = await refreshAccessToken(account, env);
    response = await fetch(blogUrl, { headers: { Authorization: `Bearer ${accessToken}` } });
  }
  if (!response.ok) throw new Error("Blogger API could not verify the connected blog");
  return { accessToken, blog: await response.json() };
}

async function testBloggerConnection(account, env) {
  const result = await getUsableBloggerToken(account, env);
  return { id: result.blog.id, name: result.blog.name, url: result.blog.url };
}

/* ------------------------------------------------------------------ */
/* Draft storage and safe article HTML                                 */
/* ------------------------------------------------------------------ */

async function ensureDraftTable(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS blogger_drafts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      topic TEXT NOT NULL DEFAULT '',
      category TEXT NOT NULL DEFAULT 'Crypto News',
      title TEXT NOT NULL,
      meta_description TEXT NOT NULL DEFAULT '',
      content_html TEXT NOT NULL,
      source_notes TEXT NOT NULL DEFAULT '',
      source_urls TEXT NOT NULL DEFAULT '',
      labels_json TEXT NOT NULL DEFAULT '[]',
      status TEXT NOT NULL DEFAULT 'draft',
      blogger_post_id TEXT,
      blogger_url TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      published_at TEXT
    )
  `).run();
}

function sanitizeArticleHtml(input) {
  let html = safeString(input, 50000);
  html = html.replace(/<(script|style|iframe|object|embed|form|svg|math)[^>]*>[\s\S]*?<\/\1\s*>/gi, "");
  html = html.replace(/<(script|style|iframe|object|embed|form|svg|math)\b[^>]*\/?\s*>/gi, "");
  html = html.replace(/\s+on[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "");
  html = html.replace(/\s+(srcdoc|formaction|style)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "");
  html = html.replace(/javascript\s*:/gi, "");
  const allowed = "p|h2|h3|h4|ul|ol|li|strong|b|em|i|a|blockquote|code|pre|br|hr";
  html = html.replace(new RegExp(`<(?!(?:\\/?(?:${allowed})\\b))[^>]*>`, "gi"), "");
  html = html.replace(new RegExp(`<((?:${allowed}))\\b([^>]*)>`, "gi"), (full, tag, attrs) => {
    const name = String(tag).toLowerCase();
    if (name !== "a") return `<${name}>`;
    const hrefMatch = String(attrs || "").match(/\bhref\s*=\s*(["'])(.*?)\1/i);
    if (!hrefMatch) return "<a>";
    try {
      const parsed = new URL(hrefMatch[2]);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "<a>";
      return `<a href="${escapeHtml(parsed.href)}" target="_blank" rel="noopener noreferrer">`;
    } catch {
      return "<a>";
    }
  });
  return html.trim();
}

function escapeHtml(value) {
  return String(value).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function inlineMarkdown(value) {
  let s = escapeHtml(value);
  s = s.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
  s = s.replace(/\*(.+?)\*/g, "<em>$1</em>");
  s = s.replace(/`([^`]+)`/g, "<code>$1</code>");
  return s;
}

function markdownToHtml(markdown) {
  const lines = String(markdown || "").replace(/\r/g, "").split("\n");
  const out = [];
  let paragraph = [];
  let listType = null;
  const flushParagraph = () => {
    if (paragraph.length) {
      out.push(`<p>${inlineMarkdown(paragraph.join(" ").trim())}</p>`);
      paragraph = [];
    }
  };
  const closeList = () => {
    if (listType) { out.push(`</${listType}>`); listType = null; }
  };
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) { flushParagraph(); closeList(); continue; }
    const heading = line.match(/^(#{1,4})\s+(.+)$/);
    if (heading) {
      flushParagraph(); closeList();
      const level = Math.max(2, Math.min(4, heading[1].length));
      out.push(`<h${level}>${inlineMarkdown(heading[2])}</h${level}>`);
      continue;
    }
    const bullet = line.match(/^[-*]\s+(.+)$/);
    const ordered = line.match(/^\d+[.)]\s+(.+)$/);
    if (bullet || ordered) {
      flushParagraph();
      const needed = bullet ? "ul" : "ol";
      if (listType && listType !== needed) closeList();
      if (!listType) { listType = needed; out.push(`<${listType}>`); }
      out.push(`<li>${inlineMarkdown((bullet || ordered)[1])}</li>`);
      continue;
    }
    if (/^>\s?/.test(line)) {
      flushParagraph(); closeList();
      out.push(`<blockquote><p>${inlineMarkdown(line.replace(/^>\s?/, ""))}</p></blockquote>`);
      continue;
    }
    paragraph.push(line);
  }
  flushParagraph();
  closeList();
  return out.join("\n");
}

function stripHtmlToText(value) {
  return String(value || "").replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
}

/* ------------------------------------------------------------------ */
/* AI output normalization: accept JSON, HTML or Markdown              */
/* ------------------------------------------------------------------ */

function extractModelText(result) {
  if (typeof result === "string") return result;
  if (typeof result?.response === "string") return result.response;
  if (typeof result?.choices?.[0]?.message?.content === "string") return result.choices[0].message.content;
  if (typeof result?.output_text === "string") return result.output_text;
  if (typeof result?.result?.response === "string") return result.result.response;
  if (typeof result?.result?.choices?.[0]?.message?.content === "string") return result.result.choices[0].message.content;
  return "";
}

function findJsonObject(raw) {
  const textValue = String(raw || "").trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "");
  try { return JSON.parse(textValue); } catch { /* continue */ }
  const first = textValue.indexOf("{");
  if (first < 0) return null;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = first; i < textValue.length; i++) {
    const ch = textValue[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) {
        try { return JSON.parse(textValue.slice(first, i + 1)); } catch { return null; }
      }
    }
  }
  return null;
}

function normalizeModelArticle(raw, fallbackTopic) {
  const parsed = findJsonObject(raw);
  if (parsed && typeof parsed === "object") {
    const title = safeString(parsed.title || parsed.headline, 300) || fallbackTopic;
    const metaDescription = safeString(parsed.metaDescription || parsed.meta_description || parsed.description, 500);
    let content = parsed.contentHtml || parsed.content_html || parsed.article || parsed.content || "";
    if (Array.isArray(content)) content = content.join("\n");
    let contentHtml = /<\s*(p|h[2-4]|ul|ol|li|blockquote)\b/i.test(String(content))
      ? String(content)
      : markdownToHtml(String(content));
    return { title, metaDescription, contentHtml, labels: Array.isArray(parsed.labels) ? parsed.labels : [] };
  }

  // Some model responses are useful Markdown/HTML instead of JSON.
  // Convert those responses rather than rejecting a perfectly readable draft.
  let body = String(raw || "").trim().replace(/^```(?:html|markdown|md|text)?\s*/i, "").replace(/\s*```$/i, "");
  let title = fallbackTopic;
  let metaDescription = "";
  const titleLine = body.match(/^(?:Title|Headline)\s*:\s*(.+)$/im);
  if (titleLine) {
    title = safeString(titleLine[1], 300) || title;
    body = body.replace(titleLine[0], "");
  }
  const metaLine = body.match(/^Meta(?:\s+description)?\s*:\s*(.+)$/im);
  if (metaLine) {
    metaDescription = safeString(metaLine[1], 500);
    body = body.replace(metaLine[0], "");
  }
  const firstHeading = body.match(/^\s*#{1,2}\s+(.+)$/m);
  if (!titleLine && firstHeading) {
    title = safeString(firstHeading[1], 300) || title;
    body = body.replace(firstHeading[0], "");
  }
  const firstHtmlHeading = body.match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/i);
  if (!titleLine && !firstHeading && firstHtmlHeading) {
    title = safeString(stripHtmlToText(firstHtmlHeading[1]), 300) || title;
    body = body.replace(firstHtmlHeading[0], "");
  }
  let contentHtml;
  if (/<\s*(p|h[2-4]|ul|ol|li|blockquote)\b/i.test(body)) contentHtml = body;
  else contentHtml = markdownToHtml(body);
  const plain = stripHtmlToText(contentHtml);
  if (!metaDescription) metaDescription = plain.slice(0, 155);
  return { title, metaDescription, contentHtml, labels: [] };
}

/* ------------------------------------------------------------------ */
/* RSS research                                                        */
/* ------------------------------------------------------------------ */

function decodeXml(value) {
  return String(value || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(Number(n)))
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)));
}

function getXmlTag(block, tagNames) {
  for (const tag of tagNames) {
    const safeTag = tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const match = block.match(new RegExp(`<${safeTag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${safeTag}\\s*>`, "i"));
    if (match) return decodeXml(match[1]).trim();
  }
  return "";
}

function parseRssItems(xml, publisher) {
  const blocks = String(xml || "").match(/<(item|entry)\b[^>]*>[\s\S]*?<\/(item|entry)\s*>/gi) || [];
  const items = [];
  for (const block of blocks.slice(0, 30)) {
    const title = stripHtmlToText(getXmlTag(block, ["title"]));
    let link = getXmlTag(block, ["link"]);
    if (!link) {
      const atomLink = block.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*\/?\s*>/i);
      if (atomLink) link = atomLink[1];
    }
    const summary = stripHtmlToText(getXmlTag(block, ["description", "summary", "content:encoded", "content"])).slice(0, 1400);
    const published = getXmlTag(block, ["pubDate", "published", "updated", "dc:date"]);
    const time = published ? Date.parse(published) : 0;
    if (!title || !link || !/^https?:\/\//i.test(link)) continue;
    items.push({ publisher, title, link, summary, published, timestamp: Number.isFinite(time) ? time : 0 });
  }
  return items;
}

async function collectCryptoNews() {
  const results = await Promise.all(RSS_FEEDS.map(async (feed) => {
    try {
      const response = await fetch(feed.url, {
        headers: {
          Accept: "application/rss+xml, application/atom+xml, application/xml, text/xml, */*",
          "User-Agent": "KING-AI-Traffic-Manager/1.0 RSS reader"
        }
      });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const xml = await response.text();
      const items = parseRssItems(xml, feed.name);
      if (!items.length) throw new Error("No RSS items were found");
      return { feed: feed.name, ok: true, items };
    } catch (error) {
      return { feed: feed.name, ok: false, error: error?.message || "Feed unavailable", items: [] };
    }
  }));

  const allItems = results.flatMap((r) => r.items);
  const unique = [];
  const seen = new Set();
  for (const item of allItems.sort((a, b) => b.timestamp - a.timestamp)) {
    const key = item.link.replace(/\/$/, "").toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(item);
  }
  const now = Date.now();
  const fresh = unique.filter((item) => !item.timestamp || (item.timestamp <= now + 6 * 60 * 60 * 1000 && item.timestamp >= now - 7 * 24 * 60 * 60 * 1000));
  return {
    items: fresh.length ? fresh : unique,
    feedsOk: results.filter((r) => r.ok).map((r) => r.feed),
    feedsFailed: results.filter((r) => !r.ok).map((r) => `${r.feed}: ${r.error}`)
  };
}

function categorizeTopic(title, summary) {
  const value = `${title} ${summary}`.toLowerCase();
  if (/bitcoin|\bbtc\b|satoshi|bitcoin etf|btc etf/.test(value)) return "Bitcoin";
  if (/ethereum|\beth\b|solana|\bsol\b|xrp|altcoin|token|defi|stablecoin/.test(value)) return "Altcoins";
  if (/blockchain|layer.?2|scaling|protocol|network upgrade|smart contract/.test(value)) return "Blockchain";
  if (/regulat|sec |cftc|law|court|government|policy|ban|approval/.test(value)) return "Crypto News";
  return "Market Analysis";
}

function chooseRelatedItems(items) {
  if (!items.length) return [];
  const lead = items[0];
  const words = new Set((lead.title + " " + lead.summary).toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 3));
  const related = items.slice(1).map((item) => {
    const other = (item.title + " " + item.summary).toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 3);
    const overlap = other.filter((w) => words.has(w)).length;
    return { item, overlap };
  }).filter((x) => x.overlap >= 2).sort((a, b) => b.overlap - a.overlap).slice(0, 2).map((x) => x.item);
  return [lead, ...related];
}

/* ------------------------------------------------------------------ */
/* AI article generation                                               */
/* ------------------------------------------------------------------ */

function buildSourceReferencesHtml(sourceUrls) {
  const lines = String(sourceUrls || "").split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  const refs = [];
  for (const line of lines) {
    const match = line.match(/^(.*?):\s*(https?:\/\/\S+)$/i) || line.match(/^(https?:\/\/\S+)$/i);
    if (!match) continue;
    const publisher = match[2] ? safeString(match[1], 100) : "Original source";
    const href = match[2] || match[1];
    try {
      const url = new URL(href);
      if (url.protocol !== "http:" && url.protocol !== "https:") continue;
      refs.push(`<li><a href="${escapeHtml(url.href)}">${escapeHtml(publisher)} — ${escapeHtml(url.hostname)}</a></li>`);
    } catch { /* Ignore invalid reference URLs. */ }
  }
  if (!refs.length) return "";
  return `<h2>Sources and Further Reading</h2><ul>${refs.join("")}</ul>`;
}

async function generateArticleDraft(env, input) {
  if (!env.AI || typeof env.AI.run !== "function") {
    return json({ success: false, message: "Cloudflare Workers AI is not connected. Check the AI binding named AI." }, 503);
  }

  const topic = safeString(input.topic, 300);
  const category = safeString(input.category, 80) || "Crypto News";
  const sourceNotes = safeString(input.sourceNotes, 12000);
  const sourceUrls = safeString(input.sourceUrls, 4000);
  if (topic.length < 5) return json({ success: false, message: "A topic is required. Please try again." }, 400);

  const systemPrompt = `You are a careful English-language editor for a global cryptocurrency news and education blog. Write an original, readable, useful article in professional English.
Return one JSON object only with these keys: title, metaDescription, labels, contentHtml.
The contentHtml value must be valid HTML using only p, h2, h3, h4, ul, ol, li, strong, em, blockquote, a, br and hr tags. Do not put markdown fences around the JSON. Do not include the article title again inside contentHtml.
Use a clear introduction, useful section headings, detailed paragraphs, and a conclusion. Aim for 700 to 900 words when the source material supports it. Never pad the article with repetition.
Use only the factual details in Source notes for current-event claims. The source notes are RSS headlines and summaries, not independently verified reporting. Attribute claims to the named publisher. Do not invent prices, dates, statistics, quotes, regulatory outcomes, company statements, or events. When source information is insufficient, say so carefully or keep the article general. Include a short educational disclaimer at the end. Do not give personal investment advice or price predictions.`;

  const userPrompt = `Topic: ${topic}\nCategory: ${category}\nSource notes:\n${sourceNotes || "No current source notes provided. Write an evergreen educational article and do not claim it is breaking news."}\nSource URLs (reference links only; do not claim you opened them):\n${sourceUrls || "None supplied"}\nAudience: global English-speaking readers, including the UK, Europe, Canada and the United States.`;

  const result = await env.AI.run(AI_MODEL, {
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: userPrompt }
    ],
    max_tokens: 3200,
    temperature: 0.2,
    chat_template_kwargs: { enable_thinking: false }
  });

  const raw = extractModelText(result);
  if (!raw || raw.trim().length < 100) {
    throw new Error("AI did not return enough article text. Please try once more.");
  }

  const article = normalizeModelArticle(raw, topic);
  const title = safeString(article.title, 300) || topic;
  const metaDescription = safeString(article.metaDescription, 500) || stripHtmlToText(article.contentHtml).slice(0, 155);
  const sourceReferencesHtml = buildSourceReferencesHtml(sourceUrls);
  const contentHtml = sanitizeArticleHtml(String(article.contentHtml || "") + sourceReferencesHtml);
  const labels = Array.isArray(article.labels)
    ? article.labels.map((x) => safeString(x, 40)).filter(Boolean).slice(0, 10)
    : [category, "Cryptocurrency", "Blockchain"];

  if (!title || contentHtml.length < 250) {
    throw new Error("The AI response was too short to form a complete article. Please generate again.");
  }

  await ensureDraftTable(env);
  const inserted = await env.DB.prepare(`
    INSERT INTO blogger_drafts
      (topic, category, title, meta_description, content_html, source_notes, source_urls, labels_json, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'draft') RETURNING id
  `).bind(topic, category, title, metaDescription, contentHtml, sourceNotes, sourceUrls, JSON.stringify(labels)).first();

  return {
    id: inserted.id,
    topic,
    category,
    title,
    metaDescription,
    contentHtml,
    sourceNotes,
    sourceUrls,
    labels,
    status: "draft"
  };
}

async function generateArticle(request, env) {
  const body = await readJson(request);
  const draft = await generateArticleDraft(env, body);
  if (draft instanceof Response) return draft;
  return json({ success: true, message: "AI article draft created. Review it before publishing.", draft });
}

async function researchAndGenerateArticle(env) {
  const research = await collectCryptoNews();
  if (!research.items.length) {
    return json({
      success: false,
      message: "No current RSS stories could be retrieved. Try again later or use the optional manual topic fields.",
      feedStatus: { feedsOk: research.feedsOk, feedsFailed: research.feedsFailed }
    }, 502);
  }

  const selected = chooseRelatedItems(research.items);
  const lead = selected[0];
  const category = categorizeTopic(lead.title, lead.summary);
  const sourceNotes = selected.map((item, index) => [
    `Source ${index + 1}: ${item.publisher}`,
    `Headline: ${item.title}`,
    item.published ? `Published: ${item.published}` : "Publication date: not supplied by feed",
    `RSS summary: ${item.summary || "No summary provided in feed."}`
  ].join("\n")).join("\n\n").slice(0, 12000);
  const sourceUrls = selected.map((item) => `${item.publisher}: ${item.link}`).join("\n").slice(0, 4000);
  const topic = lead.title;
  const draft = await generateArticleDraft(env, { topic, category, sourceNotes, sourceUrls });
  if (draft instanceof Response) return draft;

  return json({
    success: true,
    message: `A draft was created from recent RSS items. Review the original reports before publishing. Feeds read: ${research.feedsOk.join(", ") || "none"}.`,
    draft,
    feedStatus: { feedsOk: research.feedsOk, feedsFailed: research.feedsFailed }
  });
}

/* ------------------------------------------------------------------ */
/* Saved drafts and Blogger publishing                                 */
/* ------------------------------------------------------------------ */

async function listDrafts(env) {
  await ensureDraftTable(env);
  const result = await env.DB.prepare(
    `SELECT id, topic, category, title, meta_description, status, blogger_url,
            created_at, updated_at, published_at
     FROM blogger_drafts ORDER BY id DESC LIMIT 50`
  ).all();
  return json({ success: true, drafts: result.results || [] });
}

async function getDraft(env, id) {
  await ensureDraftTable(env);
  const draft = await env.DB.prepare("SELECT * FROM blogger_drafts WHERE id = ?").bind(id).first();
  if (!draft) return json({ success: false, message: "Draft not found." }, 404);
  let labels = [];
  try { labels = JSON.parse(draft.labels_json || "[]"); } catch { labels = []; }
  return json({ success: true, draft: {
    id: draft.id,
    topic: draft.topic,
    category: draft.category,
    title: draft.title,
    metaDescription: draft.meta_description,
    contentHtml: draft.content_html,
    sourceNotes: draft.source_notes,
    sourceUrls: draft.source_urls,
    labels,
    status: draft.status,
    bloggerUrl: draft.blogger_url,
    createdAt: draft.created_at
  }});
}

async function saveDraft(request, env, id = null) {
  await ensureDraftTable(env);
  const body = await readJson(request);
  const title = safeString(body.title, 300);
  const contentHtml = sanitizeArticleHtml(body.contentHtml);
  const topic = safeString(body.topic, 300);
  const category = safeString(body.category, 80) || "Crypto News";
  const metaDescription = safeString(body.metaDescription, 500);
  const sourceNotes = safeString(body.sourceNotes, 12000);
  const sourceUrls = safeString(body.sourceUrls, 4000);
  const labels = Array.isArray(body.labels) ? body.labels.map((x) => safeString(x, 40)).filter(Boolean).slice(0, 10) : [];
  if (!title || contentHtml.length < 20) {
    return json({ success: false, message: "Enter an article title and content before saving." }, 400);
  }
  if (id !== null) {
    const existing = await env.DB.prepare("SELECT id, status FROM blogger_drafts WHERE id = ?").bind(id).first();
    if (!existing) return json({ success: false, message: "Draft not found." }, 404);
    if (existing.status === "published") return json({ success: false, message: "This article has already been published and cannot be edited here." }, 409);
    await env.DB.prepare(`
      UPDATE blogger_drafts SET topic = ?, category = ?, title = ?, meta_description = ?,
        content_html = ?, source_notes = ?, source_urls = ?, labels_json = ?,
        status = 'draft', updated_at = CURRENT_TIMESTAMP WHERE id = ?
    `).bind(topic, category, title, metaDescription, contentHtml, sourceNotes, sourceUrls, JSON.stringify(labels), id).run();
    return json({ success: true, message: "Draft updated.", id });
  }
  const inserted = await env.DB.prepare(`
    INSERT INTO blogger_drafts
      (topic, category, title, meta_description, content_html, source_notes, source_urls, labels_json, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'draft') RETURNING id
  `).bind(topic, category, title, metaDescription, contentHtml, sourceNotes, sourceUrls, JSON.stringify(labels)).first();
  return json({ success: true, message: "Draft saved to the server.", id: inserted.id });
}

async function publishDraft(env, id) {
  await ensureDraftTable(env);
  const draft = await env.DB.prepare("SELECT * FROM blogger_drafts WHERE id = ?").bind(id).first();
  if (!draft) return json({ success: false, message: "Draft not found." }, 404);
  if (draft.status === "published") return json({ success: false, message: "This draft is already published.", url: draft.blogger_url }, 409);
  if (!draft.title || !draft.content_html) return json({ success: false, message: "Draft is missing a title or article content." }, 400);

  const account = await getBloggerAccount(env);
  if (!account) return json({ success: false, message: "Blogger is not connected. Reconnect Blogger first." }, 409);
  const { accessToken } = await getUsableBloggerToken(account, env);
  const labels = (() => { try { return JSON.parse(draft.labels_json || "[]"); } catch { return []; } })();
  const endpoint = `${BLOGGER_BLOG_URL}${encodeURIComponent(TARGET_BLOG_ID)}/posts?isDraft=false`;
  const response = await fetch(endpoint, {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ kind: "blogger#post", title: draft.title, content: sanitizeArticleHtml(draft.content_html), labels })
  });
  const result = await response.json();
  if (!response.ok || !result.id) {
    console.error("Blogger publish failed:", response.status, result?.error?.message || "unknown error");
    return json({ success: false, message: "Blogger could not publish this article. Check the Blogger connection and try again." }, 502);
  }
  await env.DB.prepare(`
    UPDATE blogger_drafts SET status = 'published', blogger_post_id = ?, blogger_url = ?,
      published_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?
  `).bind(String(result.id), result.url || "", id).run();
  return json({ success: true, message: "Article published to Blogger.", post: { id: String(result.id), title: result.title || draft.title, url: result.url || "" } });
}

/* ------------------------------------------------------------------ */
/* Daily Blogger automation                                            */
/* ------------------------------------------------------------------ */

const DAILY_AUTO_TIMEZONE = "Asia/Karachi";
const DAILY_AUTO_LOCAL_HOUR = 10;
const DAILY_AUTO_CRON_UTC = "0 5 * * *"; // 10:00 Pakistan time (UTC+5)
const DAILY_AUTO_MAX_AGE_HOURS = 72;

async function ensureAutomationTables(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS daily_auto_settings (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      enabled INTEGER NOT NULL DEFAULT 0,
      posts_per_day INTEGER NOT NULL DEFAULT 1,
      publish_hour_local INTEGER NOT NULL DEFAULT 10,
      timezone TEXT NOT NULL DEFAULT 'Asia/Karachi',
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
  `).run();
  await env.DB.prepare(`
    INSERT OR IGNORE INTO daily_auto_settings
      (id, enabled, posts_per_day, publish_hour_local, timezone)
    VALUES (1, 0, 1, 10, 'Asia/Karachi')
  `).run();
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS daily_auto_runs (
      run_date TEXT PRIMARY KEY,
      status TEXT NOT NULL,
      draft_id INTEGER,
      blogger_post_id TEXT,
      blogger_url TEXT,
      message TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      completed_at TEXT
    )
  `).run();
}

function localDateKey(date = new Date(), timeZone = DAILY_AUTO_TIMEZONE) {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(date);
  const values = Object.fromEntries(parts.map((p) => [p.type, p.value]));
  return `${values.year}-${values.month}-${values.day}`;
}

async function automationStatus(env) {
  await ensureAutomationTables(env);
  const settings = await env.DB.prepare("SELECT * FROM daily_auto_settings WHERE id = 1").first();
  const latest = await env.DB.prepare("SELECT * FROM daily_auto_runs ORDER BY run_date DESC LIMIT 1").first();
  return json({
    success: true,
    enabled: !!settings?.enabled,
    postsPerDay: 1,
    timezone: DAILY_AUTO_TIMEZONE,
    publishTime: "10:00",
    publishTimeLabel: "10:00 AM Pakistan time",
    cronUtc: DAILY_AUTO_CRON_UTC,
    latestRun: latest ? {
      date: latest.run_date,
      status: latest.status,
      message: latest.message,
      bloggerUrl: latest.blogger_url || "",
      completedAt: latest.completed_at || null
    } : null
  });
}

async function startDailyAutomation(env) {
  await ensureAutomationTables(env);
  const blogger = await getBloggerAccount(env);
  if (!blogger) return json({ success: false, message: "Blogger is not connected. Connect and test Blogger before starting automatic publishing." }, 409);
  if (!env.AI || typeof env.AI.run !== "function") return json({ success: false, message: "Workers AI binding is not available." }, 503);
  await env.DB.prepare(`
    UPDATE daily_auto_settings
    SET enabled = 1, posts_per_day = 1, publish_hour_local = ?, timezone = ?, updated_at = CURRENT_TIMESTAMP
    WHERE id = 1
  `).bind(DAILY_AUTO_LOCAL_HOUR, DAILY_AUTO_TIMEZONE).run();
  return json({
    success: true,
    enabled: true,
    postsPerDay: 1,
    publishTime: "10:00 AM",
    timezone: DAILY_AUTO_TIMEZONE,
    message: "Daily auto-publishing is enabled. KING AI will prepare and publish at most one sourced article each day at 10:00 AM Pakistan time. It will skip a day if it cannot find enough recent independent sources."
  });
}

async function stopDailyAutomation(env) {
  await ensureAutomationTables(env);
  await env.DB.prepare("UPDATE daily_auto_settings SET enabled = 0, updated_at = CURRENT_TIMESTAMP WHERE id = 1").run();
  return json({ success: true, enabled: false, message: "Daily automatic publishing is paused. No new posts will be published by the scheduler." });
}

async function getRecentlyUsedSourceUrls(env) {
  await ensureDraftTable(env);
  const rows = await env.DB.prepare(`
    SELECT source_urls FROM blogger_drafts
    WHERE created_at >= datetime('now', '-30 days')
    ORDER BY id DESC LIMIT 200
  `).all();
  const used = new Set();
  for (const row of (rows.results || [])) {
    const matches = String(row.source_urls || "").match(/https?:\/\/[^\s]+/gi) || [];
    for (const url of matches) used.add(url.replace(/[),.;]+$/, "").replace(/\/$/, "").toLowerCase());
  }
  return used;
}

async function runDailyAutoPublish(env) {
  let runDate = localDateKey();
  try {
    await ensureAutomationTables(env);
    const settings = await env.DB.prepare("SELECT * FROM daily_auto_settings WHERE id = 1").first();
    if (!settings || !settings.enabled) return;

    // Insert a unique daily lock first, so retries or duplicate Cron events cannot double-publish.
    const lockResult = await env.DB.prepare(`
      INSERT OR IGNORE INTO daily_auto_runs (run_date, status, message)
      VALUES (?, 'running', 'Daily run started.')
    `).bind(runDate).run();
    if (!lockResult.meta || lockResult.meta.changes !== 1) {
      console.log("Daily automation already ran or started for", runDate);
      return;
    }

    const account = await getBloggerAccount(env);
    if (!account) throw new Error("Blogger is disconnected. Daily run stopped without publishing.");
    if (!env.AI || typeof env.AI.run !== "function") throw new Error("Workers AI binding is unavailable.");

    const research = await collectCryptoNews();
    const now = Date.now();
    const fresh = research.items.filter((item) => {
      if (!item.timestamp || !item.summary || item.summary.length < 80) return false;
      const age = now - item.timestamp;
      return age >= -2 * 60 * 60 * 1000 && age <= DAILY_AUTO_MAX_AGE_HOURS * 60 * 60 * 1000;
    });
    const usedUrls = await getRecentlyUsedSourceUrls(env);
    const unseen = fresh.filter((item) => !usedUrls.has(item.link.replace(/\/$/, "").toLowerCase()));
    const selected = chooseRelatedItems(unseen).slice(0, 3);
    const publishers = new Set(selected.map((item) => item.publisher));

    // Automatic public publishing is gated on at least two recent, distinct publishers.
    if (selected.length < 2 || publishers.size < 2) {
      const message = "Skipped safely: fewer than two related, recent, unused publisher sources were available. No post was published.";
      await env.DB.prepare(`UPDATE daily_auto_runs SET status = 'skipped', message = ?, completed_at = CURRENT_TIMESTAMP WHERE run_date = ?`).bind(message, runDate).run();
      console.log(message, { feedsOk: research.feedsOk, feedsFailed: research.feedsFailed });
      return;
    }

    const lead = selected[0];
    const category = categorizeTopic(lead.title, lead.summary);
    const sourceNotes = selected.map((item, index) => [
      `Source ${index + 1}: ${item.publisher}`,
      `Headline: ${item.title}`,
      `Published: ${item.published}`,
      `RSS summary: ${item.summary}`
    ].join("\n")).join("\n\n").slice(0, 12000);
    const sourceUrls = selected.map((item) => `${item.publisher}: ${item.link}`).join("\n").slice(0, 4000);

    const draft = await generateArticleDraft(env, {
      topic: lead.title,
      category,
      sourceNotes,
      sourceUrls
    });
    if (draft instanceof Response) {
      const result = await draft.json().catch(() => ({}));
      throw new Error(result.message || "AI could not prepare today's article.");
    }
    if (!draft?.id || !draft?.title || !draft?.contentHtml) {
      throw new Error("AI did not return a complete article draft. Nothing was published.");
    }

    const publishResponse = await publishDraft(env, Number(draft.id));
    const publishResult = await publishResponse.json().catch(() => ({}));
    if (!publishResponse.ok || !publishResult.success || !publishResult.post?.id) {
      throw new Error(publishResult.message || "Blogger did not confirm publication. Please check the saved draft.");
    }

    const finalMessage = `Published one article from ${publishers.size} recent publisher sources.`;
    await env.DB.prepare(`
      UPDATE daily_auto_runs
      SET status = 'published', draft_id = ?, blogger_post_id = ?, blogger_url = ?,
          message = ?, completed_at = CURRENT_TIMESTAMP
      WHERE run_date = ?
    `).bind(Number(draft.id), String(publishResult.post.id), publishResult.post.url || "", finalMessage, runDate).run();
    console.log("Daily Blogger auto-publish successful:", runDate, publishResult.post.url || "(URL unavailable)");
  } catch (error) {
    const message = safeString(error?.message || "Daily automation failed.", 500);
    try {
      await env.DB.prepare(`
        UPDATE daily_auto_runs SET status = 'failed', message = ?, completed_at = CURRENT_TIMESTAMP
        WHERE run_date = ? AND status = 'running'
      `).bind(message, runDate).run();
    } catch (dbError) {
      console.error("Could not record daily automation failure:", dbError?.message || "unknown error");
    }
    console.error("Daily Blogger automation failed:", message);
  }
}

/* ------------------------------------------------------------------ */
/* API router                                                          */
/* ------------------------------------------------------------------ */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    try {
      if (path === "/api/health" && method === "GET") {
        const result = await env.DB.prepare("SELECT 1 AS ok").first();
        return json({ success: true, message: "KING AI Database connected!", result });
      }

      if (path === "/api/dashboard" && method === "GET") {
        await ensureDraftTable(env);
        const queries = await Promise.all([
          env.DB.prepare("SELECT COUNT(*) AS total FROM campaigns").first(),
          env.DB.prepare("SELECT COUNT(*) AS total FROM blogger_drafts WHERE status = 'published'").first(),
          env.DB.prepare("SELECT COUNT(*) AS total FROM social_accounts").first(),
          env.DB.prepare("SELECT COUNT(*) AS total FROM approvals WHERE status = 'pending'").first(),
          env.DB.prepare("SELECT COALESCE(SUM(visitors), 0) AS total FROM analytics").first(),
          env.DB.prepare("SELECT COALESCE(SUM(clicks), 0) AS total FROM analytics").first()
        ]);
        return json({ success: true, stats: {
          campaigns: queries[0].total,
          posts: queries[1].total,
          socialAccounts: queries[2].total,
          pendingApprovals: queries[3].total,
          visitors: queries[4].total,
          clicks: queries[5].total
        }});
      }

      if (path === "/api/campaigns" && method === "GET") {
        const result = await env.DB.prepare("SELECT * FROM campaigns ORDER BY id DESC LIMIT 100").all();
        return json({ success: true, campaigns: result.results || [] });
      }
      if (path === "/api/content" && method === "GET") {
        const result = await env.DB.prepare("SELECT * FROM content_queue ORDER BY id DESC LIMIT 100").all();
        return json({ success: true, content: result.results || [] });
      }
      if (path === "/api/analytics" && method === "GET") {
        const result = await env.DB.prepare("SELECT * FROM analytics ORDER BY id DESC LIMIT 100").all();
        return json({ success: true, analytics: result.results || [] });
      }

      if (path === "/api/oauth/google/start" && method === "GET") return startGoogleOAuth(env);
      if (path === "/api/oauth/google/callback" && method === "GET") return googleCallback(request, env);

      if (path === "/api/blogger/status" && method === "GET") {
        const account = await getBloggerAccount(env);
        return json({ success: true, connected: !!account, blogName: account?.account_name || null,
          blogId: account?.external_account_id || null, targetBlogId: TARGET_BLOG_ID,
          matchesTargetBlog: !!account && String(account.external_account_id) === TARGET_BLOG_ID });
      }
      if (path === "/api/blogger/test" && method === "GET") {
        const account = await getBloggerAccount(env);
        if (!account) return json({ success: false, connected: false, message: "Blogger is not connected yet" }, 404);
        const blog = await testBloggerConnection(account, env);
        return json({ success: true, connected: true, blog });
      }

      if (path === "/api/config-check" && method === "GET") {
        const checks = {
          d1Binding: !!env.DB,
          assetsBinding: !!env.ASSETS,
          googleClientId: !!env.GOOGLE_CLIENT_ID,
          googleClientSecret: !!env.GOOGLE_CLIENT_SECRET,
          tokenEncryptionKey: !!env.GOOGLE_TOKEN_ENCRYPTION_KEY
        };
        const features = {
          aiBinding: !!env.AI && typeof env.AI.run === "function",
          adminApiKey: !!env.KING_ADMIN_API_KEY
        };
        let database = "not_checked";
        try {
          const ping = await env.DB.prepare("SELECT 1 AS ok").first();
          database = ping && ping.ok === 1 ? "connected" : "unexpected_response";
        } catch { database = "error"; }
        const missing = Object.keys(checks).filter((key) => !checks[key]);
        return json({ success: missing.length === 0 && database === "connected", checks, features, database,
          redirectUri: REDIRECT_URI, targetBlogId: TARGET_BLOG_ID, missing });
      }

      if (path === "/api/admin/ping" && method === "GET") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return json({ success: true, authenticated: true });
      }

      if (path === "/api/automation/status" && method === "GET") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return await automationStatus(env);
      }

      if (path === "/api/automation/start" && method === "POST") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return await startDailyAutomation(env);
      }

      if (path === "/api/automation/stop" && method === "POST") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return await stopDailyAutomation(env);
      }

      if (path === "/api/ai/generate-article" && method === "POST") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return await generateArticle(request, env);
      }

      // This is the endpoint called by the dashboard's automatic research button.
      if (path === "/api/ai/research-and-generate" && method === "POST") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        if (!env.AI || typeof env.AI.run !== "function") {
          return json({ success: false, message: "Workers AI binding AI is not available." }, 503);
        }
        return await researchAndGenerateArticle(env);
      }

      if (path === "/api/blogger/drafts" && method === "GET") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return await listDrafts(env);
      }
      if (path === "/api/blogger/drafts" && method === "POST") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return await saveDraft(request, env);
      }

      const draftMatch = path.match(/^\/api\/blogger\/drafts\/(\d+)$/);
      if (draftMatch && method === "GET") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return await getDraft(env, Number(draftMatch[1]));
      }
      if (draftMatch && method === "PATCH") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return await saveDraft(request, env, Number(draftMatch[1]));
      }
      if (draftMatch && method === "DELETE") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        await ensureDraftTable(env);
        const existing = await env.DB.prepare("SELECT status FROM blogger_drafts WHERE id = ?").bind(Number(draftMatch[1])).first();
        if (!existing) return json({ success: false, message: "Draft not found." }, 404);
        if (existing.status === "published") return json({ success: false, message: "Published articles cannot be deleted here." }, 409);
        await env.DB.prepare("DELETE FROM blogger_drafts WHERE id = ?").bind(Number(draftMatch[1])).run();
        return json({ success: true, message: "Draft deleted." });
      }

      const publishMatch = path.match(/^\/api\/blogger\/drafts\/(\d+)\/publish$/);
      if (publishMatch && method === "POST") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return await publishDraft(env, Number(publishMatch[1]));
      }

      if (path.startsWith("/api/")) return json({ success: false, message: "API endpoint not found" }, 404);
      return env.ASSETS.fetch(request);
    } catch (error) {
      console.error("KING AI request failed:", path, error && error.message ? error.message : "unknown error");
      return json({ success: false, message: error?.message || "Server error. Check Cloudflare configuration." }, 500);
    }
  },
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(runDailyAutoPublish(env));
  }
};
