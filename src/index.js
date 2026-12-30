/**
 * KING AI TRAFFIC MANAGER
 * Cloudflare Worker — ES Module
 *
 * Existing bindings:
 *   DB      -> D1 database (king-ai-database)
 *   ASSETS  -> Static assets
 * New binding:
 *   AI      -> Cloudflare Workers AI
 *
 * Secrets:
 *   GOOGLE_CLIENT_ID
 *   GOOGLE_CLIENT_SECRET
 *   GOOGLE_TOKEN_ENCRYPTION_KEY
 *   KING_ADMIN_API_KEY
 */

const REDIRECT_URI =
  "https://king-ai-traffic-manager.lahorelahore081.workers.dev/api/oauth/google/callback";
const TARGET_BLOG_ID = "401016041786577347";
const SYSTEM_EMAIL = "owner@king-ai.local";
const AI_MODEL = "@cf/google/gemma-4-26b-a4b-it";

const GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const BLOGGER_BLOGS_URL = "https://www.googleapis.com/blogger/v3/users/self/blogs";
const BLOGGER_BLOG_URL = "https://www.googleapis.com/blogger/v3/blogs/";
const STATE_COOKIE = "king_google_state";
const STATE_COOKIE_PATH = "/api/oauth/google";

/* ------------------------------------------------------------------ */
/* Response and request helpers                                        */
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
  const item = cookie
    .split(";")
    .map((x) => x.trim())
    .find((x) => x.startsWith(name + "="));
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
    return json({
      success: false,
      message: "Admin security is not configured. Add KING_ADMIN_API_KEY as a Worker Secret."
    }, 503);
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
  if (!env.GOOGLE_TOKEN_ENCRYPTION_KEY) {
    throw new Error("Encryption secret is missing");
  }
  const raw = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(env.GOOGLE_TOKEN_ENCRYPTION_KEY)
  );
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
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(value)
  );
  const combined = new Uint8Array(12 + encrypted.byteLength);
  combined.set(iv);
  combined.set(new Uint8Array(encrypted), 12);
  return toBase64(combined);
}

async function decryptToken(value, env) {
  const key = await getEncryptionKey(env);
  const bytes = Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
  if (bytes.length < 29) throw new Error("Stored token data is invalid");
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes.slice(0, 12) },
    key,
    bytes.slice(12)
  );
  return new TextDecoder().decode(decrypted);
}

/* ------------------------------------------------------------------ */
/* Blogger account storage and OAuth                                   */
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
    `INSERT INTO users (name, email)
     VALUES ('KING AI Owner', ?)
     ON CONFLICT(email) DO NOTHING`
  ).bind(SYSTEM_EMAIL).run();

  const user = await env.DB.prepare("SELECT id FROM users WHERE email = ?")
    .bind(SYSTEM_EMAIL).first();
  if (!user || !user.id) throw new Error("Could not resolve the KING AI owner account");

  const accessEncrypted = await encryptToken(tokens.access_token, env);
  const refreshEncrypted = tokens.refresh_token
    ? await encryptToken(tokens.refresh_token, env)
    : null;

  const existing = await env.DB.prepare(
    `SELECT id, refresh_token_encrypted FROM social_accounts
     WHERE user_id = ? AND platform = 'blogger' AND external_account_id = ? LIMIT 1`
  ).bind(user.id, String(blog.id)).first();

  if (existing) {
    await env.DB.prepare(
      `UPDATE social_accounts SET account_name = ?, status = 'connected',
       access_token_encrypted = ?, refresh_token_encrypted = ? WHERE id = ?`
    ).bind(
      blog.name,
      accessEncrypted,
      refreshEncrypted || existing.refresh_token_encrypted,
      existing.id
    ).run();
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

  const blogResponse = await fetch(BLOGGER_BLOGS_URL, {
    headers: { Authorization: `Bearer ${tokens.access_token}` }
  });
  const blogData = await blogResponse.json();
  if (!blogResponse.ok) return text("Could not access your Blogger blogs.", 400, { "Set-Cookie": clearCookie });
  const blogs = Array.isArray(blogData.items) ? blogData.items : [];
  const blog = blogs.find((item) => String(item.id) === TARGET_BLOG_ID);
  if (!blog) {
    return text(`Blogger blog ID ${TARGET_BLOG_ID} was not found in this Google account.`, 404, {
      "Set-Cookie": clearCookie
    });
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
  await env.DB.prepare("UPDATE social_accounts SET access_token_encrypted = ? WHERE id = ?")
    .bind(encrypted, account.id).run();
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
  const blog = await response.json();
  return { accessToken, blog };
}

async function testBloggerConnection(account, env) {
  const result = await getUsableBloggerToken(account, env);
  return { id: result.blog.id, name: result.blog.name, url: result.blog.url };
}

/* ------------------------------------------------------------------ */
/* Article drafts and AI generation                                    */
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
  // Strip active/embedded content and event handlers before sending to Blogger.
  html = html.replace(/<(script|style|iframe|object|embed|form|svg|math)[^>]*>[\s\S]*?<\/\1\s*>/gi, "");
  html = html.replace(/<(script|style|iframe|object|embed|form|svg|math)\b[^>]*\/?\s*>/gi, "");
  html = html.replace(/\s+on[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "");
  html = html.replace(/\s+(srcdoc|formaction|style)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)/gi, "");
  html = html.replace(/javascript\s*:/gi, "");
  const allowed = "p|h2|h3|h4|ul|ol|li|strong|b|em|i|a|blockquote|code|pre|br|hr";
  html = html.replace(new RegExp(`<(?!(?:\\/?(?:${allowed})\\b))[^>]*>`, "gi"), "");
  // Remove all tag attributes; Blogger receives safe, simple HTML only.
  html = html.replace(new RegExp(`<((?:${allowed}))\\b[^>]*>`, "gi"), "<$1>");
  return html.trim();
}

function extractModelText(result) {
  if (typeof result === "string") return result;
  if (typeof result?.response === "string") return result.response;
  if (typeof result?.choices?.[0]?.message?.content === "string") return result.choices[0].message.content;
  if (typeof result?.output_text === "string") return result.output_text;
  return "";
}

function parseModelJson(raw) {
  const cleaned = raw.trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/i, "");
  try { return JSON.parse(cleaned); } catch { /* try the first JSON object */ }
  const start = cleaned.indexOf("{");
  const end = cleaned.lastIndexOf("}");
  if (start >= 0 && end > start) return JSON.parse(cleaned.slice(start, end + 1));
  throw new Error("AI returned an unreadable article format. Please generate again.");
}

async function generateArticle(request, env) {
  if (!env.AI || typeof env.AI.run !== "function") {
    return json({
      success: false,
      message: "Cloudflare Workers AI is not connected yet. Add the AI binding named AI, then deploy again."
    }, 503);
  }
  const body = await readJson(request);
  const topic = safeString(body.topic, 300);
  const category = safeString(body.category, 80) || "Crypto News";
  const sourceNotes = safeString(body.sourceNotes, 12000);
  const sourceUrls = safeString(body.sourceUrls, 4000);
  if (topic.length < 5) return json({ success: false, message: "Please enter an article topic (at least 5 characters)." }, 400);

  const systemPrompt = `You are the careful English-language editor of a cryptocurrency education and news blog. Create a useful, original article draft in clear professional English. Do not give personalized investment advice. Do not invent live prices, dates, breaking events, company statements, regulatory decisions, quotes, statistics, or sources. You cannot open or verify URLs. Use only facts explicitly supplied in Source notes. If the notes do not contain verified current facts, write an evergreen explainer or clearly describe uncertainty; do not pretend the topic is breaking news. Avoid hype and guaranteed predictions. Include a short neutral disclaimer that the article is educational and not investment advice. Return ONLY valid JSON with this exact shape: {"title":"...","metaDescription":"...","labels":["..."],"contentHtml":"..."}. contentHtml must use simple HTML tags only: p, h2, h3, ul, ol, li, strong, em, blockquote. Aim for 700-1000 words, a clear introduction, informative sections, and conclusion. No markdown fences.`;
  const userPrompt = `Topic: ${topic}\nCategory: ${category}\nSource notes (the only factual source material you may rely on):\n${sourceNotes || "No source notes supplied. Write an evergreen educational explainer and avoid claims about current events."}\nSource URLs (not opened or verified by the AI; do not invent facts from them):\n${sourceUrls || "None supplied"}\nAudience: global readers, especially readers in the UK, Europe, Canada and the United States. Write in English.`;

  const result = await env.AI.run(AI_MODEL, {
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: userPrompt }
    ],
    max_tokens: 3000,
    temperature: 0.25
  });
  const raw = extractModelText(result);
  if (!raw) throw new Error("AI did not return any article text");
  const article = parseModelJson(raw);
  const title = safeString(article.title, 300);
  const metaDescription = safeString(article.metaDescription, 500);
  const contentHtml = sanitizeArticleHtml(article.contentHtml);
  const labels = Array.isArray(article.labels)
    ? article.labels.map((x) => safeString(x, 40)).filter(Boolean).slice(0, 10)
    : [];
  if (!title || contentHtml.length < 100) throw new Error("AI returned an incomplete article. Please generate again.");

  await ensureDraftTable(env);
  const inserted = await env.DB.prepare(`
    INSERT INTO blogger_drafts
      (topic, category, title, meta_description, content_html, source_notes, source_urls, labels_json, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'draft') RETURNING id
  `).bind(topic, category, title, metaDescription, contentHtml, sourceNotes, sourceUrls, JSON.stringify(labels)).first();

  return json({
    success: true,
    message: "AI article draft created. Review it before publishing.",
    draft: {
      id: inserted.id,
      topic,
      category,
      title,
      metaDescription,
      contentHtml,
      labels,
      status: "draft"
    }
  });
}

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
  const draft = await env.DB.prepare("SELECT * FROM blogger_drafts WHERE id = ?")
    .bind(id).first();
  if (!draft) return json({ success: false, message: "Draft not found." }, 404);
  let labels = [];
  try { labels = JSON.parse(draft.labels_json || "[]"); } catch { labels = []; }
  return json({
    success: true,
    draft: {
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
    }
  });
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
  const labels = Array.isArray(body.labels)
    ? body.labels.map((x) => safeString(x, 40)).filter(Boolean).slice(0, 10)
    : [];
  if (!title || contentHtml.length < 20) {
    return json({ success: false, message: "Enter an article title and content before saving." }, 400);
  }

  if (id !== null) {
    const existing = await env.DB.prepare("SELECT id, status FROM blogger_drafts WHERE id = ?")
      .bind(id).first();
    if (!existing) return json({ success: false, message: "Draft not found." }, 404);
    if (existing.status === "published") {
      return json({ success: false, message: "This article has already been published and cannot be edited here." }, 409);
    }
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
  const draft = await env.DB.prepare("SELECT * FROM blogger_drafts WHERE id = ?")
    .bind(id).first();
  if (!draft) return json({ success: false, message: "Draft not found." }, 404);
  if (draft.status === "published") {
    return json({ success: false, message: "This draft is already published.", url: draft.blogger_url }, 409);
  }
  if (!draft.title || !draft.content_html) {
    return json({ success: false, message: "Draft is missing a title or article content." }, 400);
  }

  const account = await getBloggerAccount(env);
  if (!account) return json({ success: false, message: "Blogger is not connected. Reconnect Blogger first." }, 409);
  const { accessToken } = await getUsableBloggerToken(account, env);
  const labels = (() => { try { return JSON.parse(draft.labels_json || "[]"); } catch { return []; } })();
  const endpoint = `${BLOGGER_BLOG_URL}${encodeURIComponent(TARGET_BLOG_ID)}/posts?isDraft=false`;
  const response = await fetch(endpoint, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      kind: "blogger#post",
      title: draft.title,
      content: sanitizeArticleHtml(draft.content_html),
      labels
    })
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

  return json({
    success: true,
    message: "Article published to Blogger.",
    post: { id: String(result.id), title: result.title || draft.title, url: result.url || "" }
  });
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
        return json({
          success: true,
          connected: !!account,
          blogName: account?.account_name || null,
          blogId: account?.external_account_id || null,
          targetBlogId: TARGET_BLOG_ID,
          matchesTargetBlog: !!account && String(account.external_account_id) === TARGET_BLOG_ID
        });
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
        return json({
          success: missing.length === 0 && database === "connected",
          checks,
          features,
          database,
          redirectUri: REDIRECT_URI,
          targetBlogId: TARGET_BLOG_ID,
          missing
        });
      }

      if (path === "/api/admin/ping" && method === "GET") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return json({ success: true, authenticated: true });
      }

      if (path === "/api/ai/generate-article" && method === "POST") {
        const denied = requireAdmin(request, env);
        if (denied) return denied;
        return await generateArticle(request, env);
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
  }
};
