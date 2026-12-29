/**
 * KING AI TRAFFIC MANAGER
 * Cloudflare Worker — ES Module
 *
 * Bindings required:
 *   DB      -> D1 database (king-ai-database)
 *   ASSETS  -> Static assets
 *
 * Secrets required:
 *   GOOGLE_CLIENT_ID
 *   GOOGLE_CLIENT_SECRET
 *   GOOGLE_TOKEN_ENCRYPTION_KEY
 */

const REDIRECT_URI =
  "https://king-ai-traffic-manager.lahorelahore081.workers.dev/api/oauth/google/callback";

// Exact Blogger blog ID (string comparison — Blogger returns numeric ids).
const TARGET_BLOG_ID = "401016041786577347";

const SYSTEM_EMAIL = "owner@king-ai.local";

const GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const BLOGGER_BLOGS_URL = "https://www.googleapis.com/blogger/v3/users/self/blogs";
const BLOGGER_BLOG_URL = "https://www.googleapis.com/blogger/v3/blogs/";

const STATE_COOKIE = "king_google_state";
const STATE_COOKIE_PATH = "/api/oauth/google";

/* ------------------------------------------------------------------ */
/* Response helpers                                                    */
/* ------------------------------------------------------------------ */

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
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

/* ------------------------------------------------------------------ */
/* Small utilities                                                     */
/* ------------------------------------------------------------------ */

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
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt"
  ]);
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
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes.slice(0, 12) },
    key,
    bytes.slice(12)
  );
  return new TextDecoder().decode(decrypted);
}

/* ------------------------------------------------------------------ */
/* Blogger account storage                                             */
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
  )
    .bind(SYSTEM_EMAIL)
    .run();

  const user = await env.DB.prepare("SELECT id FROM users WHERE email = ?")
    .bind(SYSTEM_EMAIL)
    .first();

  if (!user || !user.id) {
    throw new Error("Could not resolve the KING AI owner account");
  }

  const accessEncrypted = await encryptToken(tokens.access_token, env);
  const refreshEncrypted = tokens.refresh_token
    ? await encryptToken(tokens.refresh_token, env)
    : null;

  const existing = await env.DB.prepare(
    `SELECT id, refresh_token_encrypted
     FROM social_accounts
     WHERE user_id = ? AND platform = 'blogger'
       AND external_account_id = ?
     LIMIT 1`
  )
    .bind(user.id, String(blog.id))
    .first();

  if (existing) {
    await env.DB.prepare(
      `UPDATE social_accounts
       SET account_name = ?,
           status = 'connected',
           access_token_encrypted = ?,
           refresh_token_encrypted = ?
       WHERE id = ?`
    )
      .bind(
        blog.name,
        accessEncrypted,
        refreshEncrypted || existing.refresh_token_encrypted,
        existing.id
      )
      .run();
  } else {
    await env.DB.prepare(
      `INSERT INTO social_accounts
       (user_id, platform, account_name, external_account_id,
        status, access_token_encrypted, refresh_token_encrypted)
       VALUES (?, 'blogger', ?, ?, 'connected', ?, ?)`
    )
      .bind(
        user.id,
        blog.name,
        String(blog.id),
        accessEncrypted,
        refreshEncrypted
      )
      .run();
  }
}

/* ------------------------------------------------------------------ */
/* Google OAuth                                                        */
/* ------------------------------------------------------------------ */

async function startGoogleOAuth(env) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return json(
      { success: false, message: "Google OAuth secrets are missing" },
      500
    );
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
    headers: {
      Location: googleUrl.toString(),
      "Set-Cookie": stateCookie(state, 600)
    }
  });
}

async function googleCallback(request, env) {
  const url = new URL(request.url);
  const clearCookie = stateCookie("", 0);

  const state = url.searchParams.get("state");
  const savedState = getCookie(request, STATE_COOKIE);

  if (!state || !savedState || state !== savedState) {
    return text("Google security check failed. Please reconnect.", 400, {
      "Set-Cookie": clearCookie
    });
  }

  if (url.searchParams.get("error")) {
    return text("Google authorization was cancelled.", 400, {
      "Set-Cookie": clearCookie
    });
  }

  const code = url.searchParams.get("code");
  if (!code) {
    return text("Google authorization code is missing.", 400, {
      "Set-Cookie": clearCookie
    });
  }

  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return text("Google OAuth secrets are missing.", 500, {
      "Set-Cookie": clearCookie
    });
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
    return text("Google token exchange failed. Check OAuth settings.", 400, {
      "Set-Cookie": clearCookie
    });
  }

  const blogResponse = await fetch(BLOGGER_BLOGS_URL, {
    headers: { Authorization: `Bearer ${tokens.access_token}` }
  });

  const blogData = await blogResponse.json();

  if (!blogResponse.ok) {
    return text("Could not access your Blogger blogs.", 400, {
      "Set-Cookie": clearCookie
    });
  }

  const blogs = Array.isArray(blogData.items) ? blogData.items : [];

  // Exact blog ID match — no blog-name matching anywhere.
  const blog = blogs.find((item) => String(item.id) === TARGET_BLOG_ID);

  if (!blog) {
    return text(
      `Blogger blog ID ${TARGET_BLOG_ID} was not found in this Google account.`,
      404,
      { "Set-Cookie": clearCookie }
    );
  }

  await saveBloggerConnection(env, blog, tokens);

  return text("SUCCESS! Blogger account connected.", 200, {
    "Set-Cookie": clearCookie
  });
}

async function refreshAccessToken(account, env) {
  if (!account.refresh_token_encrypted) {
    throw new Error("Reconnect Blogger to obtain a refresh token");
  }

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

  if (!response.ok || !result.access_token) {
    throw new Error("Google token refresh failed");
  }

  const encrypted = await encryptToken(result.access_token, env);

  await env.DB.prepare(
    "UPDATE social_accounts SET access_token_encrypted = ? WHERE id = ?"
  )
    .bind(encrypted, account.id)
    .run();

  return result.access_token;
}

async function testBloggerConnection(account, env) {
  let accessToken = await decryptToken(account.access_token_encrypted, env);

  const blogUrl =
    BLOGGER_BLOG_URL + encodeURIComponent(String(account.external_account_id));

  let response = await fetch(blogUrl, {
    headers: { Authorization: `Bearer ${accessToken}` }
  });

  if (response.status === 401) {
    accessToken = await refreshAccessToken(account, env);
    response = await fetch(blogUrl, {
      headers: { Authorization: `Bearer ${accessToken}` }
    });
  }

  const result = await response.json();

  if (!response.ok) {
    throw new Error("Blogger connection test failed");
  }

  return {
    id: result.id,
    name: result.name,
    url: result.url
  };
}

/* ------------------------------------------------------------------ */
/* Router                                                              */
/* ------------------------------------------------------------------ */

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (path === "/api/health" && request.method === "GET") {
        const result = await env.DB.prepare("SELECT 1 AS ok").first();
        return json({
          success: true,
          message: "KING AI Database connected!",
          result
        });
      }

      if (path === "/api/dashboard" && request.method === "GET") {
        const queries = await Promise.all([
          env.DB.prepare("SELECT COUNT(*) AS total FROM campaigns").first(),
          env.DB.prepare("SELECT COUNT(*) AS total FROM content_queue").first(),
          env.DB.prepare("SELECT COUNT(*) AS total FROM social_accounts").first(),
          env.DB.prepare(
            "SELECT COUNT(*) AS total FROM approvals WHERE status = 'pending'"
          ).first(),
          env.DB.prepare(
            "SELECT COALESCE(SUM(visitors), 0) AS total FROM analytics"
          ).first(),
          env.DB.prepare(
            "SELECT COALESCE(SUM(clicks), 0) AS total FROM analytics"
          ).first()
        ]);

        return json({
          success: true,
          stats: {
            campaigns: queries[0].total,
            posts: queries[1].total,
            socialAccounts: queries[2].total,
            pendingApprovals: queries[3].total,
            visitors: queries[4].total,
            clicks: queries[5].total
          }
        });
      }

      if (path === "/api/campaigns" && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT * FROM campaigns ORDER BY id DESC LIMIT 100"
        ).all();
        return json({ success: true, campaigns: result.results });
      }

      if (path === "/api/content" && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT * FROM content_queue ORDER BY id DESC LIMIT 100"
        ).all();
        return json({ success: true, content: result.results });
      }

      if (path === "/api/analytics" && request.method === "GET") {
        const result = await env.DB.prepare(
          "SELECT * FROM analytics ORDER BY id DESC LIMIT 100"
        ).all();
        return json({ success: true, analytics: result.results });
      }

      if (path === "/api/oauth/google/start" && request.method === "GET") {
        return startGoogleOAuth(env);
      }

      if (path === "/api/oauth/google/callback" && request.method === "GET") {
        return googleCallback(request, env);
      }

      if (path === "/api/blogger/status" && request.method === "GET") {
        const account = await getBloggerAccount(env);
        return json({
          success: true,
          connected: !!account,
          blogName: account?.account_name || null,
          blogId: account?.external_account_id || null,
          targetBlogId: TARGET_BLOG_ID,
          matchesTargetBlog:
            !!account && String(account.external_account_id) === TARGET_BLOG_ID
        });
      }

      if (path === "/api/blogger/test" && request.method === "GET") {
        const account = await getBloggerAccount(env);

        if (!account) {
          return json(
            {
              success: false,
              connected: false,
              message: "Blogger is not connected yet"
            },
            404
          );
        }

        const blog = await testBloggerConnection(account, env);

        return json({
          success: true,
          connected: true,
          blog
        });
      }

      // Reports which bindings/secrets are present. Never returns values.
      if (path === "/api/config-check" && request.method === "GET") {
        const checks = {
          d1Binding: !!env.DB,
          assetsBinding: !!env.ASSETS,
          googleClientId: !!env.GOOGLE_CLIENT_ID,
          googleClientSecret: !!env.GOOGLE_CLIENT_SECRET,
          tokenEncryptionKey: !!env.GOOGLE_TOKEN_ENCRYPTION_KEY
        };

        let database = "not_checked";
        try {
          const ping = await env.DB.prepare("SELECT 1 AS ok").first();
          database = ping && ping.ok === 1 ? "connected" : "unexpected_response";
        } catch (error) {
          database = "error";
        }

        const missing = Object.keys(checks).filter((key) => !checks[key]);

        return json({
          success: missing.length === 0 && database === "connected",
          checks,
          database,
          redirectUri: REDIRECT_URI,
          targetBlogId: TARGET_BLOG_ID,
          missing
        });
      }

      if (path.startsWith("/api/")) {
        return json({ success: false, message: "API endpoint not found" }, 404);
      }

      return env.ASSETS.fetch(request);
    } catch (error) {
      // Log the message only — never secrets, tokens, or env values.
      console.error(
        "KING AI request failed:",
        path,
        error && error.message ? error.message : "unknown error"
      );

      return json(
        {
          success: false,
          message: "Server error. Check Cloudflare configuration."
        },
        500
      );
    }
  }
};
