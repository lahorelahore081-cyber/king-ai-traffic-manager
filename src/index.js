consconst REDIRECT_URI =
  "https://king-ai-traffic-manager.lahorelahore081.workers.dev/api/oauth/google/callback";

const TARGET_BLOG_ID = "401016041786577347";
const SYSTEM_EMAIL = "owner@king-ai.local";

const json = (data, status = 200) =>
  Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });

function randomState() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";").map(x => x.trim())
    .find(x => x.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : null;
}

async function getEncryptionKey(env) {
  if (!env.GOOGLE_TOKEN_ENCRYPTION_KEY) {
    throw new Error("Encryption secret is missing");
  }

  const raw = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(env.GOOGLE_TOKEN_ENCRYPTION_KEY)
  );

  return crypto.subtle.importKey(
    "raw",
    raw,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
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
  const bytes = Uint8Array.from(
    atob(value),
    char => char.charCodeAt(0)
  );

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes.slice(0, 12) },
    key,
    bytes.slice(12)
  );

  return new TextDecoder().decode(decrypted);
}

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

  const user = await env.DB.prepare(
    "SELECT id FROM users WHERE email = ?"
  ).bind(SYSTEM_EMAIL).first();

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
  ).bind(user.id, blog.id).first();

  if (existing) {
    await env.DB.prepare(
      `UPDATE social_accounts
       SET account_name = ?,
           status = 'connected',
           access_token_encrypted = ?,
           refresh_token_encrypted = ?
       WHERE id = ?`
    ).bind(
      blog.name,
      accessEncrypted,
      refreshEncrypted || existing.refresh_token_encrypted,
      existing.id
    ).run();
  } else {
    await env.DB.prepare(
      `INSERT INTO social_accounts
       (user_id, platform, account_name, external_account_id,
        status, access_token_encrypted, refresh_token_encrypted)
       VALUES (?, 'blogger', ?, ?, 'connected', ?, ?)`
    ).bind(
      user.id,
      blog.name,
      blog.id,
      accessEncrypted,
      refreshEncrypted
    ).run();
  }
}

async function startGoogleOAuth(env) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return json({
      success: false,
      message: "Google OAuth secrets are missing"
    }, 500);
  }

  const state = randomState();

  const googleUrl = new URL(
    "https://accounts.google.com/o/oauth2/v2/auth"
  );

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
      "Set-Cookie":
        `king_google_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/api/oauth/google; Max-Age=600`
    }
  });
}

async function googleCallback(request, env) {
  const url = new URL(request.url);
  const state = url.searchParams.get("state");
  const savedState = getCookie(request, "king_google_state");

  const clearCookie =
    "king_google_state=; HttpOnly; Secure; SameSite=Lax; Path=/api/oauth/google; Max-Age=0";

  if (!state || !savedState || state !== savedState) {
    return new Response("Google security check failed. Please reconnect.", {
      status: 400,
      headers: { "Set-Cookie": clearCookie }
    });
  }

  if (url.searchParams.get("error")) {
    return new Response("Google authorization was cancelled.", {
      status: 400,
      headers: { "Set-Cookie": clearCookie }
    });
  }

  const code = url.searchParams.get("code");

  if (!code) {
    return new Response("Google authorization code is missing.", {
      status: 400,
      headers: { "Set-Cookie": clearCookie }
    });
  }

  const tokenResponse = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        code,
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        redirect_uri: REDIRECT_URI,
        grant_type: "authorization_code"
      })
    }
  );

  const tokens = await tokenResponse.json();

  if (!tokenResponse.ok || !tokens.access_token) {
    return new Response("Google token exchange failed. Check OAuth settings.", {
      status: 400,
      headers: { "Set-Cookie": clearCookie }
    });
  }

  const blogResponse = await fetch(
    "https://www.googleapis.com/blogger/v3/users/self/blogs",
    {
      headers: {
        Authorization: `Bearer ${tokens.access_token}`
      }
    }
  );

  const blogData = await blogResponse.json();

  if (!blogResponse.ok) {
    return new Response("Could not access your Blogger blogs.", {
      status: 400,
      headers: { "Set-Cookie": clearCookie }
    });
  }

  const blogs = blogData.items || [];

 const blog = blogs.find(
  item => String(item.id) === TARGET_BLOG_ID
);
    item =>
      item.name?.trim().toLowerCase() ===
      TARGET_BLOG_NAME.toLowerCase()
  );

  if (!blog) {
    return new Response(
      `Blog "${TARGET_BLOG_NAME}" was not found in this Google account.`,
      {
        status: 404,
        headers: { "Set-Cookie": clearCookie }
      }
    );
  }

  await saveBloggerConnection(env, blog, tokens);

  return new Response(
    "SUCCESS! Cryptocurrency Today Blogger account connected.",
    {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Set-Cookie": clearCookie
      }
    }
  );
}

async function refreshAccessToken(account, env) {
  if (!account.refresh_token_encrypted) {
    throw new Error("Reconnect Blogger to obtain a refresh token");
  }

  const refreshToken = await decryptToken(
    account.refresh_token_encrypted,
    env
  );

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        refresh_token: refreshToken,
        grant_type: "refresh_token"
      })
    }
  );

  const result = await response.json();

  if (!response.ok || !result.access_token) {
    throw new Error("Google token refresh failed");
  }

  const encrypted = await encryptToken(result.access_token, env);

  await env.DB.prepare(
    "UPDATE social_accounts SET access_token_encrypted = ? WHERE id = ?"
  ).bind(encrypted, account.id).run();

  return result.access_token;
}

async function testBloggerConnection(account, env) {
  let accessToken = await decryptToken(
    account.access_token_encrypted,
    env
  );

  const blogUrl =
    "https://www.googleapis.com/blogger/v3/blogs/" +
    encodeURIComponent(account.external_account_id);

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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (path === "/api/health" && request.method === "GET") {
        const result = await env.DB
          .prepare("SELECT 1 AS ok")
          .first();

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
          env.DB.prepare("SELECT COUNT(*) AS total FROM approvals WHERE status = 'pending'").first(),
          env.DB.prepare("SELECT COALESCE(SUM(visitors), 0) AS total FROM analytics").first(),
          env.DB.prepare("SELECT COALESCE(SUM(clicks), 0) AS total FROM analytics").first()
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
          blogId: account?.external_account_id || null
        });
      }

      if (path === "/api/blogger/test" && request.method === "GET") {
        const account = await getBloggerAccount(env);

        if (!account) {
          return json({
            success: false,
            connected: false,
            message: "Blogger is not connected yet"
          }, 404);
        }

        const blog = await testBloggerConnection(account, env);

        return json({
          success: true,
          connected: true,
          blog
        });
      }

      if (path.startsWith("/api/")) {
        return json({
          success: false,
          message: "API endpoint not found"
        }, 404);
      }

      return env.ASSETS.fetch(request);

    } catch (error) {
      return json({
        success: false,
        message: "Server error. Check Cloudflare configuration."
      }, 500);
    }
  }
};t REDIRECT_URI =
  "https://king-ai-traffic-manager.lahorelahore081.workers.dev/api/oauth/google/callback";

const TARGET_BLOG_ID = "401016041786577347";
const SYSTEM_EMAIL = "owner@king-ai.local";

const json = (data, status = 200) =>
  Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store" }
  });

function randomState() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";").map(x => x.trim())
    .find(x => x.startsWith(name + "="));
  return item ? item.slice(name.length + 1) : null;
}

async function getEncryptionKey(env) {
  if (!env.GOOGLE_TOKEN_ENCRYPTION_KEY) {
    throw new Error("Encryption secret is missing");
  }

  const raw = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(env.GOOGLE_TOKEN_ENCRYPTION_KEY)
  );

  return crypto.subtle.importKey(
    "raw",
    raw,
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"]
  );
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
  const bytes = Uint8Array.from(
    atob(value),
    char => char.charCodeAt(0)
  );

  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: bytes.slice(0, 12) },
    key,
    bytes.slice(12)
  );

  return new TextDecoder().decode(decrypted);
}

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

  const user = await env.DB.prepare(
    "SELECT id FROM users WHERE email = ?"
  ).bind(SYSTEM_EMAIL).first();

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
  ).bind(user.id, blog.id).first();

  if (existing) {
    await env.DB.prepare(
      `UPDATE social_accounts
       SET account_name = ?,
           status = 'connected',
           access_token_encrypted = ?,
           refresh_token_encrypted = ?
       WHERE id = ?`
    ).bind(
      blog.name,
      accessEncrypted,
      refreshEncrypted || existing.refresh_token_encrypted,
      existing.id
    ).run();
  } else {
    await env.DB.prepare(
      `INSERT INTO social_accounts
       (user_id, platform, account_name, external_account_id,
        status, access_token_encrypted, refresh_token_encrypted)
       VALUES (?, 'blogger', ?, ?, 'connected', ?, ?)`
    ).bind(
      user.id,
      blog.name,
      blog.id,
      accessEncrypted,
      refreshEncrypted
    ).run();
  }
}

async function startGoogleOAuth(env) {
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) {
    return json({
      success: false,
      message: "Google OAuth secrets are missing"
    }, 500);
  }

  const state = randomState();

  const googleUrl = new URL(
    "https://accounts.google.com/o/oauth2/v2/auth"
  );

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
      "Set-Cookie":
        `king_google_state=${state}; HttpOnly; Secure; SameSite=Lax; Path=/api/oauth/google; Max-Age=600`
    }
  });
}

async function googleCallback(request, env) {
  const url = new URL(request.url);
  const state = url.searchParams.get("state");
  const savedState = getCookie(request, "king_google_state");

  const clearCookie =
    "king_google_state=; HttpOnly; Secure; SameSite=Lax; Path=/api/oauth/google; Max-Age=0";

  if (!state || !savedState || state !== savedState) {
    return new Response("Google security check failed. Please reconnect.", {
      status: 400,
      headers: { "Set-Cookie": clearCookie }
    });
  }

  if (url.searchParams.get("error")) {
    return new Response("Google authorization was cancelled.", {
      status: 400,
      headers: { "Set-Cookie": clearCookie }
    });
  }

  const code = url.searchParams.get("code");

  if (!code) {
    return new Response("Google authorization code is missing.", {
      status: 400,
      headers: { "Set-Cookie": clearCookie }
    });
  }

  const tokenResponse = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        code,
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        redirect_uri: REDIRECT_URI,
        grant_type: "authorization_code"
      })
    }
  );

  const tokens = await tokenResponse.json();

  if (!tokenResponse.ok || !tokens.access_token) {
    return new Response("Google token exchange failed. Check OAuth settings.", {
      status: 400,
      headers: { "Set-Cookie": clearCookie }
    });
  }

  const blogResponse = await fetch(
    "https://www.googleapis.com/blogger/v3/users/self/blogs",
    {
      headers: {
        Authorization: `Bearer ${tokens.access_token}`
      }
    }
  );

  const blogData = await blogResponse.json();

  if (!blogResponse.ok) {
    return new Response("Could not access your Blogger blogs.", {
      status: 400,
      headers: { "Set-Cookie": clearCookie }
    });
  }

  const blogs = blogData.items || [];

 const blog = blogs.find(
  item => String(item.id) === TARGET_BLOG_ID
);
    item =>
      item.name?.trim().toLowerCase() ===
      TARGET_BLOG_NAME.toLowerCase()
  );

  if (!blog) {
    return new Response(
      `Blog "${TARGET_BLOG_NAME}" was not found in this Google account.`,
      {
        status: 404,
        headers: { "Set-Cookie": clearCookie }
      }
    );
  }

  await saveBloggerConnection(env, blog, tokens);

  return new Response(
    "SUCCESS! Cryptocurrency Today Blogger account connected.",
    {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Set-Cookie": clearCookie
      }
    }
  );
}

async function refreshAccessToken(account, env) {
  if (!account.refresh_token_encrypted) {
    throw new Error("Reconnect Blogger to obtain a refresh token");
  }

  const refreshToken = await decryptToken(
    account.refresh_token_encrypted,
    env
  );

  const response = await fetch(
    "https://oauth2.googleapis.com/token",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        refresh_token: refreshToken,
        grant_type: "refresh_token"
      })
    }
  );

  const result = await response.json();

  if (!response.ok || !result.access_token) {
    throw new Error("Google token refresh failed");
  }

  const encrypted = await encryptToken(result.access_token, env);

  await env.DB.prepare(
    "UPDATE social_accounts SET access_token_encrypted = ? WHERE id = ?"
  ).bind(encrypted, account.id).run();

  return result.access_token;
}

async function testBloggerConnection(account, env) {
  let accessToken = await decryptToken(
    account.access_token_encrypted,
    env
  );

  const blogUrl =
    "https://www.googleapis.com/blogger/v3/blogs/" +
    encodeURIComponent(account.external_account_id);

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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    try {
      if (path === "/api/health" && request.method === "GET") {
        const result = await env.DB
          .prepare("SELECT 1 AS ok")
          .first();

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
          env.DB.prepare("SELECT COUNT(*) AS total FROM approvals WHERE status = 'pending'").first(),
          env.DB.prepare("SELECT COALESCE(SUM(visitors), 0) AS total FROM analytics").first(),
          env.DB.prepare("SELECT COALESCE(SUM(clicks), 0) AS total FROM analytics").first()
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
          blogId: account?.external_account_id || null
        });
      }

      if (path === "/api/blogger/test" && request.method === "GET") {
        const account = await getBloggerAccount(env);

        if (!account) {
          return json({
            success: false,
            connected: false,
            message: "Blogger is not connected yet"
          }, 404);
        }

        const blog = await testBloggerConnection(account, env);

        return json({
          success: true,
          connected: true,
          blog
        });
      }

      if (path.startsWith("/api/")) {
        return json({
          success: false,
          message: "API endpoint not found"
        }, 404);
      }

      return env.ASSETS.fetch(request);

    } catch (error) {
      return json({
        success: false,
        message: "Server error. Check Cloudflare configuration."
      }, 500);
    }
  }
};
