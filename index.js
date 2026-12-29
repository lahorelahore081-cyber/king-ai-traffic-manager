
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    const json = (data, status = 200) =>
      Response.json(data, { status });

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
          env.DB.prepare(
            "SELECT COUNT(*) AS total FROM campaigns"
          ).first(),
          env.DB.prepare(
            "SELECT COUNT(*) AS total FROM content_queue"
          ).first(),
          env.DB.prepare(
            "SELECT COUNT(*) AS total FROM social_accounts"
          ).first(),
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
        const result = await env.DB
          .prepare(
            "SELECT * FROM campaigns ORDER BY id DESC LIMIT 100"
          )
          .all();

        return json({
          success: true,
          campaigns: result.results
        });
      }

      if (path === "/api/content" && request.method === "GET") {
        const result = await env.DB
          .prepare(
            "SELECT * FROM content_queue ORDER BY id DESC LIMIT 100"
          )
          .all();

        return json({
          success: true,
          content: result.results
        });
      }

      if (path === "/api/analytics" && request.method === "GET") {
        const result = await env.DB
          .prepare(
            "SELECT * FROM analytics ORDER BY id DESC LIMIT 100"
          )
          .all();

        return json({
          success: true,
          analytics: result.results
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
        message: "Server error",
        error: "Database operation failed"
      }, 500);
    }
  }
};
