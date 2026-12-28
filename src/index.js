
export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/health") {
      try {
        const result = await env.DB
          .prepare("SELECT 1 AS ok")
          .first();

        return Response.json({
          success: true,
          message: "KING AI Database connected!",
          database: "king-ai-database",
          result
        });
      } catch (error) {
        return Response.json({
          success: false,
          message: "Database connection failed"
        }, { status: 500 });
      }
    }

    if (url.pathname.startsWith("/api/")) {
      return Response.json({
        success: false,
        message: "API endpoint not found"
      }, { status: 404 });
    }

    return env.ASSETS.fetch(request);
  }
};
