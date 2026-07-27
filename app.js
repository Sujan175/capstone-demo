import { authMiddleware } from "./src/middleware/auth.js";

// Minimal wiring so the middleware has a home.
export function createApp(clock) {
  const routes = [];
  const guard = authMiddleware((req) => req.headers?.authorization, clock);
  return {
    protect(path, handler) {
      routes.push({ path, handler: (req, res) => guard(req, res, () => handler(req, res)) });
    },
    routes,
  };
}
