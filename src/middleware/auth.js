// JWT auth middleware: token validation + expiry/refresh handling.

export function validateToken(token) {
  if (typeof token !== "string" || token.length === 0) {
    return { ok: false, reason: "missing" };
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { ok: false, reason: "malformed" };
  }
  return { ok: true };
}

export function isExpired(payload, nowSeconds) {
  if (typeof payload?.exp !== "number") return true;
  return payload.exp <= nowSeconds;
}

export function needsRefresh(payload, nowSeconds, windowSeconds) {
  if (typeof payload?.exp !== "number") return false;
  return payload.exp - nowSeconds <= windowSeconds;
}

export function authMiddleware(getToken, clock) {
  return (req, res, next) => {
    const token = getToken(req);
    const valid = validateToken(token);
    if (!valid.ok) {
      res.status(401).json({ error: valid.reason });
      return;
    }
    const payload = req.payload ?? {};
    if (isExpired(payload, clock())) {
      res.status(401).json({ error: "expired" });
      return;
    }
    req.refresh = needsRefresh(payload, clock(), 60);
    next();
  };
}
