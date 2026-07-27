import { describe, expect, it } from "vitest";
import { validateToken, isExpired, needsRefresh, authMiddleware } from "../src/middleware/auth.js";

describe("validateToken", () => {
  it("rejects empty", () => expect(validateToken("").ok).toBe(false));
  it("rejects malformed", () => expect(validateToken("a.b").ok).toBe(false));
  it("accepts three-part", () => expect(validateToken("a.b.c").ok).toBe(true));
});

describe("isExpired", () => {
  it("missing exp is expired", () => expect(isExpired({}, 100)).toBe(true));
  it("future exp is valid", () => expect(isExpired({ exp: 200 }, 100)).toBe(false));
  it("past exp is expired", () => expect(isExpired({ exp: 50 }, 100)).toBe(true));
});

describe("needsRefresh", () => {
  it("true within window", () => expect(needsRefresh({ exp: 130 }, 100, 60)).toBe(true));
  it("false outside window", () => expect(needsRefresh({ exp: 300 }, 100, 60)).toBe(false));
  it("false without exp", () => expect(needsRefresh({}, 100, 60)).toBe(false));
});

describe("authMiddleware", () => {
  const res = () => {
    const r = { code: 0, body: null };
    const self = {
      status(c) {
        r.code = c;
        return self;
      },
      json(b) {
        r.body = b;
        return self;
      },
      _r: r,
    };
    return self;
  };
  it("401 on invalid token", () => {
    let nexted = false;
    const mw = authMiddleware(() => "", () => 100);
    const response = res();
    mw({ headers: {} }, response, () => (nexted = true));
    expect(nexted).toBe(false);
  });
  it("passes a valid unexpired token", () => {
    let nexted = false;
    const mw = authMiddleware(() => "a.b.c", () => 100);
    mw({ payload: { exp: 200 } }, res(), () => (nexted = true));
    expect(nexted).toBe(true);
  });
  it("401 on expired", () => {
    let nexted = false;
    const mw = authMiddleware(() => "a.b.c", () => 100);
    mw({ payload: { exp: 50 } }, res(), () => (nexted = true));
    expect(nexted).toBe(false);
  });
});
