"use strict";

/**
 * Fixed-window, per-IP rate limiter.
 *
 * NOTE ON SCOPE: the default store is an in-process Map. That is correct for a
 * single instance (e.g. Cloud Run with max-instances=1, the demo default) but
 * each instance keeps its own counters when scaled out. For multi-instance
 * enforcement, pass a shared `store` backed by Redis/Memcached with the same
 * `hit(key, windowMs)` contract. It also relies on `app.set('trust proxy', …)`
 * being configured so `req.ip` is the real client, not the load balancer.
 */
class MemoryStore {
  constructor() {
    this.buckets = new Map();
    // Opportunistic sweep so the Map cannot grow without bound.
    this.timer = setInterval(() => this.sweep(), 60_000);
    if (this.timer.unref) this.timer.unref();
  }

  hit(key, windowMs) {
    const now = Date.now();
    let b = this.buckets.get(key);
    if (!b || now > b.resetAt) {
      b = { count: 0, resetAt: now + windowMs };
      this.buckets.set(key, b);
    }
    b.count += 1;
    return { count: b.count, resetAt: b.resetAt };
  }

  sweep() {
    const now = Date.now();
    for (const [key, b] of this.buckets) {
      if (now > b.resetAt) this.buckets.delete(key);
    }
  }
}

const defaultStore = new MemoryStore();

function rateLimit({ windowMs, max, store = defaultStore, key }) {
  return (req, res, next) => {
    const id = (key ? key(req) : req.ip) || "unknown";
    const { count, resetAt } = store.hit(`${req.baseUrl}${req.path}:${id}`, windowMs);

    const remaining = Math.max(0, max - count);
    res.setHeader("RateLimit-Limit", String(max));
    res.setHeader("RateLimit-Remaining", String(remaining));
    res.setHeader("RateLimit-Reset", String(Math.ceil((resetAt - Date.now()) / 1000)));

    if (count > max) {
      res.setHeader("Retry-After", String(Math.ceil((resetAt - Date.now()) / 1000)));
      return res.status(429).json({ error: "Too many requests" });
    }

    return next();
  };
}

module.exports = { rateLimit, MemoryStore };
