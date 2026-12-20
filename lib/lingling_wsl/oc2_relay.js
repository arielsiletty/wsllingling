// Transparent loopback relay for the Rust opencode2api bridge.
//
// The gateway only serves free models to requests made with the OpenCode
// runtime's HTTP/TLS fingerprint. The Rust bridge keeps all Anthropic <->
// OpenAI translation, while this small Bun relay performs the upstream fetch
// using the embedded OpenCode runtime (BUN_BE_BUN=1).
//
// When the gateway rate-limits the current Lingling lane, the relay asks
// lingling-rotate for a fresh /64, waits for the proxy to switch, and retries
// the same request once (the same behavior as the built-in menu 3 bridge).

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

const targetOrigin = (process.argv[2] || "").replace(/\/+$/, "");
const proxyUrl = (process.argv[3] || "").trim();
const rotateBin = (process.env.LINGLING_ROTATE_BIN || "").trim();
const statePath = (process.env.LINGLING_STATE_PATH || "").trim();
const syncMs = nonNegative(process.env.LINGLING_ROTATE_SYNC_MS, 1100);
const maxRotations = nonNegative(
  process.env.LINGLING_OC2_MAX_ROTATIONS ??
    process.env.LINGLING_BRIDGE_MAX_ROTATIONS,
  1,
);
const breakerCooldownMs = nonNegative(
  process.env.LINGLING_OC2_BREAKER_COOLDOWN_MS ??
    process.env.LINGLING_BRIDGE_BREAKER_COOLDOWN_MS,
  30000,
);
const hopByHop = new Set([
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "te",
  "trailer",
  "upgrade",
  "content-length",
  "content-encoding",
  "host",
  "accept-encoding",
]);

if (!targetOrigin) {
  console.error("oc2_relay: target origin is required");
  process.exit(2);
}

function nonNegative(raw, fallback) {
  const value = Number(raw);
  return Number.isFinite(value) && value >= 0 ? value : fallback;
}

function isHopByHop(name) {
  return hopByHop.has(name.toLowerCase());
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function readState() {
  if (!statePath) return null;
  try {
    const data = JSON.parse(readFileSync(statePath, "utf8"));
    return data && typeof data === "object" ? data : null;
  } catch {
    return null;
  }
}

function readActiveLane() {
  const data = readState();
  return data && typeof data.active === "string" ? data.active : "";
}

function isProvenLane(lane) {
  if (!lane) return false;
  if (provenLanes.has(lane)) return true;
  const data = readState();
  const served = data && data.served ? data.served[lane] : 0;
  return Number(served) > 0;
}

function extractUpstreamError(text) {
  try {
    const data = JSON.parse(text);
    if (data && data.error) {
      if (typeof data.error === "string") return data.error;
      if (typeof data.error.message === "string") return data.error.message;
      if (typeof data.error.type === "string") return data.error.type;
    }
    if (typeof data.message === "string") return data.message;
  } catch {
    // bukan JSON
  }
  const cleaned = String(text || "").trim();
  return cleaned ? cleaned.slice(0, 500) : "";
}

function isLimitText(text) {
  const lowered = String(text || "").toLowerCase();
  return (
    lowered.includes("freeusagelimiterror") ||
    lowered.includes("free usage limit") ||
    lowered.includes("free-limit") ||
    lowered.includes("free models work in opencode") ||
    lowered.includes("too many requests") ||
    lowered.includes("rate limit")
  );
}

function errorResponse(status, type, message) {
  return new Response(
    JSON.stringify({ type: "error", error: { type, message } }),
    {
      status,
      headers: { "content-type": "application/json" },
    },
  );
}

function breakerRetrySeconds() {
  const remaining = breakerCooldownMs - (Date.now() - breakerOpenedAt);
  return Math.max(1, Math.ceil(remaining / 1000));
}

let rotationPromise = null;
let rotateFailureAt = 0;
let lastRotateError = "";
let consecutiveRotations = 0;
let breakerOpenedAt = 0;
const provenLanes = new Set();

function breakerAllowsRotation() {
  if (maxRotations <= 0) return false;
  if (consecutiveRotations < maxRotations) return true;
  if (Date.now() - breakerOpenedAt < breakerCooldownMs) return false;
  // Cooldown selesai: izinkan satu percobaan rotasi lagi (half-open).
  consecutiveRotations = 0;
  breakerOpenedAt = 0;
  console.error("[relay] cooldown breaker selesai; mencoba rotasi lagi");
  return true;
}

function rotateLane(failedLane, spendOld, signal) {
  if (signal && signal.aborted) return Promise.resolve(false);
  if (!rotateBin) {
    lastRotateError = "bin/lingling-rotate tidak dikonfigurasi";
    return Promise.resolve(false);
  }
  if (rotationPromise) return rotationPromise;
  rotationPromise = (async () => {
    if (signal && signal.aborted) return false;
    const current = readActiveLane();
    if (failedLane && current && current !== failedLane) {
      // Proses lain sudah merotasi lane; tunggu watcher memindahkan proxy.
      await sleep(syncMs);
      return true;
    }
    if (Date.now() - rotateFailureAt < 5000) return false;
    const args = ["next", "--reason", "opencode2api-limit"];
    // Lane yang belum pernah sukses tidak di-spend: 429 bisa berasal dari
    // payload/global, bukan kuota lane.
    if (spendOld) args.splice(1, 0, "--spend");
    console.error(
      `[relay] limit di lane ${failedLane || current || "?"}; rotasi lane ` +
        (spendOld ? "(--spend)..." : "(tanpa --spend)..."),
    );
    const proc = spawnSync(rotateBin, args, {
      env: process.env,
      encoding: "utf8",
      timeout: 30000,
    });
    if (proc.error || proc.status !== 0) {
      rotateFailureAt = Date.now();
      const detail = (
        proc.stderr ||
        proc.stdout ||
        (proc.error && proc.error.message) ||
        ""
      )
        .toString()
        .trim();
      lastRotateError = detail || "lingling-rotate gagal";
      console.error(`[relay] rotasi gagal: ${detail}`);
      return false;
    }
    consecutiveRotations += 1;
    if (consecutiveRotations >= maxRotations) breakerOpenedAt = Date.now();
    lastRotateError = "";
    const nextLane = readActiveLane();
    if (signal && signal.aborted) return true;
    console.error(
      `[relay] lane baru ${nextLane || "?"} (${String(proc.stdout || "").trim()})`,
    );
    await sleep(syncMs);
    return true;
  })().finally(() => {
    rotationPromise = null;
  });
  return rotationPromise;
}

function upstreamHeaders(request) {
  const headers = new Headers();
  for (const [name, value] of request.headers) {
    if (isHopByHop(name)) continue;
    headers.set(name, value);
  }
  return headers;
}

async function upstreamFetch(request, target, body) {
  let lane = readActiveLane();
  let rotations = 0;
  while (true) {
    const options = {
      method: request.method.toUpperCase(),
      headers: upstreamHeaders(request),
      body,
      redirect: "manual",
      signal: request.signal,
    };
    if (proxyUrl) options.proxy = proxyUrl;

    let upstream;
    try {
      upstream = await fetch(target, options);
    } catch (error) {
      const message =
        error && typeof error === "object" && "message" in error
          ? String(error.message)
          : String(error);
      return errorResponse(502, "api_error", `Relay upstream failed: ${message}`);
    }

    if (upstream.ok) {
      consecutiveRotations = 0;
      breakerOpenedAt = 0;
      if (lane) provenLanes.add(lane);
      return upstream;
    }

    const text = await upstream.text().catch(() => "");
    const detail = extractUpstreamError(text) || `Upstream membalas HTTP ${upstream.status}`;
    const limit = upstream.status === 429 || isLimitText(text);
    if (limit) {
      console.error(
        `[relay] upstream HTTP ${upstream.status} di lane ${lane || "?"}: ${detail.slice(0, 300)}`,
      );
      if (request.signal && request.signal.aborted) {
        return errorResponse(499, "api_error", "Request dibatalkan");
      }
      if (rotations < maxRotations && breakerAllowsRotation()) {
        const rotated = await rotateLane(lane, isProvenLane(lane), request.signal);
        if (request.signal && request.signal.aborted) {
          return errorResponse(499, "api_error", "Request dibatalkan");
        }
        if (rotated) {
          rotations += 1;
          lane = readActiveLane() || lane;
          console.error(
            `[relay] ulang request di lane ${lane || "?"} (rotasi ${rotations})`,
          );
          continue;
        }
        if (lastRotateError) {
          return errorResponse(
            400,
            "invalid_request_error",
            `Rate limit gateway gratis dan rotasi lane gagal: ${lastRotateError}. ` +
              "Jalankan bin/lingling-rotate status untuk memeriksa lane.",
          );
        }
      }
      if (rotations > 0 || consecutiveRotations > 0) {
        return errorResponse(
          429,
          "rate_limit_error",
          `Rate limit gateway gratis berulang; coba lagi dalam ${breakerRetrySeconds()} detik.`,
        );
      }
      return errorResponse(429, "rate_limit_error", detail);
    }

    // Error non-limit: teruskan body asli agar Rust bridge bisa memberi
    // pesan yang sesuai ke Claude Code.
    const responseHeaders = new Headers();
    for (const [name, value] of upstream.headers) {
      if (isHopByHop(name)) continue;
      responseHeaders.set(name, value);
    }
    return new Response(text, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: responseHeaders,
    });
  }
}

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  idleTimeout: 255,
  async fetch(request) {
    const incoming = new URL(request.url);
    const target = targetOrigin + incoming.pathname + incoming.search;
    const method = request.method.toUpperCase();
    const body =
      method === "GET" || method === "HEAD"
        ? undefined
        : await request.arrayBuffer();
    const upstream = await upstreamFetch(request, target, body);

    const responseHeaders = new Headers();
    for (const [name, value] of upstream.headers) {
      if (isHopByHop(name)) continue;
      responseHeaders.set(name, value);
    }

    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers: responseHeaders,
    });
  },
});

console.log(`LINGLING_OC2_RELAY_PORT=${server.port}`);
