// Transparent loopback relay for the Rust opencode2api bridge.
//
// The gateway only serves free models to requests made with the OpenCode
// runtime's HTTP/TLS fingerprint. The Rust bridge keeps all Anthropic <->
// OpenAI translation, while this small Bun relay performs the upstream fetch
// using the embedded OpenCode runtime (BUN_BE_BUN=1).

const targetOrigin = (process.argv[2] || "").replace(/\/+$/, "");
const proxyUrl = (process.argv[3] || "").trim();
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

function isHopByHop(name) {
  return hopByHop.has(name.toLowerCase());
}

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  idleTimeout: 255,
  async fetch(request) {
    const incoming = new URL(request.url);
    const target = targetOrigin + incoming.pathname + incoming.search;

    const headers = new Headers();
    for (const [name, value] of request.headers) {
      if (isHopByHop(name)) continue;
      headers.set(name, value);
    }

    const method = request.method.toUpperCase();
    const body =
      method === "GET" || method === "HEAD"
        ? undefined
        : await request.arrayBuffer();

    const options = {
      method,
      headers,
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
      return new Response(
        JSON.stringify({
          type: "error",
          error: { type: "api_error", message: `Relay upstream failed: ${message}` },
        }),
        {
          status: 502,
          headers: { "content-type": "application/json" },
        },
      );
    }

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
