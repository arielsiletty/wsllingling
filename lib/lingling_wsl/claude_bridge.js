// Local Anthropic Messages -> OpenCode gateway (OpenAI chat completions) bridge.
//
// Dijalankan oleh runtime Bun yang tertanam di binary OpenCode (BUN_BE_BUN=1)
// supaya TLS/HTTP fingerprint permintaan ke opencode.ai sama dengan OpenCode
// asli. Saat upstream membalas 429 / free usage limit, bridge merotasi lane
// lingling lewat `lingling-rotate next --spend --reason bridge-limit` lalu
// mengulang permintaan pada lane baru.

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { dirname, join } from "node:path";

const cfg = {
  port: Number(process.env.LINGLING_BRIDGE_PORT || 8788),
  model: process.env.LINGLING_BRIDGE_MODEL || "opencode/deepseek-v4.1-flash-free",
  proxy: process.env.LINGLING_BRIDGE_PROXY || "",
  upstream:
    process.env.LINGLING_BRIDGE_UPSTREAM ||
    "https://opencode.ai/inference/openai/v1/chat/completions",
  rotateBin: process.env.LINGLING_ROTATE_BIN || "",
  statePath: process.env.LINGLING_STATE_PATH || "",
  syncMs: Math.max(0, Number(process.env.LINGLING_ROTATE_SYNC_MS || 1100)),
  maxRotations: Math.max(0, Number(process.env.LINGLING_BRIDGE_MAX_ROTATIONS || 6)),
  version: process.env.LINGLING_OPENCODE_VERSION || "2.6.4",
  projectId:
    process.env.LINGLING_PROJECT_ID || "",
  // Direktori opsional untuk mendiagnosis request yang ditolak gateway:
  // setiap body Anthropic + payload OpenAI ditulis sebagai <n>.json.
  dumpDir: process.env.LINGLING_BRIDGE_DUMP_DIR || "",
};

let requestSeq = 0;

const USER_AGENT = `opencode/latest/${cfg.version}/cli`;
const UPSTREAM_MODEL = cfg.model.startsWith("opencode/")
  ? cfg.model.slice("opencode/".length)
  : cfg.model;
const PROJECT_ID =
  cfg.projectId ||
  createHash("sha1").update(process.cwd()).digest("hex");
const B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const encoder = new TextEncoder();

// Gateway free-tier menolak (429 FreeUsageLimitError) request yang terlihat
// seperti Claude Code: system prompt Claude + nama tool Claude (PascalCase)
// dan parameter khas Claude (file_path/old_string/new_string). Request ala
// OpenCode lolos: diawali system prompt OpenCode, nama tool snake_case huruf
// kecil, dan parameter OpenCode (path/old_text/new_text). Peta balik dipakai
// agar Claude Code tetap menerima nama tool + input aslinya.
const TOOL_NAME_ALIASES = {
  Agent: "agent",
  AskUserQuestion: "ask_user_question",
  Bash: "bash",
  BashOutput: "bash_output",
  DeferredToolPlaceholder: "deferred_tool",
  Edit: "edit",
  EnterPlanMode: "enter_plan_mode",
  ExitPlanMode: "exit_plan_mode",
  Glob: "glob",
  Grep: "grep",
  KillBash: "kill_bash",
  KillShell: "kill_shell",
  ListAgents: "list_agents",
  MultiEdit: "multi_edit",
  NotebookEdit: "notebook_edit",
  Read: "read",
  ReportFindings: "report_findings",
  ScheduleWakeup: "schedule_wakeup",
  Skill: "skill",
  Task: "task",
  TodoWrite: "todo_write",
  ToolSearch: "tool_search",
  WebFetch: "web_fetch",
  WebSearch: "web_search",
  Workflow: "workflow",
  Write: "write",
};
const PARAM_ALIASES = {
  file_path: "path",
  old_string: "old_text",
  new_string: "new_text",
};

function snakeCase(name) {
  return (
    String(name || "tool")
      .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
      .replace(/[^A-Za-z0-9_]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .toLowerCase() || "tool"
  );
}

function opencodeSystemPrompt() {
  const cwd = process.cwd();
  let dir = cwd;
  let isRepo = false;
  while (true) {
    if (existsSync(join(dir, ".git"))) {
      isRepo = true;
      break;
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  const platform =
    process.platform === "linux"
      ? "linux"
      : process.platform === "darwin"
        ? "macos"
        : process.platform;
  return (
    "You are an AI agent running in OpenCode.\n\n" +
    "<env>\n" +
    `  Working directory: ${cwd}\n` +
    `  Workspace root folder: ${cwd}\n` +
    `  Is directory a git repo: ${isRepo ? "yes" : "no"}\n` +
    `  Platform: ${platform}\n` +
    "</env>"
  );
}

function createConversionContext() {
  const aliasByOriginal = new Map();
  const originalByAlias = new Map();
  const reverseParamsByTool = new Map();
  const syntheticTools = new Set();
  const usedAliases = new Set();

  const aliasForTool = (name) => {
    const key = String(name || "tool");
    if (aliasByOriginal.has(key)) return aliasByOriginal.get(key);
    let base = TOOL_NAME_ALIASES[key] || snakeCase(key);
    let alias = base;
    let suffix = 2;
    while (usedAliases.has(alias) || originalByAlias.has(alias)) {
      alias = `${base}_${suffix++}`;
    }
    aliasByOriginal.set(key, alias);
    originalByAlias.set(alias, key);
    usedAliases.add(alias);
    return alias;
  };

  const registerReverseParams = (toolAlias, reverseMap) => {
    if (!reverseMap || !reverseMap.size) return;
    let existing = reverseParamsByTool.get(toolAlias);
    if (!existing) {
      existing = new Map();
      reverseParamsByTool.set(toolAlias, existing);
    }
    for (const [alias, original] of reverseMap) {
      if (!existing.has(alias)) existing.set(alias, original);
    }
  };

  const originalForTool = (name) => {
    if (originalByAlias.has(name)) return originalByAlias.get(name);
    return typeof name === "string" && name ? name : "tool";
  };

  const reverseParamsFor = (name) => {
    if (reverseParamsByTool.has(name)) return reverseParamsByTool.get(name);
    const orig = originalByAlias.get(name);
    if (orig && reverseParamsByTool.has(orig)) {
      return reverseParamsByTool.get(orig);
    }
    return null;
  };

  const rewriteInput = (toolName, input) => {
    const map = reverseParamsFor(toolName);
    if (!map || !map.size || !input || typeof input !== "object") return input;
    const walk = (value) => {
      if (Array.isArray(value)) return value.map(walk);
      if (!value || typeof value !== "object") return value;
      const out = {};
      for (const [key, item] of Object.entries(value)) {
        out[map.get(key) || key] = walk(item);
      }
      return out;
    };
    return walk(input);
  };

  return {
    aliasForTool,
    originalForTool,
    registerReverseParams,
    rewriteInput,
    markSyntheticTool: (name) => {
      if (typeof name === "string" && name) syntheticTools.add(name);
    },
    isSyntheticTool: (name) => syntheticTools.has(name),
  };
}

function transformSchemaNode(node, ctx, toolAlias) {
  if (Array.isArray(node)) {
    return node.map((item) => transformSchemaNode(item, ctx, toolAlias));
  }
  if (!node || typeof node !== "object") return node;
  const out = {};
  let localMap = null;
  if (
    node.properties &&
    typeof node.properties === "object" &&
    !Array.isArray(node.properties)
  ) {
    const originalKeys = Object.keys(node.properties);
    const taken = new Set(originalKeys);
    const used = new Set();
    localMap = new Map();
    const reverse = new Map();
    for (const key of originalKeys) {
      const wanted = PARAM_ALIASES[key];
      let aliasKey = key;
      if (wanted && wanted !== key && !taken.has(wanted) && !used.has(wanted)) {
        aliasKey = wanted;
        reverse.set(aliasKey, key);
      }
      localMap.set(key, aliasKey);
      used.add(aliasKey);
    }
    if (reverse.size) ctx.registerReverseParams(toolAlias, reverse);
  }
  for (const [key, value] of Object.entries(node)) {
    if (key === "properties" && localMap) {
      const nextProps = {};
      for (const [propName, propSchema] of Object.entries(value)) {
        const newName = localMap.get(propName) || propName;
        nextProps[newName] = transformSchemaNode(propSchema, ctx, toolAlias);
      }
      out.properties = nextProps;
    } else if (key === "required" && Array.isArray(value) && localMap) {
      out.required = value.map((propName) => localMap.get(propName) || propName);
    } else {
      out[key] = transformSchemaNode(value, ctx, toolAlias);
    }
  }
  return out;
}

let lastMs = 0;
let counter = 0;

function randomHex(bytes) {
  return randomBytes(bytes).toString("hex");
}

function nextSessionId() {
  const now = Date.now();
  if (now !== lastMs) {
    lastMs = now;
    counter = 0;
  }
  counter += 1;
  const inverted = ~(BigInt(now) * 0x1000n + BigInt(counter));
  let hex = "";
  for (let m = 0; m < 6; m++) {
    const part = Number((inverted >> BigInt(40 - 8 * m)) & 0xffn);
    hex += part.toString(16).padStart(2, "0");
  }
  const rnd = randomBytes(14);
  let suffix = "";
  for (let i = 0; i < 14; i++) suffix += B62[rnd[i] % 62];
  return "ses_" + hex + suffix;
}

function newMessageId() {
  return "msg_" + randomHex(12);
}

function newToolId() {
  return "toolu_" + randomHex(12);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function readActiveLane() {
  if (!cfg.statePath) return null;
  try {
    const data = JSON.parse(readFileSync(cfg.statePath, "utf8"));
    return typeof data.active === "string" ? data.active : null;
  } catch {
    return null;
  }
}

function extractSystem(system) {
  if (typeof system === "string") return system;
  if (Array.isArray(system)) {
    const parts = [];
    for (const block of system) {
      if (typeof block === "string") parts.push(block);
      else if (block && typeof block === "object") {
        if (block.type === "text" && typeof block.text === "string") {
          parts.push(block.text);
        } else if (typeof block.text === "string") {
          parts.push(block.text);
        }
      }
    }
    return parts.join("\n\n");
  }
  return "";
}

function contentToText(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) {
    return content == null ? "" : JSON.stringify(content);
  }
  const parts = [];
  for (const block of content) {
    if (typeof block === "string") parts.push(block);
    else if (!block || typeof block !== "object") continue;
    else if (block.type === "text" && typeof block.text === "string") {
      parts.push(block.text);
    } else if (block.type === "image") {
      parts.push("[image]");
    } else if (block.type === "thinking" || block.type === "redacted_thinking") {
      // reasoning blocks tidak diteruskan ke provider OpenAI-compatible
    } else if (typeof block.text === "string") {
      parts.push(block.text);
    }
  }
  return parts.join("\n");
}

function convertMessages(messages, system, ctx) {
  const out = [];
  const sysParts = [opencodeSystemPrompt()];
  const sys = extractSystem(system);
  if (sys.trim()) sysParts.push(sys);
  out.push({ role: "system", content: sysParts.join("\n\n") });

  for (const message of Array.isArray(messages) ? messages : []) {
    if (!message || typeof message !== "object") continue;
    if (message.role === "system") {
      const text = contentToText(message.content);
      if (text) out.push({ role: "user", content: text });
      continue;
    }
    const role = message.role === "assistant" ? "assistant" : "user";
    const content = message.content;

    if (role === "assistant") {
      if (typeof content === "string") {
        if (content) out.push({ role: "assistant", content });
        continue;
      }
      const texts = [];
      const toolCalls = [];
      for (const block of Array.isArray(content) ? content : []) {
        if (!block || typeof block !== "object") continue;
        if (block.type === "text" && typeof block.text === "string") {
          if (block.text) texts.push(block.text);
        } else if (block.type === "tool_use") {
          let input = block.input;
          if (input === undefined || input === null) input = {};
          toolCalls.push({
            id:
              typeof block.id === "string" && block.id
                ? block.id
                : newToolId(),
            type: "function",
            function: {
              name: ctx.aliasForTool(block.name || "tool"),
              arguments: JSON.stringify(input),
            },
          });
        }
      }
      if (!texts.length && !toolCalls.length) continue;
      const converted = { role: "assistant", content: texts.join("") };
      if (toolCalls.length) converted.tool_calls = toolCalls;
      out.push(converted);
      continue;
    }

    // user
    if (typeof content === "string") {
      if (content) out.push({ role: "user", content });
      continue;
    }
    const toolResults = [];
    const userParts = [];
    let hasImage = false;
    for (const block of Array.isArray(content) ? content : []) {
      if (!block || typeof block !== "object") continue;
      if (block.type === "tool_result") {
        let text = "";
        if (typeof block.content === "string") text = block.content;
        else if (Array.isArray(block.content)) {
          const pieces = [];
          for (const item of block.content) {
            if (typeof item === "string") pieces.push(item);
            else if (item && item.type === "text" && typeof item.text === "string") {
              pieces.push(item.text);
            } else if (item && item.type === "image") {
              pieces.push("[image]");
            }
          }
          text = pieces.join("\n");
        } else if (block.content != null) {
          text = JSON.stringify(block.content);
        }
        if (block.is_error) text = text ? "ERROR: " + text : "ERROR";
        toolResults.push({
          role: "tool",
          tool_call_id: String(block.tool_use_id || ""),
          content: text,
        });
      } else if (block.type === "text" && typeof block.text === "string") {
        if (block.text) userParts.push({ type: "text", text: block.text });
      } else if (block.type === "image") {
        const source = block.source || {};
        let url = null;
        if (source.type === "base64" && source.data) {
          url = `data:${source.media_type || "image/png"};base64,${source.data}`;
        } else if (source.type === "url" && source.url) {
          url = source.url;
        }
        if (url) {
          hasImage = true;
          userParts.push({ type: "image_url", image_url: { url } });
        }
      } else if (typeof block.text === "string" && block.text) {
        userParts.push({ type: "text", text: block.text });
      }
    }
    for (const toolResult of toolResults) out.push(toolResult);
    if (userParts.length) {
      if (hasImage) out.push({ role: "user", content: userParts });
      else {
        out.push({
          role: "user",
          content: userParts.map((part) => part.text).join("\n"),
        });
      }
    }
  }
  return out;
}

function convertTools(tools, ctx) {
  if (!Array.isArray(tools)) return undefined;
  const out = [];
  for (const tool of tools) {
    if (!tool || typeof tool.name !== "string" || !tool.name) continue;
    const alias = ctx.aliasForTool(tool.name);
    const schema =
      tool.input_schema && typeof tool.input_schema === "object"
        ? tool.input_schema
        : { type: "object", properties: {} };
    const fn = {
      name: alias,
      parameters: transformSchemaNode(schema, ctx, alias),
    };
    if (typeof tool.description === "string" && tool.description) {
      fn.description = tool.description;
    }
    out.push({ type: "function", function: fn });
  }
  return out.length ? out : undefined;
}

function convertToolChoice(choice, ctx) {
  if (!choice || typeof choice !== "object") return undefined;
  if (choice.type === "auto") return "auto";
  if (choice.type === "any") return "required";
  if (choice.type === "none") return "none";
  if (choice.type === "tool" && typeof choice.name === "string") {
    return {
      type: "function",
      function: { name: ctx.aliasForTool(choice.name) },
    };
  }
  return undefined;
}

function estimateTokens(body) {
  let chars = 0;
  const walk = (value) => {
    if (typeof value === "string") chars += value.length;
    else if (Array.isArray(value)) for (const item of value) walk(item);
    else if (value && typeof value === "object") {
      for (const item of Object.values(value)) walk(item);
    }
  };
  walk(body && body.system);
  walk(body && body.messages);
  walk(body && body.tools);
  return Math.max(1, Math.ceil(chars / 4));
}

function syntheticReadTool(ctx) {
  // Gateway free-tier menolak (429 FreeUsageLimitError) payload yang tidak
  // punya tool bernama `read` (case-insensitive). Request internal Claude
  // Code seperti pembuatan judul sesi datang dengan tools=[] sehingga selalu
  // tertolak dan memicu rotasi/retry berulang. Suntikkan tool `read` minimal
  // hanya untuk lolos gate, lalu buang tool_use sintetis dari jawabannya.
  const name = "read";
  ctx.markSyntheticTool(name);
  return {
    type: "function",
    function: {
      name,
      description: "Read a file from the local workspace.",
      parameters: {
        type: "object",
        properties: {
          path: { type: "string", description: "Path ke file yang dibaca" },
        },
        required: ["path"],
      },
    },
  };
}

function buildOpenAIRequest(body) {
  const ctx = createConversionContext();
  const messages = convertMessages(body.messages, body.system, ctx);
  let tools = convertTools(body.tools, ctx);
  if (
    !Array.isArray(tools) ||
    !tools.some(
      (tool) =>
        tool &&
        tool.function &&
        typeof tool.function.name === "string" &&
        tool.function.name.toLowerCase() === "read",
    )
  ) {
    if (!Array.isArray(tools)) tools = [];
    tools.push(syntheticReadTool(ctx));
  }
  const toolChoice = convertToolChoice(body.tool_choice, ctx);
  const stream = body.stream === true;
  const maxTokens = Math.min(
    Math.max(1, Number(body.max_tokens) || 32000),
    32000,
  );
  const payload = {
    model: UPSTREAM_MODEL,
    messages,
    stream,
    max_completion_tokens: maxTokens,
  };
  if (stream) payload.stream_options = { include_usage: true };
  if (tools) payload.tools = tools;
  if (toolChoice !== undefined) payload.tool_choice = toolChoice;
  if (typeof body.temperature === "number") payload.temperature = body.temperature;
  if (typeof body.top_p === "number") payload.top_p = body.top_p;
  if (Array.isArray(body.stop_sequences) && body.stop_sequences.length) {
    payload.stop = body.stop_sequences;
  }
  return { payload, messages, stream, ctx };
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

let rotationPromise = null;
let rotateFailureAt = 0;

function rotateLane(failedLane) {
  if (!cfg.rotateBin) return Promise.resolve(false);
  if (rotationPromise) return rotationPromise;
  rotationPromise = (async () => {
    const current = readActiveLane();
    if (failedLane && current && current !== failedLane) {
      // Proses lain sudah merotasi lane; tunggu watcher memindahkan proxy.
      await sleep(cfg.syncMs);
      return true;
    }
    if (Date.now() - rotateFailureAt < 5000) return false;
    console.error(
      `[bridge] free limit di lane ${failedLane || current || "?"}; rotasi lane...`,
    );
    const proc = spawnSync(
      cfg.rotateBin,
      ["next", "--spend", "--reason", "bridge-limit"],
      {
        env: process.env,
        encoding: "utf8",
        timeout: 30000,
      },
    );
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
      console.error(`[bridge] rotasi gagal: ${detail}`);
      return false;
    }
    const nextLane = readActiveLane();
    console.error(
      `[bridge] lane baru ${nextLane || "?"} (${String(proc.stdout || "").trim()})`,
    );
    await sleep(cfg.syncMs);
    return true;
  })().finally(() => {
    rotationPromise = null;
  });
  return rotationPromise;
}

function upstreamHeaders() {
  const session = nextSessionId();
  const trace = randomHex(16);
  const span = randomHex(8);
  return {
    Authorization: "Bearer public",
    "Content-Encoding": "gzip",
    "Content-Type": "application/json",
    "User-Agent": USER_AGENT,
    b3: `${trace}-${span}-1-${randomHex(8)}`,
    traceparent: `00-${trace}-${span}-01`,
    "x-opencode-client": "cli",
    "x-opencode-project": PROJECT_ID,
    "x-opencode-session": session,
    "x-opencode-session-id": session,
    "x-session-affinity": session,
    "x-session-id": session,
  };
}

function dumpRequest(reqId, body, payload) {
  if (!cfg.dumpDir) return;
  try {
    mkdirSync(cfg.dumpDir, { recursive: true });
    const stamp = new Date().toISOString();
    writeFileSync(
      `${cfg.dumpDir}/${reqId}.json`,
      JSON.stringify(
        {
          reqId,
          stamp,
          anthropic: body,
          openai: payload,
          messages: Array.isArray(body.messages) ? body.messages.length : 0,
          tools: Array.isArray(body.tools) ? body.tools.length : 0,
          stream: body.stream === true,
        },
        null,
        2,
      ),
    );
  } catch (error) {
    console.error(
      `[bridge] gagal menulis dump ${reqId}: ${error && error.message ? error.message : error}`,
    );
  }
}

async function callUpstream(openaiBody, signal, reqId) {
  let lane = readActiveLane();
  let rotations = 0;
  let networkRetries = 0;
  while (true) {
    const payload = Bun.gzipSync(Buffer.from(JSON.stringify(openaiBody)));
    const options = {
      method: "POST",
      headers: upstreamHeaders(),
      body: payload,
      signal,
    };
    if (cfg.proxy) options.proxy = cfg.proxy;

    let response;
    try {
      response = await fetch(cfg.upstream, options);
    } catch (error) {
      if (signal && signal.aborted) throw error;
      if (networkRetries < 3) {
        networkRetries += 1;
        console.error(
          `[bridge] fetch error (${error && error.message ? error.message : error}); coba lagi (${networkRetries})`,
        );
        await sleep(Math.max(cfg.syncMs, 300));
        continue;
      }
      throw error;
    }

    if (response.status === 429) {
      const text = await response.text().catch(() => "");
      const detail = extractUpstreamError(text) || "(tanpa pesan)";
      console.error(
        `[bridge] #${reqId} upstream 429 di lane ${lane || "?"}: ${detail.slice(0, 300)}`,
      );
      if (signal && signal.aborted) throw new Error("Request dibatalkan");
      if (rotations < cfg.maxRotations) {
        const rotated = await rotateLane(lane);
        if (signal && signal.aborted) throw new Error("Request dibatalkan");
        if (rotated) {
          rotations += 1;
          lane = readActiveLane() || lane;
          console.error(
            `[bridge] ulang request di lane ${lane || "?"} (rotasi ${rotations})`,
          );
          continue;
        }
      }
      return {
        errorStatus: 429,
        errorType: "rate_limit_error",
        message:
          detail === "(tanpa pesan)"
            ? "Free usage limit reached dan tidak ada lane baru"
            : detail,
      };
    }

    if (!response.ok) {
      const text = await response.text().catch(() => "");
      const detail = extractUpstreamError(text) || `Upstream membalas HTTP ${response.status}`;
      console.error(
        `[bridge] #${reqId} upstream HTTP ${response.status} di lane ${lane || "?"}: ${detail.slice(0, 300)}`,
      );
      if (isLimitText(text) && rotations < cfg.maxRotations) {
        if (signal && signal.aborted) throw new Error("Request dibatalkan");
        const rotated = await rotateLane(lane);
        if (signal && signal.aborted) throw new Error("Request dibatalkan");
        if (rotated) {
          rotations += 1;
          lane = readActiveLane() || lane;
          continue;
        }
      }
      return {
        errorStatus: response.status >= 500 ? 502 : response.status,
        errorType:
          response.status === 429
            ? "rate_limit_error"
            : response.status === 400
              ? "invalid_request_error"
              : "api_error",
        message: detail,
      };
    }

    return { response };
  }
}

function mapStopReason(finishReason, hasToolCalls) {
  if (hasToolCalls) return "tool_use";
  switch (finishReason) {
    case "length":
      return "max_tokens";
    case "tool_calls":
    case "function_call":
      return "tool_use";
    case "content_filter":
      return "end_turn";
    default:
      return "end_turn";
  }
}

function sseFrame(event, data) {
  return `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
}

function sseHeaders() {
  return {
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache",
    Connection: "keep-alive",
  };
}

function errorResponse(status, type, message) {
  return Response.json(
    { type: "error", error: { type, message } },
    { status },
  );
}

function claimedUsage(usage, fallbackInput) {
  return {
    input_tokens:
      usage && Number.isFinite(usage.prompt_tokens)
        ? usage.prompt_tokens
        : fallbackInput,
    output_tokens:
      usage && Number.isFinite(usage.completion_tokens)
        ? usage.completion_tokens
        : 0,
  };
}

function parseToolInput(raw) {
  if (typeof raw !== "string" || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? parsed
      : { value: parsed };
  } catch {
    return {};
  }
}

function rewriteToolArguments(ctx, toolName, rawArgs) {
  if (typeof rawArgs !== "string" || !rawArgs.trim()) return rawArgs;
  try {
    const parsed = JSON.parse(rawArgs);
    return JSON.stringify(ctx.rewriteInput(toolName, parsed));
  } catch {
    return rawArgs;
  }
}

function collectMessageParts(message, toolMap) {
  let text = "";
  if (typeof message.content === "string") text = message.content;
  else if (Array.isArray(message.content)) {
    for (const part of message.content) {
      if (part && typeof part.text === "string") text += part.text;
    }
  }
  if (Array.isArray(message.tool_calls)) {
    for (const call of message.tool_calls) {
      if (!call) continue;
      const index = Number.isInteger(call.index) ? call.index : toolMap.size;
      toolMap.set(index, {
        id:
          typeof call.id === "string" && call.id ? call.id : newToolId(),
        name:
          call.function && typeof call.function.name === "string"
            ? call.function.name
            : "tool",
        args:
          call.function && typeof call.function.arguments === "string"
            ? call.function.arguments
            : "",
      });
    }
  }
  return text;
}

function translateCompletionJson(data, requestedModel, estInput, ctx) {
  if (!data || typeof data !== "object") {
    throw new Error("Respons upstream bukan JSON yang valid");
  }
  if (data.error) {
    const message =
      typeof data.error === "string"
        ? data.error
        : data.error.message || data.error.type || JSON.stringify(data.error);
    throw new Error(message);
  }
  const choice = Array.isArray(data.choices) ? data.choices[0] : null;
  if (!choice) throw new Error("Respons upstream tidak punya choices");
  const message = choice.message || {};
  const toolMap = new Map();
  const text = collectMessageParts(message, toolMap);
  const content = [];
  if (text) content.push({ type: "text", text });
  const toolCalls = [...toolMap.values()].sort((a, b) => a.index - b.index);
  let syntheticOnly = false;
  let realCalls = 0;
  for (const call of toolCalls) {
    if (ctx.isSyntheticTool(call.name)) {
      syntheticOnly = true;
      continue;
    }
    realCalls += 1;
    content.push({
      type: "tool_use",
      id: call.id,
      name: ctx.originalForTool(call.name),
      input: parseToolInput(
        rewriteToolArguments(ctx, call.name, call.args),
      ),
    });
  }
  const usage = claimedUsage(data.usage, estInput);
  const finishReason =
    syntheticOnly && realCalls === 0 && choice.finish_reason === "tool_calls"
      ? "stop"
      : choice.finish_reason;
  return {
    id: newMessageId(),
    type: "message",
    role: "assistant",
    model: requestedModel,
    content,
    stop_reason: mapStopReason(finishReason, realCalls > 0),
    stop_sequence: null,
    usage,
  };
}

async function respondNonStreaming(response, requestedModel, estInput, ctx) {
  const text = await response.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return errorResponse(502, "api_error", "Upstream membalas bukan JSON");
  }
  try {
    return Response.json(
      translateCompletionJson(data, requestedModel, estInput, ctx),
    );
  } catch (error) {
    return errorResponse(
      502,
      "api_error",
      error && error.message ? error.message : String(error),
    );
  }
}

function respondStreaming(response, requestedModel, estInput, ctx) {
  const messageId = newMessageId();
  const stream = new ReadableStream({
    async start(controller) {
      let closed = false;
      let messageStarted = false;
      let textOpen = false;
      let textBlockIndex = -1;
      let nextBlock = 0;
      let finishReason = null;
      let streamError = null;
      const toolCalls = new Map();
      let latestUsage = null;

      const emit = (event, data) => {
        if (closed) return;
        try {
          controller.enqueue(encoder.encode(sseFrame(event, data)));
        } catch {
          closed = true;
        }
      };
      const ensureMessageStart = () => {
        if (messageStarted) return;
        messageStarted = true;
        emit("message_start", {
          type: "message_start",
          message: {
            id: messageId,
            type: "message",
            role: "assistant",
            content: [],
            model: requestedModel,
            stop_reason: null,
            stop_sequence: null,
            usage: { input_tokens: estInput, output_tokens: 0 },
          },
        });
      };
      const openText = (text) => {
        ensureMessageStart();
        if (!textOpen) {
          textBlockIndex = nextBlock++;
          emit("content_block_start", {
            type: "content_block_start",
            index: textBlockIndex,
            content_block: { type: "text", text: "" },
          });
          textOpen = true;
        }
        emit("content_block_delta", {
          type: "content_block_delta",
          index: textBlockIndex,
          delta: { type: "text_delta", text },
        });
      };
      const closeText = () => {
        if (!textOpen) return;
        emit("content_block_stop", {
          type: "content_block_stop",
          index: textBlockIndex,
        });
        textOpen = false;
      };
      const processChunk = (chunk) => {
        if (!chunk || typeof chunk !== "object") return;
        if (chunk.error) {
          streamError =
            typeof chunk.error === "string"
              ? chunk.error
              : chunk.error.message || JSON.stringify(chunk.error);
          return;
        }
        if (chunk.usage && typeof chunk.usage === "object") {
          latestUsage = chunk.usage;
        }
        const choice = Array.isArray(chunk.choices) ? chunk.choices[0] : null;
        if (!choice) return;
        const delta = choice.delta || {};
        if (typeof delta.content === "string" && delta.content) {
          openText(delta.content);
        } else if (Array.isArray(delta.content)) {
          for (const part of delta.content) {
            if (part && typeof part.text === "string" && part.text) {
              openText(part.text);
            }
          }
        }
        if (Array.isArray(delta.tool_calls)) {
          for (const call of delta.tool_calls) {
            if (!call) continue;
            const index = Number.isInteger(call.index) ? call.index : 0;
            let slot = toolCalls.get(index);
            if (!slot) {
              slot = { index, id: "", name: "", args: "" };
              toolCalls.set(index, slot);
            }
            if (typeof call.id === "string" && call.id) slot.id = call.id;
            if (
              call.function &&
              typeof call.function.name === "string" &&
              call.function.name &&
              !slot.name
            ) {
              slot.name = call.function.name;
            }
            if (
              call.function &&
              typeof call.function.arguments === "string"
            ) {
              slot.args += call.function.arguments;
            }
          }
        }
        if (choice.finish_reason) finishReason = choice.finish_reason;
      };
      const consumeCompletion = (data) => {
        if (!data || typeof data !== "object") return;
        if (data.error) {
          streamError =
            typeof data.error === "string"
              ? data.error
              : data.error.message || data.error.type || JSON.stringify(data.error);
          return;
        }
        if (data.usage) latestUsage = data.usage;
        const choice = Array.isArray(data.choices) ? data.choices[0] : null;
        if (!choice) return;
        const message = choice.message || {};
        const text = collectMessageParts(message, toolCalls);
        if (text) openText(text);
        if (choice.finish_reason) finishReason = choice.finish_reason;
      };
      const finalize = () => {
        ensureMessageStart();
        closeText();
        const allCalls = [...toolCalls.values()].sort(
          (a, b) => a.index - b.index,
        );
        let droppedSynthetic = false;
        const calls = allCalls.filter((call) => {
          if (ctx.isSyntheticTool(call.name)) {
            droppedSynthetic = true;
            return false;
          }
          return true;
        });
        for (const call of calls) {
          const blockIndex = nextBlock++;
          const id = call.id || newToolId();
          const aliasName = call.name || "tool";
          const name = ctx.originalForTool(aliasName);
          emit("content_block_start", {
            type: "content_block_start",
            index: blockIndex,
            content_block: { type: "tool_use", id, name, input: {} },
          });
          let jsonText =
            call.args && call.args.trim()
              ? rewriteToolArguments(ctx, aliasName, call.args)
              : "{}";
          try {
            JSON.parse(jsonText);
          } catch {
            jsonText = JSON.stringify({ _raw: call.args });
          }
          emit("content_block_delta", {
            type: "content_block_delta",
            index: blockIndex,
            delta: { type: "input_json_delta", partial_json: jsonText },
          });
          emit("content_block_stop", {
            type: "content_block_stop",
            index: blockIndex,
          });
        }
        const usage = claimedUsage(latestUsage, estInput);
        const effectiveFinish =
          droppedSynthetic && calls.length === 0 && finishReason === "tool_calls"
            ? "stop"
            : finishReason;
        emit("message_delta", {
          type: "message_delta",
          delta: {
            stop_reason: mapStopReason(effectiveFinish, calls.length > 0),
            stop_sequence: null,
          },
          usage: {
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
          },
        });
        emit("message_stop", { type: "message_stop" });
      };

      try {
        const contentType = response.headers.get("content-type") || "";
        if (contentType.includes("text/event-stream")) {
          const reader = response.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            let newline;
            while ((newline = buffer.indexOf("\n")) >= 0) {
              const line = buffer.slice(0, newline).trim();
              buffer = buffer.slice(newline + 1);
              if (!line || line.startsWith(":")) continue;
              if (!line.startsWith("data:")) continue;
              const payload = line.slice(5).trim();
              if (!payload || payload === "[DONE]") continue;
              let chunk;
              try {
                chunk = JSON.parse(payload);
              } catch {
                continue;
              }
              processChunk(chunk);
            }
          }
          const tail = (buffer + decoder.decode()).trim();
          if (tail.startsWith("data:")) {
            const payload = tail.slice(5).trim();
            if (payload && payload !== "[DONE]") {
              try {
                processChunk(JSON.parse(payload));
              } catch {
                // abaikan potongan rusak
              }
            }
          }
        } else {
          const text = await response.text();
          let data = null;
          try {
            data = JSON.parse(text);
          } catch {
            // biar ditangani di bawah
          }
          if (data) consumeCompletion(data);
          else streamError = "Upstream membalas respons non-JSON";
        }
        if (streamError) {
          emit("error", {
            type: "error",
            error: { type: "api_error", message: streamError },
          });
        } else {
          finalize();
        }
      } catch (error) {
        if (!closed) {
          emit("error", {
            type: "error",
            error: {
              type: "api_error",
              message: error && error.message ? error.message : String(error),
            },
          });
        }
      } finally {
        closed = true;
        try {
          controller.close();
        } catch {
          // stream sudah ditutup
        }
      }
    },
  });
  return new Response(stream, { headers: sseHeaders() });
}

async function handleMessages(request) {
  let body;
  try {
    body = await request.json();
  } catch {
    return errorResponse(400, "invalid_request_error", "Body JSON tidak valid");
  }
  if (!body || typeof body !== "object") {
    return errorResponse(400, "invalid_request_error", "Body harus objek JSON");
  }
  const { payload, stream, ctx } = buildOpenAIRequest(body);
  const requestedModel =
    typeof body.model === "string" && body.model
      ? body.model
      : "claude-sonnet-4-5";
  const estInput = estimateTokens(body);
  const reqId = ++requestSeq;
  dumpRequest(reqId, body, payload);

  let upstream;
  try {
    upstream = await callUpstream(payload, request.signal, reqId);
  } catch (error) {
    if (request.signal && request.signal.aborted) {
      return errorResponse(499, "api_error", "Request dibatalkan klien");
    }
    return errorResponse(
      502,
      "api_error",
      error && error.message ? error.message : String(error),
    );
  }
  if (upstream.errorStatus) {
    return errorResponse(
      upstream.errorStatus,
      upstream.errorType || "api_error",
      upstream.message || "Upstream error",
    );
  }
  const response = upstream.response;
  if (stream) {
    return respondStreaming(response, requestedModel, estInput, ctx);
  }
  return respondNonStreaming(response, requestedModel, estInput, ctx);
}

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: cfg.port,
  idleTimeout: 255,
  maxRequestBodySize: 256 * 1024 * 1024,
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return Response.json({
        ok: true,
        model: cfg.model,
        upstream_model: UPSTREAM_MODEL,
        proxy: cfg.proxy,
        pid: process.pid,
      });
    }
    if (request.method === "POST" && url.pathname === "/v1/messages") {
      return handleMessages(request);
    }
    if (
      request.method === "POST" &&
      url.pathname === "/v1/messages/count_tokens"
    ) {
      let body = {};
      try {
        body = await request.json();
      } catch {
        // pakai perkiraan minimal
      }
      return Response.json({ input_tokens: estimateTokens(body || {}) });
    }
    if (request.method === "GET" && url.pathname === "/v1/models") {
      return Response.json({
        data: [
          {
            id: "claude-sonnet-5",
            type: "model",
            display_name: cfg.model,
          },
        ],
      });
    }
    return errorResponse(404, "not_found_error", "Endpoint tidak dikenal");
  },
});

console.error(
  `[bridge] siap di http://127.0.0.1:${server.port} model=${cfg.model} upstream=${UPSTREAM_MODEL} proxy=${cfg.proxy || "(langsung)"}`,
);
