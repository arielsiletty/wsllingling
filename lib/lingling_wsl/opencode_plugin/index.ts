/**
 * OpenCode free-limit recovery plugin untuk lingling-wsl.
 *
 * Saat OpenCode menerima 429 / provider.free-limit, default-nya menyerah dan
 * sesi tampak "mati". Hook `retry` di sini:
 *  1. menulis sinyal limit ke `LINGLING_SWITCH_FILE` agar watcher Python
 *     segera merotasi lane dan memindahkan proxy;
 *  2. memaksa OpenCode mencoba ulang setelah jeda yang memberi watcher waktu
 *     memindahkan lane, sehingga prompt pulih tanpa user mengulang manual.
 */

import { appendFile } from "node:fs/promises"

const SWITCH_FILE = process.env.LINGLING_SWITCH_FILE || ""
const RETRY_DELAY_MS = (() => {
  const raw = Number(process.env.LINGLING_RETRY_DELAY_MS || 1500)
  return Number.isFinite(raw) && raw >= 0 ? Math.ceil(raw) : 1500
})()
// OpenCode melaporkan 429 pertama sebagai attempt=2. Batasi retry otomatis
// (default: satu kali) supaya 429 yang ternyata global/terkait isi request
// tidak merotasi lane terus-menerus sampai /56 habis.
const MAX_RETRY_ATTEMPT = (() => {
  const raw = Number(process.env.LINGLING_MAX_RETRY_ATTEMPTS || 2)
  return Number.isFinite(raw) && raw >= 0 ? Math.floor(raw) : 2
})()
const LIMIT_MARKERS = [
  "free usage limit",
  "free-limit",
  "freeusagelimiterror",
  "429",
  "too many requests",
  "rate limit",
]

/** Laporkan kegagalan plugin tanpa mengganggu OpenCode. */
function note(where: string, error: unknown): void {
  const text = error instanceof Error ? error.message : String(error)
  console.error(`[lingling] ${where}: ${text}`)
}

/** Ambil string pesan/tipe/kode dari objek error. */
function fieldsOf(value: any): string[] {
  if (!value || typeof value !== "object") return []
  const out: string[] = []
  for (const key of ["message", "type", "code"]) {
    const item = value[key]
    if (typeof item === "string" && item) out.push(item)
  }
  return out
}

/** Kumpulkan semua teks yang mungkin memuat pesan limit. */
function textsOf(error: any): string[] {
  if (!error) return []
  if (typeof error === "string") return [error]
  if (typeof error !== "object") return [String(error)]
  const out = [...fieldsOf(error), ...fieldsOf(error.data), ...fieldsOf(error.response)]
  if (typeof error.response?.body === "string") out.push(error.response.body)
  if (!out.length) {
    try {
      out.push(JSON.stringify(error))
    } catch (failure) {
      note("error text", failure)
    }
  } else {
    try {
      out.push(JSON.stringify(error))
    } catch {
      // abaikan error serialisasi; teks dasar sudah cukup
    }
  }
  return out
}

/** True bila error adalah free-tier limit / rate limit yang perlu rotasi lane. */
function isFreeLimit(error: any): boolean {
  if (!error) return false
  const type = String(error?.type || "").toLowerCase()
  if (type === "provider.free-limit" || type.includes("free-limit")) return true
  if (type.includes("freeusagelimit")) return true
  if (Number(error?.status) === 429) return true
  const text = textsOf(error).join("\n").toLowerCase()
  return LIMIT_MARKERS.some((marker) => text.includes(marker))
}

/** Tulis satu sinyal limit untuk watcher Python. */
function sendLimit(
  sessionID: string,
  attempt: number,
  error: any,
  lastSignal: Map<string, { attempt: number; at: number }>,
): void {
  if (!SWITCH_FILE) return
  const now = Date.now()
  const key = sessionID || "global"
  const previous = lastSignal.get(key)
  // Satu error yang sama kadang dilaporkan lebih dari sekali untuk attempt
  // yang sama; jangan sampai satu kejadian memicu dua rotasi lane.
  if (
    previous &&
    previous.attempt === attempt &&
    now - previous.at < 1000
  ) {
    return
  }
  lastSignal.set(key, { attempt, at: now })
  const record = {
    at: now,
    sessionID,
    attempt,
    message: String(
      error?.message || error?.data?.message || error?.type || "Free usage limit",
    ),
  }
  appendFile(SWITCH_FILE, JSON.stringify(record) + "\n").catch((failure) => {
    note("switch file", failure)
  })
}

export default {
  id: "lingling-free-limit",
  async setup(ctx: any) {
    const lastSignal = new Map<string, { attempt: number; at: number }>()
    try {
      await ctx.session.hook("retry", (event: any) => {
        try {
          const error = event?.error
          if (!isFreeLimit(error)) return
          const sessionID = String(event?.sessionID || "")
          const attempt = Number(event?.attempt) || 0
          if (attempt > MAX_RETRY_ATTEMPT) {
            console.error(
              `[lingling] free limit attempt ${attempt} > ${MAX_RETRY_ATTEMPT}; ` +
                "retry otomatis dihentikan agar lane tidak habis",
            )
            return
          }
          sendLimit(sessionID, attempt, error, lastSignal)
          // Watcher merotasi lane + switch proxy saat menerima sinyal di atas;
          // delay memberi waktu itu terjadi sebelum OpenCode mengirim ulang.
          const delay = Math.max(RETRY_DELAY_MS, 250)
          event.decision = { retry: true, delay }
        } catch (failure) {
          note("retry hook", failure)
        }
      })
    } catch (failure) {
      note("retry hook tidak tersedia", failure)
    }
  },
}
