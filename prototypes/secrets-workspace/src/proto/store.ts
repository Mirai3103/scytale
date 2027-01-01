// PROTOTYPE: in-memory fake of the Scytale vault. Throwaway; never port to web/.
import { useSyncExternalStore } from "react"

export type Version = {
  v: number
  value: string
  comment: string
  tags: string[]
  by: string
  at: string
  note?: string
  redacted?: boolean
}
export type Secret = {
  id: string
  env: string
  path: string
  key: string
  versions: Version[] // newest first
  override?: string
  deleted?: boolean
}
export type Import = {
  id: string
  env: string
  path: string
  project?: string
  srcEnv: string
  srcPath: string
  denied?: boolean
}
export type Folder = { env: string; path: string }
export type Row = {
  key: string
  secret: Secret
  from?: Import // undefined = local
  shadowed: { secret: Secret; from?: Import }[]
}
export type Loc = { env: string; path: string }

export const ENVS = [
  { slug: "dev", name: "Development" },
  { slug: "staging", name: "Staging" },
  { slug: "prod", name: "Production" },
]
export const TAGS: Record<string, string> = {
  database: "#3b82f6",
  "third-party": "#a855f7",
  critical: "#ef4444",
  auth: "#f59e0b",
  config: "#64748b",
}
export const ME = "you"

let n = 0
const uid = () => `s${++n}`
const mk = (
  env: string,
  path: string,
  key: string,
  value: string,
  tags: string[] = [],
  comment = "",
  history: string[] = []
): Secret => {
  const all = [...history, value]
  const people = ["mai@acme.dev", "ci-deployer", "jonas@acme.dev"]
  const ages = ["3 months ago", "5 weeks ago", "6 days ago", "2 days ago"]
  return {
    id: uid(),
    env,
    path,
    key,
    versions: all
      .map((val, i) => ({
        v: i + 1,
        value: val,
        comment,
        tags,
        by: people[i % 3],
        at: ages[Math.min(3, i + 4 - all.length)],
      }))
      .reverse(),
  }
}

const seedSecrets = ENVS.flatMap(({ slug: e }) => {
  const host = e === "prod" ? "db.internal" : `db.${e}.internal`
  const list = [
    mk(e, "/", "APP_ENV", e, ["config"]),
    mk(e, "/", "APP_URL", e === "prod" ? "https://pay.acme.dev" : `https://${e}.pay.acme.dev`, ["config"]),
    mk(e, "/", "DB_HOST", host, ["database"]),
    mk(e, "/", "DB_NAME", "payments", ["database"]),
    mk(e, "/", "DB_PASSWORD", `fake-${e}-pw-9f2c81d0`, ["database", "critical"], "Rotate together with the replica user.", [`fake-${e}-pw-old1`, `fake-${e}-pw-old2`]),
    mk(e, "/", "DB_USER", "payments_app", ["database"]),
    mk(e, "/", "DATABASE_URL", "postgres://${DB_USER}:${DB_PASSWORD}@${DB_HOST}:5432/${DB_NAME}", ["database"], "Composed. Edit the parts, not this.", ["postgres://payments_app:hardcoded@old-host:5432/payments"]),
    mk(e, "/", "JWT_SIGNING_KEY", "-----BEGIN FAKE KEY-----\nMIIEpAIBAAKCAQEA0fake0fake0fake\n9f8e7d6c5b4a39281706f5e4d3c2b1a0\n-----END FAKE KEY-----\n", ["auth", "critical"], "PKCS#1, trailing newline is intentional."),
    mk(e, "/", "LOG_LEVEL", e === "prod" ? "warn" : "debug", ["config"], "", ["info"]),
    mk(e, "/", "SESSION_SECRET", `fake-session-${e}-71b0`, ["auth"]),
    mk(e, "/shared", "REDIS_URL", `redis://cache.${e}.internal:6379`, ["config"]),
    mk(e, "/shared", "SENTRY_DSN", `https://fake@sentry.example/${e}`, ["third-party"]),
    mk(e, "/shared", "REQUEST_TIMEOUT_MS", "30000", ["config"]),
    mk(e, "/shared", "LOG_LEVEL", "info", ["config"]),
    mk(e, "/api", "PORT", "8080", ["config"]),
    mk(e, "/api", "PUBLIC_URL", "${/:APP_URL}/api", ["config"]),
    mk(e, "/api", "REQUEST_TIMEOUT_MS", "5000", ["config"], "API needs a tighter timeout than workers."),
    mk(e, "/api", "STRIPE_SECRET_KEY", `fake-stripe-${e}-4eC39`, ["third-party", "critical"], "Restricted key, charges only.", [`fake-stripe-${e}-aa11`]),
    mk(e, "/api", "WEBHOOK_TARGET", "${/api/webhooks:BASE_PATH}/stripe?src=${APP_REGION}", [], ""),
    mk(e, "/api/webhooks", "BASE_PATH", "/hooks/v2"),
    mk(e, "/api/webhooks", "STRIPE_WEBHOOK_SECRET", `fake-whsec-${e}-77`, ["third-party"]),
    mk(e, "/worker", "CONCURRENCY", e === "prod" ? "32" : "4", ["config"]),
    mk(e, "/worker", "QUEUE_URL", "${/shared:REDIS_URL}/1", ["config"]),
  ]
  if (e !== "prod")
    list.push(mk(e, "/", "FEATURE_NEW_CHECKOUT", "true", ["config"], "Not in prod yet."))
  if (e === "dev")
    list.push(mk(e, "/", "DEBUG_SQL", "1"), mk(e, "/", "MAILPIT_URL", "http://localhost:8025"))
  return list
})
// Another Project in the same Organization, reached by a cross-Project import.
const platform = ENVS.flatMap(({ slug: e }) => [
  mk(`@platform/${e}`, "/common", "OTEL_ENDPOINT", `https://otel.${e}.internal:4317`, ["config"]),
  mk(`@platform/${e}`, "/common", "SENTRY_DSN", "https://fake@sentry.example/platform", ["third-party"]),
])

const state = {
  rev: 0,
  secrets: [...seedSecrets, ...platform],
  folders: ENVS.flatMap(({ slug: env }) =>
    ["/", "/api", "/api/webhooks", "/shared", "/worker"].map((path) => ({ env, path }))
  ) as Folder[],
  imports: ENVS.flatMap(({ slug: env }) => [
    { id: uid(), env, path: "/api", srcEnv: env, srcPath: "/shared" },
    { id: uid(), env, path: "/api", project: "platform", srcEnv: env, srcPath: "/common", denied: env === "prod" },
    { id: uid(), env, path: "/worker", srcEnv: env, srcPath: "/shared" },
  ]) as Import[],
  conflictArmed: false,
  dirty: false,
}
state.secrets.find((s) => s.env === "dev" && s.key === "DB_HOST" && s.path === "/")!.override = "localhost"
state.secrets.find((s) => s.env === "dev" && s.key === "LOG_LEVEL" && s.path === "/")!.override = "trace"

const subs = new Set<() => void>()
const emit = () => {
  state.rev++
  subs.forEach((f) => f())
}
export function useStore() {
  useSyncExternalStore(
    (f) => (subs.add(f), () => void subs.delete(f)),
    () => state.rev
  )
  return state
}

export const cur = (s: Secret) => s.versions[0]
const live = (env: string, path: string) =>
  state.secrets.filter((s) => s.env === env && s.path === path && !s.deleted)
export const wait = (ms = 220) => new Promise((r) => setTimeout(r, ms))

// Fake `allowed_actions`: in prod, Stripe values are describe-only and nothing is deletable.
export function allowed(s: Secret, a: "read_value" | "update" | "delete"): true | string {
  if (s.env.startsWith("@") && a !== "read_value") return "This Secret belongs to the platform Project."
  if (s.env === "prod") {
    if (s.key.startsWith("STRIPE_"))
      return a === "read_value"
        ? "You can see this Secret but not read its value."
        : "You don't have permission to change this Secret."
    if (a === "delete") return "You don't have permission to delete Secrets in prod."
  }
  return true
}

export const srcEnvKey = (i: Import) => (i.project ? `@${i.project}/${i.srcEnv}` : i.srcEnv)
export const importLabel = (i: Import) =>
  `${i.project ? `@${i.project}/` : ""}${i.srcEnv}:${i.srcPath}`
export const importsOf = (l: Loc) =>
  state.imports.filter((i) => i.env === l.env && i.path === l.path)

/** Local > import 1 > import 2. Losers are kept as `shadowed`. */
export function rowsOf(l: Loc): Row[] {
  const map = new Map<string, Row>()
  const add = (secret: Secret, from?: Import) => {
    const hit = map.get(secret.key)
    if (hit) hit.shadowed.push({ secret, from })
    else map.set(secret.key, { key: secret.key, secret, from, shadowed: [] })
  }
  live(l.env, l.path).forEach((s) => add(s))
  importsOf(l).forEach((i) => {
    if (!i.denied) live(srcEnvKey(i), i.srcPath).forEach((s) => add(s, i))
  })
  return [...map.values()].sort((a, b) => a.key.localeCompare(b.key))
}

export const childFolders = (l: Loc) =>
  state.folders
    .filter(
      (f) =>
        f.env === l.env &&
        f.path !== "/" &&
        (f.path.slice(0, f.path.lastIndexOf("/")) || "/") === l.path
    )
    .sort((a, b) => a.path.localeCompare(b.path))
export const baseName = (p: string) => p.slice(p.lastIndexOf("/") + 1)
const within = (p: string, root: string) => p === root || p.startsWith(root === "/" ? "/" : root + "/")
export const folderContents = (l: Loc) => ({
  secrets: state.secrets.filter((s) => s.env === l.env && !s.deleted && within(s.path, l.path)).length,
  folders: state.folders.filter((f) => f.env === l.env && f.path !== l.path && within(f.path, l.path)).length,
  importedBy: state.imports.filter((i) => !i.project && i.srcEnv === l.env && within(i.srcPath, l.path)).length,
})

/** Folder rename/delete needs `delete` on every Secret below it (ADR-0005). */
export function folderAllowed(l: Loc): true | string {
  const no = state.secrets.filter((s) => s.env === l.env && !s.deleted && within(s.path, l.path) && allowed(s, "delete") !== true)
  return no.length ? `You don't have permission to delete ${no.length} of the Secrets inside.` : true
}
/** Other versions still holding this value, e.g. after a restore or a comment-only edit. */
export const sameValue = (s: Secret, v: Version) => s.versions.filter((o) => o !== v && !o.redacted && o.value === v.value)

/* ---- Secret References ---- */
export type Seg =
  | { t: "text"; raw: string }
  | { t: "ref"; raw: string; status: "ok" | "missing" | "denied" | "cycle"; value: string; target: string }
const RE = /\$?\$\{[^}]+\}/g
export const hasRefs = (v: string) => (v.match(RE) ?? []).some((m) => !m.startsWith("$$"))

function parseRef(body: string, at: Loc): Loc & { key: string } {
  const m = /^(?:(@[\w-]+\/[\w-]+|[\w-]+):)?(?:(\/[^:]*):)?([\w.-]+)$/.exec(body)
  if (!m) return { ...at, key: body }
  const [, env, path, key] = m
  return { env: env ?? at.env, path: path ?? (env ? "/" : at.path), key }
}
export function segments(value: string, at: Loc, seen: string[] = []): Seg[] {
  const out: Seg[] = []
  let last = 0
  for (const m of value.matchAll(RE)) {
    if (m.index > last) out.push({ t: "text", raw: value.slice(last, m.index) })
    last = m.index + m[0].length
    if (m[0].startsWith("$$")) {
      out.push({ t: "text", raw: m[0] })
      continue
    }
    const ref = parseRef(m[0].slice(2, -1), at)
    const target = `${ref.env}:${ref.path}:${ref.key}`
    const row = rowsOf(ref).find((r) => r.key === ref.key)
    const base = { t: "ref" as const, raw: m[0], target }
    if (!row) out.push({ ...base, status: "missing", value: m[0] })
    else if (seen.includes(row.secret.id)) out.push({ ...base, status: "cycle", value: m[0] })
    else if (allowed(row.secret, "read_value") !== true) out.push({ ...base, status: "denied", value: m[0] })
    else
      out.push({ ...base, status: "ok", value: resolve(cur(row.secret).value, row.secret, [...seen, row.secret.id]) })
  }
  if (last < value.length) out.push({ t: "text", raw: value.slice(last) })
  return out
}
export const resolve = (v: string, at: Loc, seen: string[] = []): string =>
  segments(v, at, seen)
    .map((s) => (s.t === "ref" ? s.value : s.raw.startsWith("$${") ? s.raw.slice(1) : s.raw))
    .join("")
/** Unreadable targets anywhere in the chain. Resolving must then fail as a whole, never emit partial text. */
export const deniedRefs = (v: string, at: Loc, seen: string[] = []): string[] =>
  segments(v, at, seen).flatMap((g) => {
    if (g.t !== "ref") return []
    if (g.status === "denied") return [g.target]
    if (g.status !== "ok") return []
    const ref = parseRef(g.raw.slice(2, -1), at)
    const t = rowsOf(ref).find((r) => r.key === ref.key)!.secret
    return deniedRefs(cur(t).value, t, [...seen, t.id])
  })
export const referencedBy = (s: Secret) =>
  state.secrets.filter(
    (o) =>
      !o.deleted &&
      o.id !== s.id &&
      segments(cur(o).value, o).some((g) => g.t === "ref" && g.target === `${s.env}:${s.path}:${s.key}`)
  )

/* ---- Mutations ---- */
export type Draft = { key: string; value: string; comment: string; tags: string[] }
export const keyError = (key: string, at: Loc, self?: string) =>
  !key
    ? "Enter a key."
    : !/^[A-Za-z0-9_.-]{1,255}$/.test(key)
      ? "Use letters, numbers, and _ . - only."
      : live(at.env, at.path).some((s) => s.key === key && s.id !== self)
        ? `${key} already exists in this Folder.`
        : null

const push = (s: Secret, p: Partial<Version>, by = ME, at = "just now") =>
  s.versions.unshift({ ...cur(s), note: undefined, redacted: undefined, ...p, v: cur(s).v + 1, by, at })

export async function createSecret(at: Loc, d: Draft) {
  await wait()
  state.secrets.push({
    id: uid(), env: at.env, path: at.path, key: d.key,
    versions: [{ v: 1, value: d.value, comment: d.comment, tags: d.tags, by: ME, at: "just now" }],
  })
  emit()
}
export async function saveSecret(s: Secret, d: Draft, base: number): Promise<"ok" | "conflict" | "noop"> {
  await wait()
  if (state.conflictArmed) {
    state.conflictArmed = false
    push(s, { value: cur(s).value + "-changed-by-mai" }, "mai@acme.dev")
    emit()
  }
  const c = cur(s)
  if (c.v !== base) return "conflict"
  if (s.key === d.key && c.value === d.value && c.comment === d.comment && c.tags.join() === d.tags.join()) return "noop"
  s.key = d.key
  push(s, { value: d.value, comment: d.comment, tags: d.tags })
  emit()
  return "ok"
}
export const armConflict = () => { state.conflictArmed = !state.conflictArmed; emit() }
export const setOverride = (s: Secret, v?: string) => { s.override = v; emit() }
export const deleteSecret = (s: Secret) => { s.deleted = true; s.override = undefined; emit() }
export const undelete = (s: Secret) => {
  if (live(s.env, s.path).some((o) => o.key === s.key)) return false
  s.deleted = false
  push(s, { note: "Restored after deletion" })
  emit()
  return true
}
export const restore = (s: Secret, v: Version) => {
  push(s, { value: v.value, comment: v.comment, note: `Restored from v${v.v}` })
  emit()
}
export const redact = (v: Version) => { v.redacted = true; v.value = ""; emit() }

export const createFolder = (at: Loc, name: string) => {
  state.folders.push({ env: at.env, path: (at.path === "/" ? "" : at.path) + "/" + name })
  emit()
}
export const renameFolder = (at: Loc, name: string) => {
  const from = at.path // `at` may be the Folder object mutated below
  const to = from.slice(0, from.lastIndexOf("/") + 1) + name
  const mv = (p: string) => (within(p, from) ? to + p.slice(from.length) : p)
  state.folders.forEach((f) => f.env === at.env && (f.path = mv(f.path)))
  state.secrets.forEach((s) => s.env === at.env && (s.path = mv(s.path)))
  state.imports.forEach((i) => {
    if (i.env === at.env) i.path = mv(i.path)
    if (!i.project && i.srcEnv === at.env) i.srcPath = mv(i.srcPath)
  })
  emit()
  return to
}
export const deleteFolder = (at: Loc) => {
  const gone = (f: Loc) => f.env === at.env && within(f.path, at.path)
  state.folders = state.folders.filter((f) => !gone(f))
  state.secrets = state.secrets.filter((s) => !gone(s))
  state.imports = state.imports.filter(
    (i) => !gone(i) && !(!i.project && gone({ env: i.srcEnv, path: i.srcPath }))
  )
  emit()
}
export const addImport = (at: Loc, srcEnv: string, srcPath: string) => {
  state.imports.push({ id: uid(), ...at, srcEnv, srcPath })
  emit()
}
export const removeImport = (i: Import) => { state.imports = state.imports.filter((x) => x !== i); emit() }
export const moveImport = (i: Import, dir: -1 | 1) => {
  const sib = importsOf(i)
  const other = sib[sib.indexOf(i) + dir]
  if (!other) return
  const a = state.imports.indexOf(i), b = state.imports.indexOf(other)
  ;[state.imports[a], state.imports[b]] = [other, i]
  emit()
}

/* ---- .env ---- */
export type Parsed = { key: string; value: string; comment: string; line: number; error?: string }
export function parseEnv(text: string): Parsed[] {
  const src = text.replace(/\r\n/g, "\n").split("\n")
  const out: Parsed[] = []
  let comment: string[] = []
  for (let i = 0; i < src.length; i++) {
    const line = src[i]
    const ln = i + 1
    if (!line.trim()) { comment = []; continue }
    if (line.trim().startsWith("#")) { comment.push(line.trim().replace(/^#\s?/, "")); continue }
    const m = /^\s*(?:export\s+)?([^=\s]+)\s*=\s*(.*)$/.exec(line)
    if (!m) { out.push({ key: line.trim().slice(0, 24), value: "", comment: "", line: ln, error: "Expected KEY=value" }); comment = []; continue }
    let v = m[2]
    if (v.startsWith('"')) {
      const closed = (x: string) => /^"(?:[^"\\]|\\[\s\S])*"/.exec(x)
      while (!closed(v) && i < src.length - 1) v += "\n" + src[++i]
      const c = closed(v)
      v = (c ? c[0].slice(1, -1) : v.slice(1)).replace(/\\([nr"\\])/g, (_, x) => ({ n: "\n", r: "\r" })[x as "n" | "r"] ?? x)
    } else if (v.startsWith("'")) v = v.slice(1, v.indexOf("'", 1) < 0 ? undefined : v.indexOf("'", 1)).replaceAll("${", () => "$${") // single quotes are literal
    else v = v.replace(/(^|\s+)#.*$/, "").trim()
    out.push({
      key: m[1], value: v, comment: comment.join("\n"), line: ln,
      error: !/^[A-Za-z0-9_.-]+$/.test(m[1]) ? "Invalid key" : out.some((o) => o.key === m[1]) ? "Duplicate key in file" : undefined,
    })
    comment = []
  }
  return out
}
export type Mode = "skip" | "merge" | "overwrite"
export function applyImport(at: Loc, items: Parsed[], mode: Mode) {
  for (const p of items) {
    const s = live(at.env, at.path).find((x) => x.key === p.key)
    if (!s)
      state.secrets.push({ id: uid(), ...at, key: p.key, versions: [{ v: 1, value: p.value, comment: p.comment, tags: [], by: ME, at: "just now", note: "Imported from .env" }] })
    else if (mode !== "skip") {
      const comment = mode === "overwrite" ? p.comment : p.comment || cur(s).comment
      if (cur(s).value !== p.value || cur(s).comment !== comment) push(s, { value: p.value, comment, note: "Imported from .env" })
    }
  }
  emit()
}

/* ---- URL location: ?variant=&env=&path=&secret= ---- */
const locSubs = new Set<() => void>()
window.addEventListener("popstate", () => locSubs.forEach((f) => f()))
export function useLoc() {
  const search = useSyncExternalStore(
    (f) => (locSubs.add(f), () => void locSubs.delete(f)),
    () => window.location.search
  )
  const q = new URLSearchParams(search)
  return {
    variant: q.get("variant") ?? "A",
    env: q.get("env") ?? "dev",
    path: q.get("path") ?? "/",
    secret: q.get("secret"),
  }
}
export function go(p: Partial<Record<"variant" | "env" | "path" | "secret", string | null>>) {
  if (state.dirty && !window.confirm("Discard unsaved changes?")) return false
  state.dirty = false
  const q = new URLSearchParams(window.location.search)
  if ((p.env || p.path) && p.secret === undefined) q.delete("secret")
  for (const [k, v] of Object.entries(p)) if (v) q.set(k, v); else q.delete(k)
  history.pushState(null, "", "?" + q.toString().replaceAll("%2F", "/"))
  locSubs.forEach((f) => f())
  return true
}
export const __all = () => state.secrets // hook for the edge-case script
export const setDirty =(d: boolean) => { state.dirty = d }
