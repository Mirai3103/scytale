// PROTOTYPE: pieces shared by all three variants.
import * as React from "react"
import {
  BracesIcon, CopyIcon, EyeIcon, EyeOffIcon, LinkIcon, LockIcon, MoreHorizontalIcon, TagIcon, UserIcon,
} from "lucide-react"
import { cn } from "cn"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from "@/components/ui/dialog"
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import { toast } from "@/components/ui/toast"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import {
  TAGS, allowed, createSecret, cur, deniedRefs, go, hasRefs, importLabel, keyError, resolve, saveSecret, segments, setDirty,
  setOverride, wait, type Draft, type Import, type Loc, type Secret,
} from "./store"

/* ---- global dialogs ---- */
export type DialogReq =
  | { kind: "history"; secret: Secret }
  | { kind: "delete"; secret: Secret }
  | { kind: "folder-new" | "folder-rename" | "folder-delete" | "imports" | "env-import" | "env-export" | "deleted"; at: Loc }
export const DialogCtx = React.createContext<(d: DialogReq | null) => void>(() => {})
export const useDialog = () => React.useContext(DialogCtx)

/** Button that, when unavailable, stays focusable and says why. */
export function Act({
  label, reason, children, ...p
}: React.ComponentProps<typeof Button> & { label: string; reason?: true | string }) {
  const off = typeof reason === "string"
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <Button variant="ghost" size="icon-sm" aria-label={typeof children === "string" ? undefined : label} {...p} disabled={off || p.disabled} focusableWhenDisabled
            className={cn("aria-disabled:cursor-not-allowed aria-disabled:opacity-40", p.className)} />
        }
      >
        {children}
      </TooltipTrigger>
      <TooltipContent>{off ? reason : label}</TooltipContent>
    </Tooltip>
  )
}

export function TagList({ tags, max = 2 }: { tags: string[]; max?: number }) {
  return (
    <span className="flex items-center gap-1">
      {tags.slice(0, max).map((t) => (
        <Badge key={t} variant="outline" className="font-normal">
          <span className="size-1.5 rounded-full" style={{ background: TAGS[t] }} />
          {t}
        </Badge>
      ))}
      {tags.length > max && <span className="text-xs text-muted-foreground">+{tags.length - max}</span>}
    </span>
  )
}

export function ImportBadge({ from, pos }: { from: Import; pos?: number }) {
  return (
    <Badge variant="secondary" className="font-mono font-normal">
      <LinkIcon data-icon="inline-start" />
      {pos !== undefined && `${pos + 1}. `}
      {importLabel(from)}
    </Badge>
  )
}

/** Raw text with each ${...} marked; hover shows target and resolved value. */
export function RefText({ value, at }: { value: string; at: Loc }) {
  return (
    <>
      {segments(value, at).map((s, i) =>
        s.t === "text" ? (
          <span key={i}>{s.raw}</span>
        ) : (
          <Tooltip key={i}>
            <TooltipTrigger
              render={
                <span
                  className={cn(
                    "rounded-sm px-0.5 underline decoration-dotted underline-offset-3",
                    s.status === "ok" ? "bg-muted font-medium" : "bg-destructive/10 text-destructive"
                  )}
                />
              }
            >
              {s.raw}
            </TooltipTrigger>
            <TooltipContent className="font-mono">
              {s.target}
              {" → "}
              {s.status === "ok" ? s.value : { missing: "not found, left as text", denied: "no permission to read", cycle: "refers back to itself" }[s.status]}
            </TooltipContent>
          </Tooltip>
        )
      )}
    </>
  )
}

/** Values are fetched on demand and held only while shown. */
export function useReveal(s: Secret, all = false) {
  const [st, set] = React.useState<"hidden" | "loading" | "shown">("hidden")
  const can = allowed(s, "read_value")
  const reveal = React.useCallback(async () => {
    if (allowed(s, "read_value") !== true) return
    set("loading")
    await wait()
    set("shown")
  }, [s])
  const first = React.useRef(true)
  React.useEffect(() => {
    if (first.current && !all) { first.current = false; return }
    first.current = false
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (all) void reveal(); else set("hidden")
  }, [all, reveal])
  return { st, can, reveal, hide: () => set("hidden") }
}

export async function copyValue(s: Secret, mode: "default" | "raw" | "shared" = "default") {
  await wait(120)
  const raw = mode === "raw", own = mode === "default" && s.override !== undefined
  const v = own ? s.override! : cur(s).value
  const denied = raw ? [] : deniedRefs(v, s)
  if (denied.length) {
    toast.add({ type: "error", title: `${s.key} was not copied`, description: `It uses ${denied[0]}, which you can't read.` })
    return
  }
  const refs = hasRefs(v)
  try {
    await navigator.clipboard.writeText(raw ? v : resolve(v, s))
    toast.add({
      type: own ? "warning" : "success",
      title: own ? `Copied your Personal Override of ${s.key}` : `Copied ${s.key}`,
      description: raw ? "Raw value, references not resolved." : own ? "This is not the shared value." : refs ? "References resolved." : undefined,
    })
  } catch {
    toast.add({ type: "error", title: "Clipboard unavailable", description: "Reveal the value and copy it by hand." })
  }
}

export function ValueView({
  s, all, showOverride = true, actions = true, wrap,
}: { s: Secret; all?: boolean; showOverride?: boolean; actions?: boolean; wrap?: boolean }) {
  const { st, can, reveal, hide } = useReveal(s, all)
  const [resolved, setResolved] = React.useState(false)
  const v = cur(s).value
  const refs = hasRefs(v)
  const show = st === "shown"
  return (
    <div className="flex min-w-0 items-center gap-1 max-sm:flex-col max-sm:items-start max-sm:gap-0">
      <div className="w-full min-w-0 flex-1 overflow-hidden font-mono text-xs max-sm:whitespace-normal max-sm:break-all">
        {can !== true ? (
          <span className="inline-flex items-center gap-1.5 text-muted-foreground"><LockIcon className="size-3" />No read access</span>
        ) : show ? (
          <div className={cn(wrap ? "break-all whitespace-pre-wrap" : "truncate")}>
            {v === "" ? <span className="text-muted-foreground italic">empty</span> : resolved ? resolve(v, s) : <RefText value={v} at={s} />}
          </div>
        ) : (
          <span className="tracking-widest text-muted-foreground max-sm:hidden">••••••••••</span>
        )}
        {showOverride && s.override !== undefined && (
          <div className="mt-0.5 flex items-center gap-1.5 truncate">
            <UserIcon className="size-3 shrink-0" />
            <span className="font-sans text-muted-foreground">Your override</span>
            {show ? <span className="truncate">{s.override}</span> : <span className="tracking-widest text-muted-foreground">••••••</span>}
          </div>
        )}
      </div>
      {actions && (
        <div className="flex shrink-0">
          {refs && show && (
            <Act label={resolved ? "Show raw value" : "Show resolved value"} aria-pressed={resolved}
              className={resolved ? "bg-muted" : ""} onClick={() => setResolved(!resolved)}><BracesIcon /></Act>
          )}
          <Act label={show ? "Hide value" : "Reveal value"} reason={can} onClick={show ? hide : reveal}>
            {st === "loading" ? <Spinner /> : show ? <EyeOffIcon /> : <EyeIcon />}
          </Act>
          <Act label={s.override !== undefined ? "Copy your Personal Override" : "Copy value"} reason={s.override !== undefined || can} onClick={() => copyValue(s)}><CopyIcon /></Act>
        </div>
      )}
    </div>
  )
}

export function SecretMenu({ s, onEdit }: { s: Secret; onEdit?: () => void }) {
  const open = useDialog()
  const upd = allowed(s, "update"), del = allowed(s, "delete"), read = allowed(s, "read_value")
  const why = (r: true | string) => r !== true && <span className="max-w-52 text-xs whitespace-normal text-muted-foreground">{r}</span>
  return (
    <DropdownMenu>
      <DropdownMenuTrigger render={<Button variant="ghost" size="icon-sm" aria-label={`More actions for ${s.key}`} />}>
        <MoreHorizontalIcon />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-60">
        <DropdownMenuGroup>
          {onEdit && <DropdownMenuItem disabled={upd !== true && read !== true} onClick={onEdit}>Edit</DropdownMenuItem>}
          <DropdownMenuItem onClick={() => open({ kind: "history", secret: s })}>Version history</DropdownMenuItem>
          {s.override !== undefined && <DropdownMenuItem disabled={read !== true} onClick={() => copyValue(s, "shared")}>Copy shared value</DropdownMenuItem>}
          <DropdownMenuItem disabled={read !== true} onClick={() => copyValue(s, "raw")}>Copy raw value</DropdownMenuItem>
        </DropdownMenuGroup>
        <DropdownMenuSeparator />
        <DropdownMenuGroup>
          <DropdownMenuItem variant="destructive" disabled={del !== true} onClick={() => open({ kind: "delete", secret: s })} className="flex-col items-start gap-0">
            Delete{why(del)}
          </DropdownMenuItem>
        </DropdownMenuGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

function TagPicker({ value, onChange, disabled }: { value: string[]; onChange: (t: string[]) => void; disabled?: boolean }) {
  return (
    <Popover>
      <PopoverTrigger disabled={disabled} render={<Button variant="outline" size="sm" className="w-fit! self-start" />}>
        <TagIcon data-icon="inline-start" />
        {value.length ? <TagList tags={value} max={3} /> : "Add Tags"}
      </PopoverTrigger>
      <PopoverContent align="start" className="w-52 gap-1 p-2">
        {Object.keys(TAGS).map((t) => (
          <label key={t} className="flex items-center gap-2 rounded-md px-1.5 py-1 text-sm hover:bg-muted">
            <Checkbox checked={value.includes(t)} onCheckedChange={(c) => onChange(c ? [...value, t] : value.filter((x) => x !== t))} />
            <span className="size-2 rounded-full" style={{ background: TAGS[t] }} />
            {t}
          </label>
        ))}
      </PopoverContent>
    </Popover>
  )
}

/** Create/edit form. Opening it for an existing Secret is an explicit value read. */
export function SecretEditor({
  s, at, initialKey = "", onDone, stacked,
}: { s?: Secret; at: Loc; initialKey?: string; onDone: (saved?: Secret) => void; stacked?: boolean }) {
  const id = React.useId()
  const readable = !s || allowed(s, "read_value") === true
  const updatable = !s || allowed(s, "update") === true
  const initial = (): Draft =>
    s ? { key: s.key, value: cur(s).value, comment: cur(s).comment, tags: cur(s).tags } : { key: initialKey, value: "", comment: "", tags: [] }
  const [ready, setReady] = React.useState(!s)
  const [d, setD] = React.useState(initial)
  const [base, setBase] = React.useState(s ? cur(s).v : 0)
  const [ov, setOv] = React.useState(s?.override)
  const [busy, setBusy] = React.useState(false)
  const [tried, setTried] = React.useState(false)
  const [conflict, setConflict] = React.useState(false)
  React.useEffect(() => {
    void wait().then(() => setReady(true))
    return () => setDirty(false)
  }, [])
  const patch = (p: Partial<Draft>) => { setD({ ...d, ...p }); setDirty(true) }
  const err = keyError(d.key, at, s?.id)
  const where = s ?? at
  const bad = segments(d.value, where).filter((g) => g.t === "ref" && g.status !== "ok")

  const save = async (from = base) => {
    setTried(true)
    if (err) return
    setBusy(true)
    if (s) {
      if (ov !== s.override) setOverride(s, ov)
      if (updatable && (await saveSecret(s, d, from)) === "conflict") { setBusy(false); setConflict(true); return }
    } else await createSecret(at, d)
    setDirty(false)
    setConflict(false)
    onDone(s)
  }
  if (!ready) return <div className="flex h-24 items-center justify-center"><Spinner /></div>

  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(e) => { e.preventDefault(); void save() }}
      onKeyDown={(e) => {
        if (e.key === "Escape" && !conflict) { e.stopPropagation(); onDone() }
        if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); void save() }
      }}
    >
      <FieldGroup className={cn("gap-4", !stacked && "grid md:grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)]")}>
        <FieldGroup className="gap-4">
          <Field data-invalid={tried && !!err}>
            <FieldLabel htmlFor={id + "k"}>Key</FieldLabel>
            <Input id={id + "k"} className="font-mono" autoFocus={!s} value={d.key} disabled={!updatable} aria-invalid={tried && !!err} onChange={(e) => patch({ key: e.target.value })} />
            {tried && err && <FieldError>{err}</FieldError>}
          </Field>
          <Field>
            <FieldLabel htmlFor={id + "c"}>Comment</FieldLabel>
            <Input id={id + "c"} value={d.comment} disabled={!updatable} onChange={(e) => patch({ comment: e.target.value })} />
          </Field>
          <Field>
            <FieldLabel>Tags</FieldLabel>
            <TagPicker disabled={!updatable} value={d.tags} onChange={(tags) => patch({ tags })} />
          </Field>
        </FieldGroup>
        <FieldGroup className="gap-4">
          <Field>
            <FieldLabel htmlFor={id + "v"}>{s ? "Shared value" : "Value"}</FieldLabel>
            <Textarea id={id + "v"} className="min-h-16 font-mono text-xs break-all" spellCheck={false} autoFocus={!!s && updatable}
              disabled={!updatable || !readable} value={readable ? d.value : "No read access"} onChange={(e) => patch({ value: e.target.value })} />
            {readable && hasRefs(d.value) && (
              <div className="flex gap-2 rounded-lg bg-muted/60 px-2.5 py-1.5 font-mono text-xs">
                <span className="shrink-0 font-sans text-muted-foreground">Resolves to</span>
                <span className="break-all">{resolve(d.value, where)}</span>
              </div>
            )}
            {bad.map((g, i) => g.t === "ref" && (
              <FieldDescription key={i} className="text-destructive">
                <span className="font-mono">{g.raw}</span>{" "}
                {{ missing: "was not found. It will stay as text.", denied: "points to a Secret you can't read.", cycle: "refers back to this Secret.", ok: "" }[g.status]}
              </FieldDescription>
            ))}
            {d.value !== d.value.trim() && <FieldDescription>Leading or trailing whitespace is kept as is.</FieldDescription>}
          </Field>
          {s && !s.env.startsWith("@") && (
            <Field>
              {ov === undefined ? (
                <Button type="button" variant="ghost" size="sm" className="w-fit! self-start" onClick={() => { setOv(""); setDirty(true) }}>
                  <UserIcon data-icon="inline-start" />Add Personal Override
                </Button>
              ) : (
                <>
                  <div className="flex items-center justify-between">
                    <FieldLabel htmlFor={id + "o"}>Personal Override</FieldLabel>
                    <Button type="button" variant="ghost" size="xs" onClick={() => { setOv(undefined); setDirty(true) }}>Remove</Button>
                  </div>
                  <Textarea id={id + "o"} className="min-h-9 font-mono text-xs" value={ov} onChange={(e) => { setOv(e.target.value); setDirty(true) }} />
                  <FieldDescription>Only you see and use this value. It has no version history.</FieldDescription>
                </>
              )}
            </Field>
          )}
        </FieldGroup>
      </FieldGroup>
      <div className="flex items-center gap-2">
        <Button type="submit" size="sm" disabled={busy}>{busy && <Spinner data-icon="inline-start" />}{s ? "Save" : "Create Secret"}</Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => onDone()}>Cancel</Button>
        {!updatable && <span className="text-xs text-muted-foreground">You can only change your Personal Override here.</span>}
      </div>

      {s && (
        <Dialog open={conflict} onOpenChange={setConflict}>
          <DialogContent className="sm:max-w-2xl">
            <DialogHeader>
              <DialogTitle>{s.key} changed while you were editing</DialogTitle>
              <DialogDescription>{cur(s).by} saved v{cur(s).v}. You started from v{base}. Your draft is still here.</DialogDescription>
            </DialogHeader>
            <div className="grid gap-3 sm:grid-cols-2">
              {([["Latest (v" + cur(s).v + ")", cur(s).value], ["Your draft", d.value]] as const).map(([t, v]) => (
                <div key={t} className="flex min-w-0 flex-col gap-1.5">
                  <span className="text-sm font-medium">{t}</span>
                  <pre className="max-h-40 overflow-auto rounded-lg border bg-muted/40 p-2 text-xs break-all whitespace-pre-wrap">{v}</pre>
                </div>
              ))}
            </div>
            <DialogFooter>
              <Button variant="ghost" onClick={() => setConflict(false)}>Keep editing</Button>
              <Button variant="outline" onClick={() => { setD(initial()); setBase(cur(s).v); setConflict(false) }}>Load latest</Button>
              <Button onClick={() => { setBase(cur(s).v); void save(cur(s).v) }}>Overwrite with my draft</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
    </form>
  )
}

export function PathCrumbs({ env, path }: Loc) {
  const parts = path.split("/").filter(Boolean)
  return (
    <nav aria-label="Folder path" className="flex min-w-0 items-center font-mono text-sm">
      <Button variant="ghost" size="xs" className="font-mono" onClick={() => go({ path: "/", env })}>/</Button>
      {parts.map((p, i) => (
        <React.Fragment key={i}>
          {i > 0 && <span className="text-muted-foreground">/</span>}
          <Button variant="ghost" size="xs" className="font-mono" aria-current={i === parts.length - 1 ? "page" : undefined}
            onClick={() => go({ path: "/" + parts.slice(0, i + 1).join("/") })}>{p}</Button>
        </React.Fragment>
      ))}
    </nav>
  )
}
