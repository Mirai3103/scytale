// PROTOTYPE: history, folder, Secret Import and .env dialogs.
import * as React from "react"
import { ArrowDownIcon, ArrowUpIcon, LockIcon, Trash2Icon } from "lucide-react"
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { toast } from "@/components/ui/toast"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import {
  addImport, allowed, applyImport, baseName, childFolders, createFolder, cur, deleteFolder, deleteSecret, folderContents, go,
  importLabel, importsOf, moveImport, parseEnv, redact, referencedBy, removeImport, renameFolder, resolve, restore, rowsOf, sameValue, undelete, deniedRefs,
  useStore, type Loc, type Mode, type Secret, type Version,
} from "./store"
import { Act, RefText, TagList, type DialogReq } from "./parts"

export function HistoryList({ s }: { s: Secret }) {
  useStore()
  const [open, setOpen] = React.useState<number | null>(null)
  const [ask, setAsk] = React.useState<Version | null>(null)
  const read = allowed(s, "read_value"), upd = allowed(s, "update")
  return (
    <ol className="flex flex-col">
      {s.versions.map((v, i) => {
        const prev = s.versions[i + 1]
        const what = v.note ?? (!prev ? "Created" : [v.value !== prev.value && "value", v.comment !== prev.comment && "comment", v.tags.join() !== prev.tags.join() && "Tags"].filter(Boolean).join(", ") + " changed")
        return (
          <li key={v.v} className="flex flex-col gap-2 border-b py-2.5 last:border-0">
            <div className="flex items-center gap-2">
              <span className="w-8 font-mono text-sm">v{v.v}</span>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-1.5 text-sm first-letter:uppercase">
                  {what === " changed" ? "Renamed" : what[0].toUpperCase() + what.slice(1)}
                  {i === 0 && <Badge variant="secondary">Current</Badge>}
                </div>
                <div className="truncate text-xs text-muted-foreground">{v.by}, {v.at}</div>
              </div>
              {v.redacted ? <Badge variant="outline">Redacted</Badge> : (
                <>
                  <Act size="sm" label="Show this version's value" reason={read} onClick={() => setOpen(open === v.v ? null : v.v)}>{open === v.v ? "Hide" : "View"}</Act>
                  {i > 0 && <Act size="sm" variant="outline" label={`Saves v${v.v}'s value as a new version`} reason={upd} onClick={() => restore(s, v)}>Restore</Act>}
                  {i > 0 && <Act label="Permanently redact this value" reason={s.env === "prod" ? "You don't have permission to redact history." : true} onClick={() => setAsk(v)}><Trash2Icon /></Act>}
                </>
              )}
            </div>
            {open === v.v && !v.redacted && (
              <div className="ml-10 rounded-lg border bg-muted/40 font-mono text-xs break-all whitespace-pre-wrap">
                {prev && prev.value !== v.value && !prev.redacted && <div className="border-b bg-destructive/5 px-2 py-1.5 text-muted-foreground">− {prev.value}</div>}
                <div className="px-2 py-1.5">{prev && prev.value !== v.value && "+ "}<RefText value={v.value} at={s} /></div>
              </div>
            )}
          </li>
        )
      })}
      <Confirm open={!!ask} title={`Redact v${ask?.v} of ${s.key}?`} action="Redact value" onClose={() => setAsk(null)} onYes={() => ask && redact(ask)}>
        <p>The value is erased permanently and this version can no longer be restored. The entry stays in the history.</p>
        {ask && sameValue(s, ask).length > 0 && (
          <p className="mt-2 font-medium text-destructive">
            {sameValue(s, ask).map((v) => `v${v.v}`).join(", ")} {sameValue(s, ask).length === 1 ? "has" : "have"} the same value and will still show it.
            {sameValue(s, ask).includes(cur(s)) && " That includes the current version, so change the Secret's value first."}
          </p>
        )}
      </Confirm>
    </ol>
  )
}

function Confirm({ open, title, action, children, onYes, onClose }: { open: boolean; title: string; action: string; children: React.ReactNode; onYes: () => void; onClose: () => void }) {
  return (
    <AlertDialog open={open} onOpenChange={(o) => !o && onClose()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription render={<div />}>{children}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={() => { onYes(); onClose() }}>{action}</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

function FolderForm({ at, rename, close }: { at: Loc; rename: boolean; close: () => void }) {
  const [name, setName] = React.useState(rename ? baseName(at.path) : "")
  const parent = rename ? at.path.slice(0, at.path.lastIndexOf("/")) || "/" : at.path
  const clash = childFolders({ env: at.env, path: parent }).some((f) => baseName(f.path).toLowerCase() === name.toLowerCase() && !(rename && f.path === at.path))
  const err = name && !/^[A-Za-z0-9_-]+$/.test(name) ? "Use letters, numbers, _ and - only." : clash ? "A Folder with this name already exists." : null
  return (
    <form className="flex flex-col gap-4" onSubmit={(e) => {
      e.preventDefault()
      if (!name || err) return
      if (rename) {
        const from = at.path, here = new URLSearchParams(window.location.search).get("path") ?? "/"
        const to = renameFolder(at, name)
        if (here === from || here.startsWith(from + "/")) go({ path: to + here.slice(from.length) })
      } else createFolder(at, name)
      close()
    }}>
      <DialogHeader>
        <DialogTitle>{rename ? `Rename ${at.path}` : "New Folder"}</DialogTitle>
        <DialogDescription>{rename ? "Secret References that use this path are not rewritten. Secret Imports keep working." : `In ${at.env}:${at.path}`}</DialogDescription>
      </DialogHeader>
      <FieldGroup>
        <Field data-invalid={!!err}>
          <FieldLabel htmlFor="fname">Name</FieldLabel>
          <Input id="fname" className="font-mono" autoFocus value={name} aria-invalid={!!err} onChange={(e) => setName(e.target.value)} />
          {err && <FieldError>{err}</FieldError>}
        </Field>
      </FieldGroup>
      <DialogFooter><Button type="submit">{rename ? "Rename" : "Create Folder"}</Button></DialogFooter>
    </form>
  )
}

function ImportsForm({ at }: { at: Loc }) {
  const st = useStore()
  const list = importsOf(at)
  const [src, setSrc] = React.useState<string | null>(null)
  const items = st.folders
    .filter((f) => !(f.env === at.env && f.path === at.path) && !list.some((i) => !i.project && i.srcEnv === f.env && i.srcPath === f.path))
    .map((f) => ({ value: `${f.env}:${f.path}`, label: `${f.env}:${f.path}` }))
  return (
    <>
      <DialogHeader>
        <DialogTitle>Secret Imports for {at.env}:{at.path}</DialogTitle>
        <DialogDescription>When the same key appears more than once, this Folder's own Secret wins, then the highest import in this list.</DialogDescription>
      </DialogHeader>
      <ol className="flex flex-col rounded-lg border">
        {list.length === 0 && <li className="p-3 text-sm text-muted-foreground">This Folder has no Secret Imports.</li>}
        {list.map((i, n) => (
          <li key={i.id} className="flex items-center gap-2 border-b px-2 py-1.5 last:border-0">
            <span className="w-5 text-center text-xs text-muted-foreground">{n + 1}</span>
            <span className="flex-1 truncate font-mono text-sm">{importLabel(i)}</span>
            {i.denied && <Badge variant="outline"><LockIcon data-icon="inline-start" />No access</Badge>}
            <Act label="Move up" disabled={n === 0} onClick={() => moveImport(i, -1)}><ArrowUpIcon /></Act>
            <Act label="Move down" disabled={n === list.length - 1} onClick={() => moveImport(i, 1)}><ArrowDownIcon /></Act>
            <Act label="Remove import" onClick={() => removeImport(i)}><Trash2Icon /></Act>
          </li>
        ))}
      </ol>
      <div className="flex gap-2">
        <Select items={[{ value: null, label: "Choose a source Folder" }, ...items]} value={src} onValueChange={setSrc}>
          <SelectTrigger className="flex-1 font-mono"><SelectValue /></SelectTrigger>
          <SelectContent><SelectGroup>{items.map((i) => <SelectItem key={i.value} value={i.value}>{i.label}</SelectItem>)}</SelectGroup></SelectContent>
        </Select>
        <Button disabled={!src} onClick={() => { const [e, p] = src!.split(":"); addImport(at, e, p); setSrc(null) }}>Add import</Button>
      </div>
    </>
  )
}

const SAMPLE = `# Used by the checkout service
export CHECKOUT_TIMEOUT=45   # seconds
LOG_LEVEL="trace"
APP_ENV=dev
PRIVATE_NOTE="line one
line two"
GREETING='literal \${NOT_A_REF}'
`
function EnvImport({ at, close }: { at: Loc; close: () => void }) {
  const [text, setText] = React.useState("")
  const [mode, setMode] = React.useState<Mode>("skip")
  const parsed = React.useMemo(() => parseEnv(text), [text])
  const rows = rowsOf(at).filter((r) => !r.from)
  const plan = parsed.map((p) => {
    const hit = rows.find((r) => r.key === p.key)
    const same = hit && cur(hit.secret).value === p.value
    return { ...p, act: p.error ?? (!hit ? "New" : same ? "Unchanged" : mode === "skip" ? "Skipped" : "Update") }
  })
  const errors = plan.filter((p) => p.error).length
  const writes = plan.filter((p) => p.act === "New" || p.act === "Update").length
  return (
    <>
      <DialogHeader>
        <DialogTitle>Import .env into {at.env}:{at.path}</DialogTitle>
        <DialogDescription>Paste or drop a file. Nothing is saved until you confirm, and either every change is saved or none.</DialogDescription>
      </DialogHeader>
      <div className="grid min-h-0 gap-4 md:grid-cols-2">
        <div className="flex flex-col gap-2">
          <Textarea aria-label=".env contents" className="h-64 resize-none font-mono text-xs" spellCheck={false} placeholder="KEY=value" value={text} onChange={(e) => setText(e.target.value)}
            onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); void e.dataTransfer.files[0]?.text().then(setText) }} />
          <div className="flex gap-2">
            <Button variant="outline" size="sm" render={<label />} nativeButton={false}>
              Choose file<input type="file" className="sr-only" onChange={(e) => void e.target.files?.[0]?.text().then(setText)} />
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setText(SAMPLE)}>Use a sample</Button>
          </div>
        </div>
        <div className="flex min-h-0 flex-col gap-2">
          <div className="h-64 overflow-auto rounded-lg border">
            {plan.length === 0 && <p className="p-3 text-sm text-muted-foreground">Changes appear here.</p>}
            {plan.map((p) => (
              <div key={p.line} className="flex items-center gap-2 border-b px-2.5 py-1.5 text-xs last:border-0">
                <span className="w-5 text-right text-muted-foreground">{p.line}</span>
                <span className="min-w-0 flex-1 truncate font-mono">{p.key}</span>
                {p.error ? <span className="text-destructive">{p.error}</span>
                  : <Badge variant={p.act === "New" || p.act === "Update" ? "secondary" : "outline"}>{p.act}</Badge>}
              </div>
            ))}
          </div>
          <div className="text-sm text-muted-foreground">{errors ? `Fix ${errors} ${errors === 1 ? "line" : "lines"} to continue.` : plan.length ? `${writes} of ${plan.length} will be saved.` : ""}</div>
        </div>
      </div>
      <Field>
        <FieldLabel>When a key already exists</FieldLabel>
        <ToggleGroup variant="outline" spacing={0} value={[mode]} onValueChange={(v) => v[0] && setMode(v[0] as Mode)}>
          <ToggleGroupItem value="skip">Skip</ToggleGroupItem>
          <ToggleGroupItem value="merge">Merge</ToggleGroupItem>
          <ToggleGroupItem value="overwrite">Overwrite</ToggleGroupItem>
        </ToggleGroup>
        <FieldDescription>
          {{ skip: "Existing Secrets are left alone.", merge: "Values are updated. Comments change only when the file has one. Tags are kept.", overwrite: "Values and comments are replaced, and missing comments are cleared. Tags are kept." }[mode]}
        </FieldDescription>
      </Field>
      <DialogFooter>
        <Button disabled={!writes || !!errors} onClick={() => { applyImport(at, plan.filter((p) => p.act === "New" || p.act === "Update"), mode); toast.add({ type: "success", title: `Imported ${writes} ${writes === 1 ? "Secret" : "Secrets"}` }); close() }}>
          Import {writes || ""} {writes === 1 ? "Secret" : "Secrets"}
        </Button>
      </DialogFooter>
    </>
  )
}

function EnvExport({ at }: { at: Loc }) {
  const [fmt, setFmt] = React.useState("env")
  const [res, setRes] = React.useState(true)
  const [imp, setImp] = React.useState(true)
  const [own, setOwn] = React.useState(false)
  const [show, setShow] = React.useState(false)
  const all = rowsOf(at).filter((r) => imp || !r.from)
  const rows = all.filter((r) => allowed(r.secret, "read_value") === true)
  const blocked = res ? rows.filter((r) => deniedRefs(own && r.secret.override !== undefined ? r.secret.override : cur(r.secret).value, r.secret).length) : []
  const val = (s: Secret) => { const v = own && s.override !== undefined ? s.override : cur(s).value; return res ? resolve(v, s) : v }
  const esc = (v: string) => v.replaceAll("\\", "\\\\").replaceAll('"', '\\"').replaceAll("\n", "\\n").replaceAll("\r", "\\r")
  const render = (mask: boolean) => {
    const v = (s: Secret) => (mask ? "••••••" : val(s))
    return fmt === "json" ? JSON.stringify(Object.fromEntries(rows.map((r) => [r.key, v(r.secret)])), null, 2)
      : rows.map((r) => (cur(r.secret).comment ? `# ${cur(r.secret).comment}\n` : "") + `${r.key}="${esc(v(r.secret))}"`).join("\n")
  }
  const opt = (id: string, label: string, v: boolean, set: (b: boolean) => void) => (
    <Field orientation="horizontal"><Switch id={id} checked={v} onCheckedChange={set} /><FieldLabel htmlFor={id}>{label}</FieldLabel></Field>
  )
  return (
    <>
      <DialogHeader>
        <DialogTitle>Export {at.env}:{at.path}</DialogTitle>
        <DialogDescription>{rows.length} Secrets from this Folder. Subfolders are not included.</DialogDescription>
      </DialogHeader>
      <div className="grid gap-4 md:grid-cols-[14rem_minmax(0,1fr)]">
        <FieldGroup className="gap-3">
          <ToggleGroup variant="outline" spacing={0} value={[fmt]} onValueChange={(v) => v[0] && setFmt(v[0])}>
            <ToggleGroupItem value="env">.env</ToggleGroupItem><ToggleGroupItem value="json">JSON</ToggleGroupItem>
          </ToggleGroup>
          {opt("x1", "Resolve references", res, setRes)}
          {opt("x2", "Include Secret Imports", imp, setImp)}
          {opt("x3", "Use my Personal Overrides", own, setOwn)}
          {opt("x4", "Show values in preview", show, setShow)}
        </FieldGroup>
        <pre className="h-64 overflow-auto rounded-lg border bg-muted/40 p-2.5 text-xs">{render(!show)}</pre>
      </div>
      {rows.length < all.length && (
        <Alert><LockIcon /><AlertTitle>{all.length - rows.length} left out</AlertTitle><AlertDescription>You can't read the value of {all.filter((r) => !rows.includes(r)).map((r) => r.key).join(", ")}.</AlertDescription></Alert>
      )}
      {blocked.length > 0 && (
        <Alert variant="destructive"><LockIcon /><AlertTitle>Can't export resolved values</AlertTitle><AlertDescription>{blocked.map((r) => r.key).join(", ")} uses a Secret you can't read. Turn off "Resolve references" to export the raw text.</AlertDescription></Alert>
      )}
      <DialogFooter>
        <Button variant="outline" disabled={blocked.length > 0} onClick={() => void navigator.clipboard.writeText(render(false)).then(() => toast.add({ type: "success", title: "Copied export" }))}>Copy</Button>
        <Button disabled={blocked.length > 0} onClick={() => {
          const a = document.createElement("a")
          a.href = URL.createObjectURL(new Blob([render(false)]))
          a.download = fmt === "json" ? "secrets.json" : `${at.env}.env`
          a.click()
          URL.revokeObjectURL(a.href)
        }}>Download file</Button>
      </DialogFooter>
    </>
  )
}

function Deleted({ at }: { at: Loc }) {
  const st = useStore()
  const list = st.secrets.filter((s) => s.deleted && s.env === at.env && s.path === at.path)
  return (
    <>
      <DialogHeader>
        <DialogTitle>Deleted Secrets in {at.env}:{at.path}</DialogTitle>
        <DialogDescription>Restoring brings back the last value and its history. Personal Overrides are not recovered.</DialogDescription>
      </DialogHeader>
      <ul className="flex flex-col rounded-lg border">
        {!list.length && <li className="p-3 text-sm text-muted-foreground">No deleted Secrets in this Folder.</li>}
        {list.map((s) => (
          <li key={s.id} className="flex items-center gap-2 border-b px-3 py-1.5 last:border-0">
            <span className="flex-1 truncate font-mono text-sm">{s.key}</span>
            <TagList tags={cur(s).tags} />
            <span className="text-xs text-muted-foreground">{s.versions.length} versions</span>
            <Button size="sm" variant="outline" onClick={() => undelete(s) || toast.add({ type: "error", title: `${s.key} already exists`, description: "Rename or delete the live Secret first." })}>Restore</Button>
          </li>
        ))}
      </ul>
    </>
  )
}

export function Dialogs({ req, close }: { req: DialogReq | null; close: () => void }) {
  const folder = req && "at" in req ? folderContents(req.at) : null
  const refs = req?.kind === "delete" ? referencedBy(req.secret) : []
  const modal = req && ["folder-new", "folder-rename", "imports", "env-import", "env-export", "deleted"].includes(req.kind)
  const wide = req?.kind.startsWith("env-")
  return (
    <>
      <Sheet open={req?.kind === "history"} onOpenChange={(o) => !o && close()}>
        <SheetContent className="data-[side=right]:sm:max-w-lg">
          {req?.kind === "history" && (
            <>
              <SheetHeader>
                <SheetTitle className="font-mono">{req.secret.key}</SheetTitle>
                <SheetDescription>Version history in {req.secret.env}:{req.secret.path}. Restoring adds a new version.</SheetDescription>
              </SheetHeader>
              <div className="min-h-0 overflow-auto px-4 pb-4"><HistoryList s={req.secret} /></div>
            </>
          )}
        </SheetContent>
      </Sheet>
      <Dialog open={!!modal} onOpenChange={(o) => !o && close()}>
        <DialogContent className={wide ? "sm:max-w-3xl" : "sm:max-w-lg"}>
          {req?.kind === "folder-new" && <FolderForm at={req.at} rename={false} close={close} />}
          {req?.kind === "folder-rename" && <FolderForm at={req.at} rename close={close} />}
          {req?.kind === "imports" && <ImportsForm at={req.at} />}
          {req?.kind === "env-import" && <EnvImport at={req.at} close={close} />}
          {req?.kind === "env-export" && <EnvExport at={req.at} />}
          {req?.kind === "deleted" && <Deleted at={req.at} />}
        </DialogContent>
      </Dialog>
      {req?.kind === "delete" && (
        <Confirm open title={`Delete ${req.secret.key}?`} action="Delete Secret" onClose={close} onYes={() => { deleteSecret(req.secret); go({ secret: null }) }}>
          <p>You can restore it later from Deleted Secrets. Personal Overrides on it are removed for everyone.</p>
          {refs.length > 0 && (
            <div className="mt-3 rounded-lg border p-2.5 text-left">
              <p className="font-medium text-foreground">Referenced by {refs.length} {refs.length === 1 ? "Secret" : "Secrets"}</p>
              <ul className="mt-1 font-mono text-xs">{refs.map((r) => <li key={r.id}>{r.env}:{r.path}:{r.key}</li>)}</ul>
              <p className="mt-1.5 text-xs">Their references will stay as plain text.</p>
            </div>
          )}
        </Confirm>
      )}
      {req?.kind === "folder-delete" && folder && (
        <Confirm open title={`Delete ${req.at.env}:${req.at.path}?`} action="Delete Folder" onClose={close} onYes={() => { deleteFolder(req.at); go({ path: req.at.path.slice(0, req.at.path.lastIndexOf("/")) || "/" }) }}>
          This permanently deletes {folder.secrets} Secrets with their history and {folder.folders} subfolders
          {folder.importedBy > 0 && `, and removes ${folder.importedBy} Secret Imports that use it`}. It can't be undone.
        </Confirm>
      )}
    </>
  )
}
