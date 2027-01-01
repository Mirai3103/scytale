// PROTOTYPE variant B, "Explorer": Environment + Folder tree | keys grouped by source | persistent inspector.
import * as React from "react"
import { ChevronDownIcon, DownloadIcon, FolderIcon, FolderPlusIcon, LinkIcon, LockIcon, PencilIcon, PlusIcon, SearchIcon, Trash2Icon, UploadIcon, UserIcon } from "lucide-react"
import { cn } from "cn"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group"
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable"
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { ENVS, allowed, baseName, childFolders, cur, folderAllowed, folderContents, go, hasRefs, importLabel, importsOf, referencedBy, rowsOf, segments, srcEnvKey, useStore, type Loc, type Secret } from "./store"
import { HistoryList } from "./dialogs"
import { Act, SecretEditor, SecretMenu, TagList, ValueView, useDialog } from "./parts"

function Tree({ at, sel, depth = 0 }: { at: Loc; sel: string; depth?: number }) {
  const open = useDialog()
  const kids = childFolders(at)
  const on = at.path === sel
  return (
    <li>
      <div className={cn("group flex h-7 items-center rounded-md pr-1 hover:bg-muted", on && "bg-muted font-medium")} style={{ paddingLeft: 6 + depth * 14 }}>
        <button className="flex min-w-0 flex-1 items-center gap-1.5 text-left font-mono text-[13px]" aria-current={on ? "true" : undefined} onClick={() => go({ path: at.path })}>
          {kids.length ? <ChevronDownIcon className="size-3 text-muted-foreground" /> : <span className="size-3" />}
          <FolderIcon className="size-3.5 text-muted-foreground" />
          <span className="truncate">{at.path === "/" ? "/" : baseName(at.path)}</span>
        </button>
        <span className="text-xs font-normal text-muted-foreground group-focus-within:hidden group-hover:hidden">{rowsOf(at).filter((r) => !r.from).length}</span>
        <span className="hidden group-focus-within:flex group-hover:flex">
          <Act size="icon-xs" label="New Folder" onClick={() => open({ kind: "folder-new", at })}><FolderPlusIcon /></Act>
          {at.path !== "/" && <>
            <Act size="icon-xs" label="Rename" reason={folderAllowed(at)} onClick={() => open({ kind: "folder-rename", at })}><PencilIcon /></Act>
            <Act size="icon-xs" label="Delete" reason={folderAllowed(at)} onClick={() => open({ kind: "folder-delete", at })}><Trash2Icon /></Act>
          </>}
        </span>
      </div>
      {kids.length > 0 && <ul>{kids.map((k) => <Tree key={k.path} at={k} sel={sel} depth={depth + 1} />)}</ul>}
    </li>
  )
}

function Inspector({ s, at }: { s: Secret; at: Loc }) {
  const [edit, setEdit] = React.useState(false)
  const local = s.env === at.env && s.path === at.path
  const c = cur(s), upd = allowed(s, "update")
  const uses = segments(c.value, s).filter((g) => g.t === "ref"), used = referencedBy(s)
  const list = (items: string[], none: string) => items.length
    ? <ul className="flex flex-col gap-1 font-mono text-xs break-all">{items.map((i) => <li key={i}>{i}</li>)}</ul>
    : <p className="text-sm text-muted-foreground">{none}</p>
  return (
    <div className="flex h-full flex-col">
      <div className="flex items-start gap-2 border-b p-3">
        <div className="min-w-0 flex-1">
          <h2 className="font-mono text-sm font-medium break-all">{s.key}</h2>
          <p className="text-xs text-muted-foreground">v{c.v} by {c.by}, {c.at}</p>
        </div>
        {local ? !edit && <Button size="sm" variant="outline" onClick={() => setEdit(true)}>{upd === true ? "Edit" : "Edit your override"}</Button>
          : !s.env.startsWith("@") && <Button size="sm" variant="outline" onClick={() => go({ env: s.env, path: s.path, secret: s.id })}>Go to source</Button>}
        <SecretMenu s={s} />
      </div>
      <div className="min-h-0 flex-1 overflow-auto p-3">
        {edit ? <SecretEditor s={s} at={at} stacked onDone={() => setEdit(false)} /> : (
          <Tabs defaultValue="value">
            <TabsList><TabsTrigger value="value" className="px-3">Value</TabsTrigger><TabsTrigger value="history" className="px-3">History</TabsTrigger><TabsTrigger value="refs" className="px-3">References</TabsTrigger></TabsList>
            <TabsContent value="value" className="flex flex-col gap-4 pt-2">
              <div className="rounded-lg border p-2"><ValueView s={s} wrap /></div>
              {c.comment && <div><h3 className="text-xs text-muted-foreground">Comment</h3><p>{c.comment}</p></div>}
              {c.tags.length > 0 && <div className="flex flex-col gap-1"><h3 className="text-xs text-muted-foreground">Tags</h3><TagList tags={c.tags} max={9} /></div>}
              <div><h3 className="text-xs text-muted-foreground">Location</h3><p className="font-mono text-xs">{s.env}:{s.path}</p></div>
            </TabsContent>
            <TabsContent value="history"><HistoryList s={s} /></TabsContent>
            <TabsContent value="refs" className="flex flex-col gap-4 pt-2">
              <div className="flex flex-col gap-1"><h3 className="text-xs text-muted-foreground">This value uses</h3>{list(uses.map((u) => (u.t === "ref" ? `${u.target}${u.status === "ok" ? "" : ` (${u.status})`}` : "")), "No Secret References.")}</div>
              <div className="flex flex-col gap-1"><h3 className="text-xs text-muted-foreground">Referenced by</h3>{list(used.map((u) => `${u.env}:${u.path}:${u.key}`), "No other Secret uses this one.")}</div>
            </TabsContent>
          </Tabs>
        )}
      </div>
    </div>
  )
}

export function VariantB({ env, path, secret }: Loc & { secret: string | null }) {
  const st = useStore()
  const open = useDialog()
  const at = { env, path }
  const [q, setQ] = React.useState("")
  const [adding, setAdding] = React.useState(false)
  const rows = rowsOf(at).filter((r) => r.key.toLowerCase().includes(q.toLowerCase()))
  const sel = st.secrets.find((s) => s.id === secret && !s.deleted)
  const groups = [
    { id: "local", label: "In this Folder", rows: rows.filter((r) => !r.from).map((r) => ({ s: r.secret, lost: false })), denied: false },
    ...importsOf(at).map((i, n) => ({
      id: i.id, label: `${n + 1}. ${importLabel(i)}`, denied: !!i.denied,
      rows: i.denied ? [] : st.secrets.filter((s) => !s.deleted && s.env === srcEnvKey(i) && s.path === i.srcPath && s.key.toLowerCase().includes(q.toLowerCase())).sort((a, b) => a.key.localeCompare(b.key))
        .map((s) => ({ s, lost: rows.some((r) => r.key === s.key && r.secret !== s) })),
    })),
  ]
  const onKeys = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return
    const b = [...e.currentTarget.querySelectorAll<HTMLButtonElement>("button[data-key]")]
    const i = b.indexOf(document.activeElement as HTMLButtonElement)
    e.preventDefault()
    b[Math.max(0, Math.min(b.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)))]?.focus()
  }
  return (
    <ResizablePanelGroup orientation="horizontal" className="min-h-0 flex-1">
      <ResizablePanel defaultSize="20%" minSize="160px">
        <div className="flex h-full flex-col gap-2 overflow-auto p-2">
          <Select items={ENVS.map((e) => ({ value: e.slug, label: e.name }))} value={env} onValueChange={(v) => v && go({ env: v })}>
            <SelectTrigger className="w-full" aria-label="Environment"><SelectValue /></SelectTrigger>
            <SelectContent><SelectGroup>{ENVS.map((e) => <SelectItem key={e.slug} value={e.slug}>{e.name}</SelectItem>)}</SelectGroup></SelectContent>
          </Select>
          <ul><Tree at={{ env, path: "/" }} sel={path} /></ul>
        </div>
      </ResizablePanel>
      <ResizableHandle />
      <ResizablePanel defaultSize="40%" minSize="280px">
        <div className="flex h-full flex-col">
          <div className="flex items-center gap-1 border-b p-2">
            <InputGroup className="flex-1"><InputGroupAddon><SearchIcon /></InputGroupAddon><InputGroupInput placeholder={`Filter ${path}`} value={q} onChange={(e) => setQ(e.target.value)} /></InputGroup>
            <Act size="icon" label="Import .env" onClick={() => open({ kind: "env-import", at })}><UploadIcon /></Act>
            <Act size="icon" label="Export" onClick={() => open({ kind: "env-export", at })}><DownloadIcon /></Act>
            <Act size="icon" label="Deleted Secrets" onClick={() => open({ kind: "deleted", at })}><Trash2Icon /></Act>
            <Act size="icon" variant="default" label="Add Secret" onClick={() => go({ secret: null }) && setAdding(true)}><PlusIcon /></Act>
          </div>
          <div className="min-h-0 flex-1 overflow-auto pb-16" onKeyDown={onKeys}>
            {groups.map((g) => (
              <section key={g.id}>
                <h3 className="sticky top-0 z-10 flex h-7 items-center gap-1.5 border-b bg-background px-3 text-xs text-muted-foreground">
                  {g.id !== "local" && <LinkIcon className="size-3" />}<span className={cn("flex-1 truncate", g.id !== "local" && "font-mono")}>{g.label}</span>
                  {g.denied ? <><LockIcon className="size-3" />No access</> : g.rows.length}
                </h3>
                {g.rows.map(({ s, lost }) => (
                  <button key={s.id} data-key aria-current={s.id === secret ? "true" : undefined}
                    className={cn("flex h-8 w-full items-center gap-2 border-b px-3 text-left outline-none hover:bg-muted/50 focus-visible:bg-muted", s.id === secret && "bg-muted")}
                    onClick={() => go({ secret: s.id }) && setAdding(false)}>
                    <span className={cn("min-w-0 flex-1 truncate font-mono text-[13px]", lost && "text-muted-foreground line-through")}>{s.key}</span>
                    {lost && <span className="text-xs text-muted-foreground">Not used</span>}
                    {hasRefs(cur(s).value) && <Badge variant="outline" className="font-mono">{"${}"}</Badge>}
                    {s.override !== undefined && <Badge variant="secondary"><UserIcon data-icon="inline-start" />Override</Badge>}
                  </button>
                ))}
                {g.id === "local" && !g.rows.length && <p className="px-3 py-4 text-sm text-muted-foreground">{q ? "No matches." : "No Secrets here yet."}</p>}
              </section>
            ))}
            <Button variant="ghost" size="sm" className="m-2" onClick={() => open({ kind: "imports", at })}><LinkIcon data-icon="inline-start" />Manage Secret Imports</Button>
          </div>
        </div>
      </ResizablePanel>
      <ResizableHandle />
      <ResizablePanel defaultSize="40%" minSize="300px">
        {adding ? <div className="p-3"><h2 className="mb-3 text-sm font-medium">New Secret in {env}:{path}</h2><SecretEditor at={at} stacked onDone={() => setAdding(false)} /></div>
          : sel ? <Inspector key={sel.id} s={sel} at={at} />
          : <Empty className="h-full"><EmptyHeader><EmptyTitle>No Secret selected</EmptyTitle><EmptyDescription>{folderContents(at).secrets} Secrets in this Folder and below. Use ↑ and ↓ to move through the list.</EmptyDescription></EmptyHeader></Empty>}
      </ResizablePanel>
    </ResizablePanelGroup>
  )
}
