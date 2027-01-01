// PROTOTYPE variant C, "Compare": one row per key, one column per Environment. Gaps are the point.
// A cell opens that Environment's Secret in a docked panel under the grid.
import * as React from "react"
import { BracesIcon, DownloadIcon, FolderIcon, FolderPlusIcon, LinkIcon, LockIcon, MoreHorizontalIcon, PlusIcon, SearchIcon, UploadIcon, UserIcon, XIcon } from "lucide-react"
import { cn } from "cn"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Field, FieldLabel } from "@/components/ui/field"
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group"
import { Switch } from "@/components/ui/switch"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { ENVS, allowed, baseName, childFolders, cur, folderAllowed, go, hasRefs, importLabel, importsOf, rowsOf, useStore, type Loc, type Row } from "./store"
import { HistoryList } from "./dialogs"
import { Act, PathCrumbs, SecretEditor, SecretMenu, TagList, ValueView, useDialog } from "./parts"

export function VariantC({ env, path, secret }: Loc & { secret: string | null }) {
  const st = useStore()
  const open = useDialog()
  const [q, setQ] = React.useState("")
  const [gaps, setGaps] = React.useState(false)
  const [all, setAll] = React.useState<string | null>(null)
  const [adding, setAdding] = React.useState<{ env: string; key: string } | null>(null)
  const cols = ENVS.map((e) => ({ ...e, hidden: importsOf({ env: e.slug, path }).some((i) => i.denied), rows: new Map(rowsOf({ env: e.slug, path }).map((r) => [r.key, r] as [string, Row])), exists: st.folders.some((f) => f.env === e.slug && f.path === path) }))
  const keys = [...new Set(cols.flatMap((c) => [...c.rows.keys()]))].sort((a, b) => a.localeCompare(b))
    .filter((k) => k.toLowerCase().includes(q.toLowerCase()) && (!gaps || cols.some((c) => !c.rows.has(k))))
  const folders = [...new Set(ENVS.flatMap((e) => childFolders({ env: e.slug, path }).map((f) => f.path)))].sort()
  const sel = st.secrets.find((s) => s.id === secret && !s.deleted)
  const selLocal = sel && sel.path === path && !sel.env.startsWith("@")
  const docked = adding || sel
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-3 border-b p-3">
        <PathCrumbs env={env} path={path} />
        <div className="flex flex-1 flex-wrap gap-1">
          {folders.map((f) => <Button key={f} variant="outline" size="sm" className="font-mono" onClick={() => go({ path: f })}><FolderIcon data-icon="inline-start" />{baseName(f)}</Button>)}
        </div>
        <Field orientation="horizontal" className="w-auto"><Switch id="gaps" checked={gaps} onCheckedChange={setGaps} /><FieldLabel htmlFor="gaps">Only missing</FieldLabel></Field>
        <InputGroup className="w-56"><InputGroupAddon><SearchIcon /></InputGroupAddon><InputGroupInput placeholder="Filter keys" value={q} onChange={(e) => setQ(e.target.value)} /></InputGroup>
      </div>
      <div className="min-h-0 flex-1 overflow-auto">
        <table className="w-full min-w-[820px] max-sm:min-w-[640px] table-fixed border-separate border-spacing-0 text-sm">
          <thead>
            <tr>
              <th className="sticky top-0 left-0 z-20 w-60 border-r max-sm:w-40 border-b bg-background px-3 text-left font-medium">Key</th>
              {cols.map((c) => {
                const at = { env: c.slug, path }
                return (
                  <th key={c.slug} className="sticky top-0 z-10 border-r border-b bg-background px-2 py-1 text-left font-medium last:border-r-0">
                    <div className="flex items-center gap-1">
                      <span className="flex-1 truncate">{c.name} <span className="font-normal text-muted-foreground">{c.rows.size}</span></span>
                      <Act label={`Add Secret to ${c.slug}`} reason={c.exists || "This Folder doesn't exist here."} onClick={() => go({ secret: null }) && setAdding({ env: c.slug, key: "" })}><PlusIcon /></Act>
                      <DropdownMenu>
                        <DropdownMenuTrigger render={<Button variant="ghost" size="icon-sm" aria-label={`${c.name} actions`} />}><MoreHorizontalIcon /></DropdownMenuTrigger>
                        <DropdownMenuContent align="end" className="w-52"><DropdownMenuGroup>
                          <DropdownMenuItem onClick={() => setAll(all === c.slug ? null : c.slug)}>{all === c.slug ? "Hide all" : "Reveal all"}</DropdownMenuItem>
                          <DropdownMenuItem onClick={() => open({ kind: "imports", at })}><LinkIcon />Secret Imports</DropdownMenuItem>
                          <DropdownMenuItem onClick={() => open({ kind: "env-import", at })}><UploadIcon />Import .env</DropdownMenuItem>
                          <DropdownMenuItem onClick={() => open({ kind: "env-export", at })}><DownloadIcon />Export</DropdownMenuItem>
                          <DropdownMenuItem onClick={() => open({ kind: "folder-new", at })}><FolderPlusIcon />New Folder</DropdownMenuItem>
                          <DropdownMenuItem disabled={path === "/" || folderAllowed(at) !== true} onClick={() => open({ kind: "folder-rename", at })}>Rename this Folder</DropdownMenuItem>
                          <DropdownMenuItem onClick={() => open({ kind: "deleted", at })}>Deleted Secrets</DropdownMenuItem>
                          <DropdownMenuItem variant="destructive" disabled={path === "/" || folderAllowed(at) !== true} onClick={() => open({ kind: "folder-delete", at })}>Delete this Folder</DropdownMenuItem>
                        </DropdownMenuGroup></DropdownMenuContent>
                      </DropdownMenu>
                    </div>
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => (
              <tr key={k} className="group">
                <th scope="row" className="sticky left-0 z-10 truncate border-r border-b bg-background px-3 text-left font-mono text-[13px] font-normal group-hover:bg-muted" title={k}>{k}</th>
                {cols.map((c) => {
                  const r = c.rows.get(k)
                  if (!r) return (
                    <td key={c.slug} className="h-8 border-r border-b bg-muted/40 p-0 last:border-r-0">
                      <button disabled={!c.exists} className="flex size-full items-center gap-1 px-2 text-xs text-muted-foreground hover:bg-muted hover:text-foreground disabled:pointer-events-none" onClick={() => go({ secret: null }) && setAdding({ env: c.slug, key: k })}>
                        {c.exists ? <><PlusIcon className="size-3" />{c.hidden ? "Missing or hidden from you" : "Missing"}</> : "No Folder"}
                      </button>
                    </td>
                  )
                  const s = r.secret, on = s.id === secret && !adding
                  return (
                    <td key={c.slug} className={cn("h-8 border-r border-b p-0 last:border-r-0", on && "bg-muted ring-2 ring-ring ring-inset")}>
                      <div className="flex items-center">
                        <button className="flex h-8 min-w-0 flex-1 items-center gap-1.5 px-2 text-left hover:bg-muted/60" aria-label={`Open ${k} in ${c.name}`} onClick={() => go({ secret: s.id }) && setAdding(null)}>
                          {allowed(s, "read_value") !== true ? <LockIcon className="size-3 text-muted-foreground" /> : all === c.slug ? <span className="truncate font-mono text-xs">{cur(s).value}</span> : <span className="tracking-widest text-muted-foreground">••••••</span>}
                          <span className="ml-auto flex shrink-0 items-center gap-1 text-muted-foreground">
                            {hasRefs(cur(s).value) && <BracesIcon className="size-3" aria-label="Uses references" />}
                            {s.override !== undefined && <UserIcon className="size-3" aria-label="Has your override" />}
                            {r.from && <LinkIcon className="size-3" aria-label={`From ${importLabel(r.from)}`} />}
                          </span>
                        </button>
                      </div>
                    </td>
                  )
                })}
              </tr>
            ))}
          </tbody>
        </table>
        {!keys.length && <p className="p-6 text-center text-sm text-muted-foreground">{gaps ? "No key is missing from any Environment." : "No Secrets match."}</p>}
      </div>
      {docked && (
        <section className="h-[46%] shrink-0 overflow-auto border-t-2 p-4 pb-16" aria-label="Secret details">
          <div className="mb-3 flex items-center gap-2">
            <h2 className="font-mono text-sm font-medium">{adding ? adding.key || "New Secret" : sel!.key}</h2>
            <span className="text-sm text-muted-foreground">{adding ? `${adding.env}:${path}` : `${sel!.env}:${sel!.path}`}</span>
            {!adding && <TagList tags={cur(sel!).tags} max={4} />}
            <span className="flex-1" />
            {!adding && <SecretMenu s={sel!} />}
            <Act label="Close" onClick={() => go({ secret: null }) && setAdding(null)}><XIcon /></Act>
          </div>
          {adding ? <SecretEditor key={adding.env + adding.key} at={{ env: adding.env, path }} initialKey={adding.key} onDone={() => setAdding(null)} /> : (
            <Tabs defaultValue="edit" key={sel!.id}>
              <TabsList><TabsTrigger value="edit" className="px-3">Secret</TabsTrigger><TabsTrigger value="history" className="px-3">History</TabsTrigger></TabsList>
              <TabsContent value="edit" className="pt-2">
                {selLocal ? <SecretEditor key={cur(sel!).v} s={sel!} at={{ env: sel!.env, path }} onDone={() => go({ secret: null })} /> : (
                  <div className="flex max-w-xl flex-col gap-3">
                    <ValueView s={sel!} wrap />
                    <p className="text-sm text-muted-foreground">Imported. Change it at its source.</p>
                    {!sel!.env.startsWith("@") && <Button variant="outline" size="sm" className="w-fit" onClick={() => go({ path: sel!.path, env: sel!.env, secret: sel!.id })}>Go to source</Button>}
                  </div>
                )}
              </TabsContent>
              <TabsContent value="history" className="max-w-2xl"><HistoryList s={sel!} /></TabsContent>
            </Tabs>
          )}
        </section>
      )}
    </div>
  )
}
