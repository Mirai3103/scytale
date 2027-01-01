// PROTOTYPE variant A, "One table": Environment tabs, Folders and Secrets in a single dense table,
// imports merged into the same list, editing expands the row in place.
import * as React from "react"
import { ChevronRightIcon, DownloadIcon, EyeIcon, EyeOffIcon, FolderIcon, FolderPlusIcon, LinkIcon, MessageSquareIcon, MoreHorizontalIcon, PencilIcon, PlusIcon, SearchIcon, UploadIcon } from "lucide-react"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { ENVS, allowed, baseName, childFolders, cur, folderAllowed, folderContents, go, importLabel, importsOf, rowsOf, useStore, type Loc } from "./store"
import { Act, ImportBadge, PathCrumbs, SecretEditor, SecretMenu, TagList, ValueView, useDialog } from "./parts"

export function VariantA({ env, path, secret }: Loc & { secret: string | null }) {
  useStore()
  const open = useDialog()
  const at = { env, path }
  const [q, setQ] = React.useState("")
  const [all, setAll] = React.useState(false)
  const [adding, setAdding] = React.useState(false)
  const imports = importsOf(at)
  const match = (...t: string[]) => t.some((x) => x.toLowerCase().includes(q.toLowerCase()))
  const rows = rowsOf(at).filter((r) => match(r.key, cur(r.secret).comment, ...cur(r.secret).tags))
  const folders = childFolders(at).filter((f) => match(f.path))
  return (
    <div className="flex flex-col gap-3 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Tabs value={env} onValueChange={(v) => go({ env: v })}>
          <TabsList>{ENVS.map((e) => <TabsTrigger key={e.slug} value={e.slug} className="px-3">{e.name}</TabsTrigger>)}</TabsList>
        </Tabs>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => setAll(!all)}>{all ? <EyeOffIcon data-icon="inline-start" /> : <EyeIcon data-icon="inline-start" />}{all ? "Hide all" : "Reveal all"}</Button>
          <DropdownMenu>
            <DropdownMenuTrigger render={<Button variant="outline" size="icon" aria-label="Folder actions" />}><MoreHorizontalIcon /></DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-52">
              <DropdownMenuGroup>
                <DropdownMenuItem onClick={() => open({ kind: "folder-new", at })}><FolderPlusIcon />New Folder</DropdownMenuItem>
                <DropdownMenuItem onClick={() => open({ kind: "imports", at })}><LinkIcon />Secret Imports</DropdownMenuItem>
                <DropdownMenuItem onClick={() => open({ kind: "env-import", at })}><UploadIcon />Import .env</DropdownMenuItem>
                <DropdownMenuItem onClick={() => open({ kind: "env-export", at })}><DownloadIcon />Export</DropdownMenuItem>
              </DropdownMenuGroup>
              <DropdownMenuSeparator />
              <DropdownMenuGroup><DropdownMenuItem onClick={() => open({ kind: "deleted", at })}>Deleted Secrets</DropdownMenuItem></DropdownMenuGroup>
            </DropdownMenuContent>
          </DropdownMenu>
          <Button onClick={() => go({ secret: null }) && setAdding(true)}><PlusIcon data-icon="inline-start" />Add Secret</Button>
        </div>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <PathCrumbs {...at} />
        <InputGroup className="w-full sm:w-72">
          <InputGroupAddon><SearchIcon /></InputGroupAddon>
          <InputGroupInput placeholder="Filter by key, Tag or comment" value={q} onChange={(e) => setQ(e.target.value)} />
        </InputGroup>
      </div>

      <div className="rounded-lg border">
        <Table className="table-fixed">
          <TableHeader>
            <TableRow>
              <TableHead className="w-[34%] pl-3">Key</TableHead>
              <TableHead>Value</TableHead>
              <TableHead className="hidden w-48 lg:table-cell">Tags</TableHead>
              <TableHead className="hidden w-56 xl:table-cell">Source</TableHead>
              <TableHead className="w-20" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {adding && (
              <TableRow className="hover:bg-transparent"><TableCell colSpan={5} className="p-4 whitespace-normal"><SecretEditor at={at} onDone={() => setAdding(false)} /></TableCell></TableRow>
            )}
            {folders.map((f) => {
              const c = folderContents(f)
              return (
                <TableRow key={f.path} className="cursor-pointer" onClick={() => go({ path: f.path })}>
                  <TableCell className="py-1 pl-3">
                    <button className="flex items-center gap-2 font-mono text-[13px]"><FolderIcon className="size-4 text-muted-foreground" />{baseName(f.path)}<ChevronRightIcon className="size-3.5 text-muted-foreground" /></button>
                  </TableCell>
                  <TableCell colSpan={3} className="py-1 text-xs text-muted-foreground">{c.secrets} Secrets{c.folders ? `, ${c.folders} ${c.folders === 1 ? "Folder" : "Folders"}` : ""}</TableCell>
                  <TableCell className="py-1 text-right" onClick={(e) => e.stopPropagation()}>
                    <DropdownMenu>
                      <DropdownMenuTrigger render={<Button variant="ghost" size="icon-sm" aria-label={`Actions for ${f.path}`} />}><MoreHorizontalIcon /></DropdownMenuTrigger>
                      <DropdownMenuContent align="end"><DropdownMenuGroup>
                        <DropdownMenuItem disabled={folderAllowed(f) !== true} onClick={() => open({ kind: "folder-rename", at: f })}>Rename</DropdownMenuItem>
                        <DropdownMenuItem variant="destructive" className="flex-col items-start gap-0" disabled={folderAllowed(f) !== true} onClick={() => open({ kind: "folder-delete", at: f })}>Delete{folderAllowed(f) !== true && <span className="max-w-52 text-xs whitespace-normal">{folderAllowed(f)}</span>}</DropdownMenuItem>
                      </DropdownMenuGroup></DropdownMenuContent>
                    </DropdownMenu>
                  </TableCell>
                </TableRow>
              )
            })}
            {rows.map((r) => {
              const s = r.secret, editing = secret === s.id, c = cur(s)
              return (
                <React.Fragment key={s.id}>
                  <TableRow data-state={editing ? "selected" : undefined} className="group">
                    <TableCell className="py-1 pl-3">
                      <div className="flex items-center gap-2">
                        <span className={"truncate font-mono text-[13px] " + (r.from ? "text-muted-foreground" : "")} title={s.key}>{s.key}</span>
                        {c.comment && <Act size="icon-xs" label={c.comment}><MessageSquareIcon /></Act>}
                      </div>
                    </TableCell>
                    <TableCell className="py-1"><ValueView s={s} all={all} /></TableCell>
                    <TableCell className="hidden py-1 lg:table-cell"><TagList tags={c.tags} /></TableCell>
                    <TableCell className="hidden truncate py-1 text-xs xl:table-cell">
                      {r.from ? <ImportBadge from={r.from} /> : r.shadowed.length > 0
                        ? <span className="text-muted-foreground">Local, replaces {r.shadowed.map((x) => x.from && importLabel(x.from)).join(", ")}</span> : null}
                    </TableCell>
                    <TableCell className="py-1">
                      <div className="flex justify-end">
                        {r.from ? <Act label="Go to source Folder" reason={r.from.project ? "Open the platform Project to edit this Secret." : true} onClick={() => go({ env: s.env, path: s.path, secret: s.id })}><LinkIcon /></Act>
                          : <Act label={allowed(s, "update") === true ? "Edit" : "Edit your Personal Override"} onClick={() => go({ secret: editing ? null : s.id })}><PencilIcon /></Act>}
                        <SecretMenu s={s} />
                      </div>
                    </TableCell>
                  </TableRow>
                  {editing && !r.from && (
                    <TableRow className="bg-muted/30 hover:bg-muted/30"><TableCell colSpan={5} className="p-4 whitespace-normal"><SecretEditor key={s.id} s={s} at={at} onDone={() => go({ secret: null })} /></TableCell></TableRow>
                  )}
                </React.Fragment>
              )
            })}
          </TableBody>
        </Table>
        {!rows.length && !folders.length && !adding && (
          <Empty><EmptyHeader><EmptyTitle>{q ? "No matches" : "This Folder is empty"}</EmptyTitle><EmptyDescription>{q ? "Try another key, Tag or comment." : "Add a Secret or import a .env file."}</EmptyDescription></EmptyHeader>
            {!q && <EmptyContent><Button onClick={() => open({ kind: "env-import", at })}>Import .env</Button></EmptyContent>}</Empty>
        )}
      </div>
      {imports.some((i) => i.denied) && <p className="text-sm text-muted-foreground">Some imported Secrets are missing: you don't have access to {imports.filter((i) => i.denied).map(importLabel).join(", ")}.</p>}
    </div>
  )
}
