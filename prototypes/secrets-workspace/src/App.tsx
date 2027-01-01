// PROTOTYPE, throwaway. Three variants of the Secrets Workspace, switchable via ?variant=A|B|C.
// Question: what should the high-density Secrets Workspace look and feel like on shadcn defaults?
import * as React from "react"
import { ChevronLeftIcon, ChevronRightIcon, ChevronsUpDownIcon, KeyRoundIcon, ScrollTextIcon, SettingsIcon, ShieldIcon, ArrowLeftIcon, BotIcon, TagIcon, UsersIcon } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Separator } from "@/components/ui/separator"
import { Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupContent, SidebarGroupLabel, SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuButton, SidebarMenuItem, SidebarProvider, SidebarTrigger } from "@/components/ui/sidebar"
import { Toaster } from "@/components/ui/toast"
import { TooltipProvider } from "@/components/ui/tooltip"
import { Dialogs } from "@/proto/dialogs"
import { DialogCtx, type DialogReq } from "@/proto/parts"
import { armConflict, go, useLoc, useStore } from "@/proto/store"
import * as store from "@/proto/store"
import { VariantA } from "@/proto/VariantA"
import { VariantB } from "@/proto/VariantB"
import { VariantC } from "@/proto/VariantC"

Object.assign(window, { __store: store }) // hook for the edge-case script
const VARIANTS = { A: { name: "One table", C: VariantA }, B: { name: "Explorer", C: VariantB }, C: { name: "Compare Environments", C: VariantC } }
const KEYS = Object.keys(VARIANTS) as (keyof typeof VARIANTS)[]
const NAV = [["Secrets", KeyRoundIcon], ["Members", UsersIcon], ["Machine Identities", BotIcon], ["Roles", ShieldIcon], ["Tags", TagIcon], ["Audit Logs", ScrollTextIcon], ["Settings", SettingsIcon]] as const

function Switcher({ current }: { current: keyof typeof VARIANTS }) {
  const st = useStore()
  const step = React.useCallback((d: number) => go({ variant: KEYS[(KEYS.indexOf(current) + d + KEYS.length) % KEYS.length] }), [current])
  React.useEffect(() => {
    const f = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement
      if (e.defaultPrevented || t.closest("input,textarea,[contenteditable],[role=tablist],[role=menu],[role=dialog],[role=separator],[role=group]")) return
      if (e.key === "ArrowLeft") step(-1)
      if (e.key === "ArrowRight") step(1)
    }
    window.addEventListener("keydown", f)
    return () => window.removeEventListener("keydown", f)
  }, [step])
  return (
    <div className="fixed bottom-3 left-1/2 z-40 flex -translate-x-1/2 items-center gap-1 rounded-full bg-foreground p-1 text-background shadow-lg">
      <Button size="icon-sm" variant="ghost" className="rounded-full" aria-label="Previous variant" onClick={() => step(-1)}><ChevronLeftIcon /></Button>
      <span className="min-w-44 text-center text-sm font-medium">{current}: {VARIANTS[current].name}</span>
      <Button size="icon-sm" variant="ghost" className="rounded-full" aria-label="Next variant" onClick={() => step(1)}><ChevronRightIcon /></Button>
      <Button size="sm" variant={st.conflictArmed ? "secondary" : "ghost"} className="rounded-full" onClick={armConflict}>{st.conflictArmed ? "Next save will conflict" : "Simulate conflict"}</Button>
    </div>
  )
}

export function App() {
  const loc = useLoc()
  const [req, setReq] = React.useState<DialogReq | null>(null)
  const key = (loc.variant in VARIANTS ? loc.variant : "A") as keyof typeof VARIANTS
  const V = VARIANTS[key].C
  return (
    <TooltipProvider>
      <Toaster />
      <DialogCtx.Provider value={setReq}>
        <SidebarProvider className="h-svh min-h-0">
          <Sidebar collapsible="icon">
            <SidebarHeader><SidebarMenu><SidebarMenuItem><SidebarMenuButton><KeyRoundIcon /><span className="font-medium">Acme</span><ChevronsUpDownIcon className="ml-auto" /></SidebarMenuButton></SidebarMenuItem></SidebarMenu></SidebarHeader>
            <SidebarContent><SidebarGroup><SidebarGroupLabel>payments</SidebarGroupLabel><SidebarGroupContent><SidebarMenu>
              {NAV.map(([n, I]) => <SidebarMenuItem key={n}><SidebarMenuButton isActive={n === "Secrets"}><I /><span>{n}</span></SidebarMenuButton></SidebarMenuItem>)}
            </SidebarMenu></SidebarGroupContent></SidebarGroup></SidebarContent>
            <SidebarFooter><SidebarMenu><SidebarMenuItem><SidebarMenuButton><ArrowLeftIcon /><span>Back to Acme</span></SidebarMenuButton></SidebarMenuItem></SidebarMenu></SidebarFooter>
          </Sidebar>
          <SidebarInset className="min-h-0 min-w-0 overflow-hidden">
            <header className="flex h-11 shrink-0 items-center gap-2 border-b px-3">
              <SidebarTrigger /><Separator orientation="vertical" className="h-4 self-center!" />
              <Button variant="ghost" size="sm">payments<ChevronsUpDownIcon data-icon="inline-end" /></Button>
              <span className="text-muted-foreground">/</span><h1 className="text-sm font-medium">Secrets</h1>
            </header>
            <div className={"flex min-h-0 flex-1 flex-col " + (key === "A" ? "overflow-auto pb-16" : "")}>
              <V key={key + loc.env + loc.path} env={loc.env} path={loc.path} secret={loc.secret} />
            </div>
          </SidebarInset>
        </SidebarProvider>
        <Dialogs req={req} close={() => setReq(null)} />
      </DialogCtx.Provider>
      {import.meta.env.DEV && <Switcher current={key} />}
    </TooltipProvider>
  )
}
export default App
