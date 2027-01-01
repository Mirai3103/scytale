// Runs the prototype edge cases in three parallel browser sessions. Read-only apart from the page's in-memory state.
import { execFile } from "node:child_process"

const U = "http://localhost:5199"
const ab = (s, args, input) =>
  new Promise((ok) => {
    const c = execFile("agent-browser", ["--session", s, ...args], { shell: true, timeout: 40000 }, (e, out, err) => ok((out || "") + (e ? err : "")))
    if (input) c.stdin.write(input)
    c.stdin.end()
  })

const lib = String.raw`
const sl=(t)=>new Promise(r=>setTimeout(r,t||350));
const st=window.__store;
const vis=b=>b.getClientRects().length>0;
const btn=(n,root)=>[...(root||document).querySelectorAll('button,[role=menuitem],[role=tab]')].filter(b=>vis(b)&&(b.getAttribute('aria-label')===n||b.textContent.trim()===n));
const click=async(n,i,root)=>{const b=btn(n,root)[i||0];if(!b)throw Error('no button '+n);b.click();await sl()};
const type=async(el,v)=>{Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(el,v);el.dispatchEvent(new Event('input',{bubbles:true}));await sl(80)};
const find=(env,path,key)=>st.__all().find(s=>s.env===env&&s.path===path&&s.key===key);
const dlg=()=>[...document.querySelectorAll('[role=dialog],[role=alertdialog]')].at(-1);
`
const tests = {
  folder: ["variant=A&env=dev&path=/", String.raw`
await click('Actions for /api');await click('Rename');
await type(dlg().querySelector('input'),'shared');out.nameClashCaught=dlg().textContent.includes('already exists');
await type(dlg().querySelector('input'),'svc');await click('Rename',0,dlg());
out.urlAfterRename=location.search;out.subtreeMoved=!!find('dev','/svc/webhooks','BASE_PATH');
out.importsKept=st.importsOf({env:'dev',path:'/svc'}).map(st.importLabel);
out.oldPathRef=st.segments('${"$"}{/api/webhooks:BASE_PATH}',{env:'dev',path:'/svc'})[0].status;
st.go({env:'dev',path:'/'});await sl();
await click('Actions for /shared');await click('Delete');out.deleteText=dlg().textContent;await click('Delete Folder');
out.importsGone=st.importsOf({env:'dev',path:'/worker'}).length===0;out.secretsGone=!find('dev','/shared','REDIS_URL');
st.go({env:'prod',path:'/'});await sl();await click('Actions for /api');
const d=[...document.querySelectorAll('[role=menuitem]')].find(x=>x.textContent.startsWith('Delete'));
out.prodFolderDeleteBlocked=d.getAttribute('aria-disabled')==='true';`],
  history: ["variant=B&env=dev&path=/", String.raw`
const s=find('dev','/','DB_PASSWORD');st.go({secret:s.id});await sl();
await click('History');const li=i=>document.querySelectorAll('ol li')[i];
const old=s.versions[2].value;
await click('Restore',0,li(2));out.restored=[s.versions[0].v,s.versions[0].value===old,s.versions[0].note];
await click('View',0,li(3));out.viewShowsOld=document.body.textContent.includes(old);
await click('Permanently redact this value',0,li(3));out.warning=dlg().textContent;await click('Redact value');
out.redacted=[s.versions[3].redacted,s.versions[3].value];out.redactedRowButtons=li(3).querySelectorAll('button').length;
out.sameValueStillIn=s.versions.filter(v=>v.value===old).map(v=>'v'+v.v);
out.currentRedactButtons=btn('Permanently redact this value',li(0)).length;
st.deleteSecret(s);await sl();out.inspectorClearsOnDelete=document.body.textContent.includes('No Secret selected');
st.undelete(s);out.undeleted=[s.deleted,s.versions[0].note,s.versions.some(v=>v.redacted)];
const p=find('prod','/api','STRIPE_SECRET_KEY');st.go({env:'prod',path:'/api',secret:p.id});await sl(600);
await click('History');out.noReadHistory=[...document.querySelectorAll('ol button')].map(b=>(b.getAttribute('aria-label')||b.textContent)+': '+(b.getAttribute('aria-disabled')==='true'?'disabled':'ENABLED'));
out.leak=document.body.textContent.includes('fake-stripe');`],
  imports: ["variant=A&env=dev&path=/api", String.raw`
const at={env:'dev',path:'/api'};const src=()=>st.importLabel(st.rowsOf(at).find(r=>r.key==='SENTRY_DSN').from);
out.before=src();
await click('Folder actions');await click('Secret Imports');await click('Move down',0,dlg());out.afterMove=src();
await click('Remove import',0,dlg());out.afterRemove=src();
const root={env:'dev',path:'/'},D='$';const R=v=>st.resolve(v,root);
out.escaped=R(D+D+'{DB_USER}');out.dollarThenEscaped=R(D+D+D+'{DB_USER}');
await st.createSecret(root,{key:'LIT',value:D+D+'{DB_USER}',comment:'',tags:[]});
out.viaReference=R('x'+D+'{LIT}');
const p=st.parseEnv("A='"+D+"{DB_USER}'\nB=\""+D+"{DB_USER}\"\nC='"+D+D+"{DB_USER}'");
out.parsed=p.map(x=>x.value);out.resolvedAfterImport=p.map(x=>R(x.value));
out.deniedReference=st.resolve(D+'{/api:STRIPE_SECRET_KEY}',{env:'prod',path:'/'});
const P={env:'prod',path:'/'};out.deniedDirect=st.deniedRefs(D+'{/api:STRIPE_SECRET_KEY}',P);
const close=async()=>{document.querySelector('[role=dialog] [data-slot=dialog-close], [role=dialog] button:has(.sr-only)')?.click();await sl()};
const row=k=>[...document.querySelectorAll('tr')].find(r=>r.textContent.startsWith(k));
const toasts=()=>[...document.querySelectorAll('[data-slot=toast-content]')].map(t=>t.textContent);
await st.createSecret(P,{key:'VIA',value:D+'{/api:STRIPE_SECRET_KEY}',comment:'',tags:[]});out.deniedNested=st.deniedRefs(D+'{VIA}',P);
await close();st.go({env:'prod',path:'/'});await sl(600);
await click('Copy value',0,row('VIA'));await sl();out.copyDenied=toasts();
await click('Folder actions');await click('Export');out.exportBlocked=btn('Download file')[0].disabled;await close();
st.go({env:'dev',path:'/'});await sl(600);await click('Copy your Personal Override',0,row('DB_HOST'));await sl();out.toasts=toasts();
await click('More actions for DB_HOST');out.menu=[...document.querySelectorAll('[role=menuitem]')].map(x=>x.textContent);`],
}
await Promise.all(
  Object.entries(tests).map(async ([name, [q, body]]) => {
    const s = "edge-" + name
    await ab(s, ["open", `"${U}/?${q}"`])
    await ab(s, ["set", "viewport", "1440", "900"])
    await ab(s, ["wait", "900"])
    const js = `(async()=>{const out={};try{${lib}${body}}catch(e){out.ERROR=e.message}return out})()`
    const res = await ab(s, ["eval", "--stdin"], js)
    const errs = await ab(s, ["errors"])
    await ab(s, ["close"])
    console.log(`== ${name}\n${res}${errs.trim() ? "PAGE ERRORS " + errs : ""}`)
  })
)
