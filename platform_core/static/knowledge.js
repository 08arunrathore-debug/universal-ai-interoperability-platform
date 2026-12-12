"use strict";
// No persisted credentials/content, untrusted text never enters HTML.
let kbEpoch = 0, kbBusy = false, kbNamespaces = [], kbItem = null, kbPage = null, kbHistory = null, kbReview = null;
const kbStatus = text => { el("kb-status").textContent = text; };
const kbValue = id => el(id).value;
const kbEncode = encodeURIComponent;
function kbClearItem() {
  kbItem = null; kbHistory = null;
  el("kb-detail").textContent = "Select an item to read.";
  el("kb-item-controls").replaceChildren(); el("kb-history").replaceChildren();
  el("kb-history-more").hidden = true;
  el("kb-update").disabled = true; el("kb-share-submit").disabled = true;
  for (const id of ["kb-title","kb-content","kb-write-key","kb-share-key"]) el(id).value = "";
}
function kbClearSelection() {
  kbPage = null; kbReview = null; kbClearItem();
  for (const id of ["kb-results","kb-review-list","kb-review-controls"]) el(id).replaceChildren();
  el("kb-review-detail").textContent = "Select a pending request.";
  for (const id of ["kb-more","kb-review-more"]) el(id).hidden = true;
  for (const id of ["kb-query","kb-source-id","kb-import-key","kb-revoke-id","kb-revoke-revision"]) el(id).value = "";
  el("kb-mode").value = "literal"; el("kb-source-kind").value = "context";
  el("kb-source-version").value = "1"; el("kb-consent").checked = false;
}
function clearKnowledge() {
  kbEpoch++; kbBusy = false; kbNamespaces = [];
  kbClearSelection(); el("kb-namespace").replaceChildren(); el("kb-target").replaceChildren();
  el("kb-workspace").hidden = true; kbStatus("Load to discover authorized namespaces.");
  el("kb-refresh").disabled = false;
}
function kbContext() {
  const epoch = kbEpoch, connection = generation, project = kbValue("project"), namespace = kbValue("kb-namespace");
  if (!token || !project) throw new Error("Connect and choose a project first.");
  const root = projectPath()+"/knowledge";
  return {root, path:root+"/"+kbEncode(namespace), namespace,
    current:()=>epoch===kbEpoch && connection===generation && project===kbValue("project") && namespace===kbValue("kb-namespace")};
}
function kbPost(body,method="POST") { return {method,body:JSON.stringify(body)}; }
function kbNumber(id) {
  const n=Number(kbValue(id));
  if (!Number.isSafeInteger(n)||n<1) throw new Error("Enter a positive, safe integer revision.");
  return n;
}
function kbControls() {
  const ns=kbNamespaces.find(n=>n.namespace_id===kbValue("kb-namespace"));
  const privateSpace=ns?.kind==="private";
  el("kb-import-panel").hidden=!privateSpace; el("kb-share-panel").hidden=!privateSpace;
  el("kb-review-panel").hidden=privateSpace; el("kb-revoke-panel").hidden=privateSpace;
  const writer=projects.find(p=>p.project_id===kbValue("project"))?.role==="writer";
  for (const id of ["kb-create","kb-ingest","kb-revoke"]) {
    const node=el(id);
    if (id==="kb-create") node.disabled=!writer;
    else node.querySelectorAll("button").forEach(b=>b.disabled=!writer);
  }
  el("kb-update").disabled=!writer||!kbItem||!!kbItem.source||!!kbItem.promotion_binding;
  el("kb-share-submit").disabled=!writer||!privateSpace||!kbItem||!el("kb-target").value;
}
async function kbRun(action) {
  if (kbBusy) return;
  let context;
  try { context=kbContext(); } catch(error) { kbStatus(error.message); return; }
  kbBusy=true;
  try { await action(context); }
  catch(error) {
    if (context.current()) {
      // Discard potentially revoked/stale content, approval bindings and drafts.
      kbClearSelection(); kbStatus(error.message+" Refresh and inspect again. If a write outcome is uncertain, verify before retrying.");
    }
  } finally { if (context.current()) { kbBusy=false; kbControls(); } }
}
function kbOption(select,value,label) {
  const o=document.createElement("option"); o.value=value; o.textContent=label; select.append(o);
}
function kbButton(parent,label,handler) {
  const b=document.createElement("button"); b.type="button"; b.textContent=label;
  b.addEventListener("click",()=>kbRun(handler)); parent.append(b);
}
function kbRow(parent,label) {
  const row=document.createElement("li"), span=document.createElement("span");
  span.textContent=label; row.append(span); parent.append(row); return row;
}
async function kbLoad() {
  clearKnowledge();
  let context;
  try { context=kbContext(); } catch(error) { kbStatus(error.message); return; }
  const epoch=kbEpoch, connection=generation, project=kbValue("project");
  kbBusy=true; el("kb-refresh").disabled=true;
  const current=()=>epoch===kbEpoch&&connection===generation&&project===kbValue("project");
  try {
    const data=await request(context.root);
    if (!current()) return;
    kbNamespaces=data.items;
    for (const kind of ["shared","private"]) {
      const group=document.createElement("optgroup"); group.label=kind==="shared"?"Shared project":"Your tool-private";
      for (const ns of kbNamespaces.filter(n=>n.kind===kind)) {
        kbOption(group,ns.namespace_id,ns.classification+" · "+ns.namespace_id);
        if (kind==="shared") kbOption(el("kb-target"),ns.namespace_id,ns.classification+" · "+ns.namespace_id);
      }
      if (group.children.length) el("kb-namespace").append(group);
    }
    el("kb-workspace").hidden=!kbNamespaces.length; kbControls();
    kbStatus(kbNamespaces.length?"Choose a knowledge base and browse or search.":"No currently authorized knowledge bases. Ask the trusted operator to provision access.");
  } catch(error) { if(current()) kbStatus(error.message); }
  finally { if(current()) { kbBusy=false; el("kb-refresh").disabled=false; } }
}
async function kbBrowse(context,query,mode,after=null) {
  kbClearItem(); el("kb-results").replaceChildren(); el("kb-more").hidden=true; kbPage=null;
  let data;
  if (mode==="literal"&&!query) data=await request(context.path+"/items?limit=20"+(after?"&after="+kbEncode(after):""));
  else if (mode==="literal") data=await request(context.path+"/search",kbPost({query,limit:20,after}));
  else data=await request(context.path+"/semantic-search",kbPost({query,mode,limit:20}));
  if (!context.current()) return;
  for (const item of data.items) {
    const row=kbRow(el("kb-results"),item.title+" · v"+item.version+" · "+item.classification+
      (typeof item.score==="number"?" · relevance "+item.score.toFixed(3):""));
    kbButton(row,"Read exact revision",ctx=>kbInspect(ctx,item.knowledge_id,item.version));
  }
  if (!data.items.length) kbRow(el("kb-results"),"No visible results.");
  kbPage={query,mode,after:data.next_cursor}; el("kb-more").hidden=!data.next_cursor;
  kbStatus("Results loaded. Semantic results cover indexed knowledge only.");
}
async function kbInspect(context,id,version) {
  kbClearItem();
  const path=context.path+"/items/"+kbEncode(id);
  const item=await request(path+"?version="+kbEncode(version));
  if (!context.current()) return;
  kbItem=item; el("kb-detail").textContent=JSON.stringify(item,null,2);
  el("kb-title").value=item.title; el("kb-content").value=item.content;
  kbButton(el("kb-item-controls"),"Revision history",ctx=>kbLoadHistory(ctx,id,0));
  kbButton(el("kb-item-controls"),"Index current revision locally",async ctx=>{
    const result=await request(ctx.path+"/semantic-index/"+kbEncode(id),{method:"POST"});
    if(ctx.current()) kbStatus("Indexed current revision "+result.version+"; "+result.chunks+" chunks.");
  });
  kbControls(); kbStatus("Exact revision loaded. Expiry is shown as Unix seconds if configured.");
}
async function kbLoadHistory(context,id,after) {
  const data=await request(context.path+"/items/"+kbEncode(id)+"/history?limit=20&after="+kbEncode(after));
  if(!context.current())return;
  el("kb-history").replaceChildren();
  for(const item of data.items) {
    const row=kbRow(el("kb-history"),"v"+item.version+" · "+item.title+" · "+item.created_at);
    kbButton(row,"Read revision",ctx=>kbInspect(ctx,id,item.version));
  }
  kbHistory={id,after:data.next_cursor}; el("kb-history-more").hidden=data.next_cursor==null;
}
async function kbWrite(context,update) {
  const body={title:kbValue("kb-title"),content:kbValue("kb-content"),request_key:kbValue("kb-write-key")};
  if(!el("kb-write").reportValidity())return;
  if(update&&!kbItem)throw new Error("Read a revision first.");
  const result=await request(context.path+"/items"+(update?"/"+kbEncode(kbItem.knowledge_id):""),
    kbPost(update?{...body,expected_version:kbItem.version}:body,update?"PUT":"POST"));
  if(!context.current())return;
  await kbInspect(context,result.knowledge_id,result.version);
  if(context.current())kbStatus("Saved revision "+result.version+".");
}
async function kbReviews(context,after=null) {
  el("kb-review-detail").textContent="Select a pending request.";
  el("kb-review-controls").replaceChildren(); el("kb-review-list").replaceChildren();
  const data=await request(context.path+"/promotions?limit=20"+(after?"&after="+kbEncode(after):""));
  if(!context.current())return;
  for(const item of data.items){
    const row=kbRow(el("kb-review-list"),item.promotion_id+" · "+item.status);
    kbButton(row,"Preview exact source",ctx=>kbPreview(ctx,item.promotion_id));
  }
  kbReview=data.next_cursor; el("kb-review-more").hidden=!kbReview;
  kbStatus("Pending authorized reviews loaded.");
}
async function kbPreview(context,id) {
  el("kb-review-controls").replaceChildren(); el("kb-review-detail").textContent="Loading exact source…";
  const path=context.path+"/promotions/"+kbEncode(id), item=await request(path);
  if(!context.current())return;
  el("kb-review-detail").textContent=JSON.stringify(item,null,2);
  for(const approved of [true,false]){
    kbButton(el("kb-review-controls"),approved?"Approve this exact revision":"Reject this request",async ctx=>{
      if(!window.confirm(approved?"Share this exact displayed revision with authorized project readers?":"Reject this displayed sharing request?"))return;
      await request(path+"/decision",kbPost({approved,expected_revision:item.revision,binding_hash:item.binding_hash}));
      if(ctx.current()){await kbReviews(ctx); if(ctx.current())kbStatus("Decision recorded.");}
    });
  }
}
el("kb-refresh").addEventListener("click",()=>{if(!kbBusy)kbLoad();});
el("kb-namespace").addEventListener("change",()=>{kbEpoch++;kbBusy=false;kbClearSelection();kbControls();kbStatus("Namespace changed. Browse or search again.");});
el("kb-search").addEventListener("submit",event=>{event.preventDefault();kbRun(ctx=>kbBrowse(ctx,kbValue("kb-query"),kbValue("kb-mode")));});
el("kb-more").addEventListener("click",()=>kbRun(ctx=>kbPage&&kbBrowse(ctx,kbPage.query,kbPage.mode,kbPage.after)));
el("kb-history-more").addEventListener("click",()=>kbRun(ctx=>kbHistory&&kbLoadHistory(ctx,kbHistory.id,kbHistory.after)));
el("kb-write").addEventListener("submit",event=>{event.preventDefault();kbRun(ctx=>kbWrite(ctx,false));});
el("kb-update").addEventListener("click",()=>kbRun(ctx=>kbWrite(ctx,true)));
el("kb-ingest").addEventListener("submit",event=>{event.preventDefault();kbRun(async ctx=>{
  const result=await request(ctx.path+"/ingest",kbPost({kind:kbValue("kb-source-kind"),source_id:kbValue("kb-source-id"),
    source_version:kbNumber("kb-source-version"),request_key:kbValue("kb-import-key"),consent:el("kb-consent").checked}));
  if(!ctx.current())return;
  el("kb-consent").checked=false; el("kb-source-id").value=""; el("kb-import-key").value="";
  await kbInspect(ctx,result.knowledge_id,result.version);
  if(ctx.current())kbStatus("Explicit import saved with source provenance.");
});});
el("kb-share").addEventListener("submit",event=>{event.preventDefault();kbRun(async ctx=>{
  if(!kbItem)throw new Error("Read the exact private revision first.");
  const result=await request(ctx.root+"/"+kbEncode(kbValue("kb-target"))+"/promotions",kbPost({
    source_namespace:ctx.namespace,knowledge_id:kbItem.knowledge_id,source_version:kbItem.version,request_key:kbValue("kb-share-key")}));
  if(ctx.current()){el("kb-share-key").value="";kbStatus("Sharing request "+result.promotion_id+" · "+result.status+" · revision "+result.revision+".");}
});});
el("kb-review-refresh").addEventListener("click",()=>kbRun(ctx=>kbReviews(ctx)));
el("kb-review-more").addEventListener("click",()=>kbRun(ctx=>kbReview&&kbReviews(ctx,kbReview)));
el("kb-revoke").addEventListener("submit",event=>{event.preventDefault();kbRun(async ctx=>{
  if(!window.confirm("Withdraw this sharing request/reference?"))return;
  await request(ctx.path+"/promotions/"+kbEncode(kbValue("kb-revoke-id"))+"/revoke",kbPost({expected_revision:kbNumber("kb-revoke-revision")}));
  if(ctx.current()){kbClearSelection();kbStatus("Sharing withdrawn. Previously disclosed copies cannot be recalled.");}
});});
window.addEventListener("pagehide",clearKnowledge);
