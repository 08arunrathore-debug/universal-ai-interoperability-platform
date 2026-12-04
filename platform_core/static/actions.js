"use strict";
let actionCursor = null;
const actionMessage = text => { el("action-status").textContent = text; };
function clearActions() {
  el("action-payload").value = el("action-payload").defaultValue;
  el("action-kind").value = "coding.run";
  actionCursor = null; el("action-list").replaceChildren(); el("action-controls").replaceChildren();
  el("more-actions").hidden = true; el("action-key").value = "";
  el("action-detail").textContent = "Select an action to inspect before approval.";
  actionMessage("Refresh to inspect pending actions.");
}
async function actionAttempt(action) {
  try { await action(); } catch (error) { actionMessage(error.message); }
}
async function inspectAction(context, identifier) {
  const path = context.path + "/actions/" + encodeURIComponent(identifier);
  const action = await request(path);
  if (!context.current()) return;
  el("action-detail").textContent = JSON.stringify(action, null, 2);
  el("action-controls").replaceChildren();
  const writer = projects.find(p => p.project_id === el("project").value)?.role === "writer";
  if (!writer) return;
  const control = (label, operation, extra = {}) => {
    const button = document.createElement("button"); button.type = "button"; button.textContent = label;
    button.addEventListener("click", () => actionAttempt(async () => {
      if (!context.current()) return;
      el("action-controls").querySelectorAll("button").forEach(item => { item.disabled = true; });
      try {
        actionMessage(operation === "run" ? "Executing approved action…" : "Recording decision…");
        await request(path + "/" + operation, {method:"POST",body:JSON.stringify({expected_revision:action.revision,...extra})});
        if (!context.current()) return;
        await inspectAction(context,identifier); await loadActions(); actionMessage("Action updated.");
      } finally {
        if (context.current()) el("action-controls").querySelectorAll("button").forEach(item => { item.disabled = false; });
      }
    }));
    el("action-controls").append(button);
  };
  if (action.status === "approval") {
    control("Approve this exact payload","decision",{approved:true});
    control("Reject action","decision",{approved:false});
  }
  if (action.status === "queued") control("Run approved action","run");
}
async function loadActions(after = null) {
  const context = executionContext();
  const page = await request(context.path + "/actions?limit=20" + (after ? "&after=" + encodeURIComponent(after) : ""));
  if (!context.current()) return;
  el("action-list").replaceChildren();
  for (const action of page.items) {
    const row = document.createElement("li"), label = document.createElement("span"), button = document.createElement("button");
    label.textContent = action.kind + " · " + action.status + " · " + action.action_id;
    button.type = "button"; button.textContent = "Inspect exact payload";
    button.addEventListener("click", () => actionAttempt(() => inspectAction(context,action.action_id)));
    row.append(label,button); el("action-list").append(row);
  }
  if (!page.items.length) { const row = document.createElement("li"); row.textContent = "No actions in this project."; el("action-list").append(row); }
  actionCursor = page.next_cursor; el("more-actions").hidden = !actionCursor;
  if (!el("action-key").value) el("action-key").value = crypto.randomUUID();
  el("action-submit").disabled = projects.find(p => p.project_id === el("project").value)?.role !== "writer";
}
el("refresh-actions").addEventListener("click", () => actionAttempt(async () => {
  await loadActions(); actionMessage("Select an action to inspect its exact approved content.");
}));
el("more-actions").addEventListener("click", () => actionAttempt(() => loadActions(actionCursor)));
el("submit-action").addEventListener("submit", event => {
  event.preventDefault(); actionAttempt(async () => {
    const context = executionContext(); el("action-submit").disabled = true;
    try {
      const payload = JSON.parse(el("action-payload").value);
      const action = await request(context.path + "/actions",{method:"POST",body:JSON.stringify({
        kind:el("action-kind").value,payload,idempotency_key:el("action-key").value})});
      if (!context.current()) return;
      await loadActions(); await inspectAction(context,action.action_id);
      actionMessage("Submitted. Inspect the exact payload before approving.");
    } finally { if (context.current()) el("action-submit").disabled = false; }
  });
});
