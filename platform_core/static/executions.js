"use strict";
let taskCursor = null, agentEntries = [], executionEpoch = 0;
const executionMessage = text => { el("execution-status").textContent = text; };
function clearExecutions() {
  if (typeof clearActions === "function") clearActions();
  executionEpoch++; taskCursor = null; agentEntries = [];
  el("task-list").replaceChildren(); el("task-agent").replaceChildren();
  el("more-tasks").hidden = true; el("task-detail").textContent = "Choose a task to inspect its result and cost.";
  el("task-objective").value = ""; el("task-key").value = "";
  executionMessage("Refresh to load available agents.");
}
function executionContext() {
  const project = el("project").value, epoch = executionEpoch, connection = generation;
  if (!token || !project) throw new Error("Connect and choose a project first.");
  const path = projectPath();
  return {path, current: () => epoch === executionEpoch && connection === generation && project === el("project").value};
}
async function executionAction(action) {
  try { await action(); } catch (error) { executionMessage(error.message); }
}
function taskButton(row, text, handler) {
  const button = document.createElement("button"); button.type = "button"; button.textContent = text;
  button.addEventListener("click", () => executionAction(async () => {
    button.disabled = true;
    try { await handler(); } finally { button.disabled = false; }
  })); row.append(button);
}
async function inspectTask(context, id) {
  const path = context.path + "/tasks/" + encodeURIComponent(id);
  const task = await request(path);
  let cost;
  try { cost = await request(path + "/cost"); }
  catch { cost = {status:"Accounting unavailable for this task"}; }
  if (!context.current()) return;
  el("task-detail").textContent = JSON.stringify({task, cost}, null, 2);
}
async function loadTaskPage(after = null) {
  const context = executionContext();
  const page = await request(context.path + "/tasks?limit=20" + (after ? "&after=" + encodeURIComponent(after) : ""));
  if (!context.current()) return;
  el("task-list").replaceChildren();
  const writer = projects.find(p => p.project_id === el("project").value)?.role === "writer";
  for (const task of page.items) {
    const row = document.createElement("li"), label = document.createElement("span");
    label.textContent = task.task_id + " · " + task.status + " · revision " + task.revision;
    row.append(label);
    taskButton(row, "Inspect", () => inspectTask(context, task.task_id));
    const mutate = async (action, extra = {}) => {
      if (!context.current()) return;
      executionMessage(action === "run" ? "Running approved task…" : "Updating task…");
      await request(context.path + "/tasks/" + encodeURIComponent(task.task_id) + "/" + action,
        {method:"POST", body:JSON.stringify({expected_revision:task.revision, ...extra})});
      if (!context.current()) return;
      await inspectTask(context, task.task_id); await loadTaskPage(); executionMessage("Task updated.");
    };
    if (writer && task.status === "approval") {
      taskButton(row, "Approve", () => mutate("decision", {approved:true}));
      taskButton(row, "Reject", () => mutate("decision", {approved:false}));
    }
    if (writer && task.status === "queued") taskButton(row, "Run approved task", () => mutate("run"));
    if (writer && ["approval", "queued", "running"].includes(task.status)) taskButton(row, "Cancel", () => mutate("cancel"));
    el("task-list").append(row);
  }
  if (!page.items.length) {
    const row = document.createElement("li"); row.textContent = "No tasks in this project."; el("task-list").append(row);
  }
  taskCursor = page.next_cursor; el("more-tasks").hidden = !taskCursor;
}
async function refreshExecutions() {
  const context = executionContext();
  let after = null, entries = [];
  do {
    const page = await request(context.path + "/agents?limit=100" + (after ? "&after=" + encodeURIComponent(after) : ""));
    if (!context.current()) return;
    entries.push(...page.items); after = page.next_cursor;
  } while (after);
  agentEntries = entries.filter(item => item.enabled && item.model_enabled);
  el("task-agent").replaceChildren();
  for (const agent of agentEntries) {
    const option = document.createElement("option"); option.value = agent.agent_id;
    option.textContent = agent.agent_id + " · " + agent.capabilities.join(", "); el("task-agent").append(option);
  }
  el("task-submit").disabled = !agentEntries.length || projects.find(p => p.project_id === el("project").value)?.role !== "writer";
  if (!el("task-key").value) el("task-key").value = crypto.randomUUID();
  await loadTaskPage();
  if (context.current()) executionMessage(agentEntries.length ? "Ready. Review the objective before approving." : "No enabled agents are configured.");
}
el("refresh-tasks").addEventListener("click", () => executionAction(refreshExecutions));
el("more-tasks").addEventListener("click", () => executionAction(() => loadTaskPage(taskCursor)));
el("submit-task").addEventListener("submit", event => {
  event.preventDefault(); executionAction(async () => {
    const context = executionContext(), agent = agentEntries.find(item => item.agent_id === el("task-agent").value);
    if (!agent) throw new Error("Refresh and select an enabled agent.");
    el("task-submit").disabled = true;
    try {
      const task = await request(context.path + "/tasks", {method:"POST", body:JSON.stringify({
        agent_id:agent.agent_id, objective:el("task-objective").value, idempotency_key:el("task-key").value,
        capabilities:agent.capabilities, context_refs:[], max_tokens:128, max_runtime_seconds:90})});
      if (!context.current()) return;
      await loadTaskPage(); await inspectTask(context, task.envelope.task_id);
      executionMessage("Task submitted. Approve it explicitly before running.");
    } finally { if (context.current()) el("task-submit").disabled = false; }
  });
});
el("project").addEventListener("change", clearExecutions);
el("connect").addEventListener("submit", clearExecutions);
