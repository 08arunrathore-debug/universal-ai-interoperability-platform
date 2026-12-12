"use strict";
const el = id => document.getElementById(id);
let token = "", projects = [], cursor = null, generation = 0, admin = false, memberCursor = null;
const message = text => { el("message").textContent = text; };
function disconnect() {
  if (typeof clearKnowledge === "function") clearKnowledge();
  if (typeof clearExecutions === "function") clearExecutions();
  generation++; token = ""; projects = []; cursor = null; admin = false; memberCursor = null;
  el("administration").hidden = true; el("membership-admin").hidden = true; el("members").replaceChildren();
  el("token").value = ""; el("project").replaceChildren();
  el("applications").replaceChildren(); el("workspace").hidden = true;
  message("Disconnected");
}
async function request(path, options = {}) {
  const started = generation;
  const response = await fetch(path, {...options, credentials:"omit", cache:"no-store",
    headers:{"Authorization":"Bearer " + token, "Content-Type":"application/json"}});
  if (started !== generation) throw new Error("Connection changed; try again.");
  if (response.status === 401) { disconnect(); throw new Error("Token rejected. Connect with a valid access token."); }
  if (response.status === 403) throw new Error("Access denied. This token may lack the required scope.");
  if (!response.ok) throw new Error("Request failed (" + response.status + "). Check your permissions and input.");
  const result = await response.json();
  if (started !== generation) throw new Error("Connection changed; try again.");
  return result;
}
function projectPath() { return "/v1/projects/" + encodeURIComponent(el("project").value); }
async function loadApplications(after = null) {
  const project = el("project").value;
  el("membership-admin").hidden = !admin;
  if (admin) await loadMembers();
  el("applications").replaceChildren(); el("next").hidden = true;
  el("register").querySelectorAll("input,select,button").forEach(node => { node.disabled = true; });
  const page = await request(projectPath() + "/applications?limit=20" + (after ? "&after=" + encodeURIComponent(after) : ""));
  if (project !== el("project").value) return;
  el("applications").replaceChildren();
  const writer = projects.find(p => p.project_id === project)?.role === "writer";
  el("register").querySelectorAll("input,select,button").forEach(node => { node.disabled = !writer; });
  for (const item of page.items) {
    const row = document.createElement("li"), label = document.createElement("span");
    const states = {unverified:"Not verified", recent_activity:"Recent MCP activity", stale:"Activity stale", disabled:"Disabled", local_access_denied:"Local access denied"};
    label.textContent = item.name + " · " + item.client_kind + " · " + item.transport + " · " + item.status
      + " · " + (states[item.connection_state] || "Not verified")
      + (item.last_seen_at ? " · Last check-in: " + item.last_seen_at : "")
      + (item.evidence_type ? " · " + item.evidence_type.replaceAll("_", " ") : "")
      + " · Application ID: " + item.application_id;
    row.append(label);
    if (writer) {
      const button = document.createElement("button");
      button.textContent = item.status === "enabled" ? "Disable inventory entry" : "Enable inventory entry";
      button.addEventListener("click", () => run(async () => {
        await request(projectPath() + "/applications/" + encodeURIComponent(item.application_id),
          {method:"PATCH", body:JSON.stringify({status:item.status === "enabled" ? "disabled" : "enabled"})});
        await loadApplications(); message("Inventory updated. Token and membership access are unchanged.");
      }));
      row.append(button);
    }
    el("applications").append(row);
  }
  if (!page.items.length) { const row = document.createElement("li"); row.textContent = "No registered clients."; el("applications").append(row); }
  cursor = page.next_cursor; el("next").hidden = !cursor;
}
async function run(action) { try { await action(); } catch (error) { message(error.message); } }
el("disconnect").addEventListener("click", disconnect);
el("connect").addEventListener("submit", event => {
  event.preventDefault();
  const supplied = el("token").value.trim(); disconnect(); token = supplied;
  run(async () => {
    if (location.protocol !== "https:" && !["127.0.0.1", "localhost", "[::1]"].includes(location.hostname)) {
      disconnect(); throw new Error("Use HTTPS or a loopback address before entering credentials.");
    }
    try { admin = (await request("/v1/administration")).can_manage_projects === true; }
    catch { admin = false; if (!token) return; }
    el("administration").hidden = !admin;
    await loadProjects();
    if (!projects.length) { message("No current project memberships. An administrator can create a project or provision access."); return; }
    await loadApplications(); message("Connected. Refresh client activity to see recent MCP check-ins.");
  });
});
el("project").addEventListener("change", () => run(async () => {
  if (typeof clearKnowledge === "function") clearKnowledge();
  el("role").textContent = "Role: " + projects.find(p => p.project_id === el("project").value).role;
  await loadApplications();
}));
el("next").addEventListener("click", () => run(() => loadApplications(cursor)));
el("refresh-applications").addEventListener("click", () => run(() => loadApplications()));
el("register").addEventListener("submit", event => {
  event.preventDefault(); run(async () => {
    await request(projectPath() + "/applications", {method:"POST", body:JSON.stringify({name:el("name").value, client_kind:el("kind").value, transport:el("transport").value})});
    el("name").value = ""; await loadApplications(); message("Client registered. Configure the host using step 4.");
  });
});

async function loadProjects(selected = null) {
  if (typeof clearKnowledge === "function") clearKnowledge();
  projects = []; el("project").replaceChildren();
  let after = null;
  do {
    const page = await request("/v1/projects?limit=100" + (after ? "&after=" + encodeURIComponent(after) : ""));
    projects.push(...page.items); after = page.next_cursor;
  } while (after);
  for (const project of projects) {
    const option = document.createElement("option"); option.value = project.project_id; option.textContent = project.project_id;
    el("project").append(option);
  }
  el("workspace").hidden = !projects.length;
  if (projects.length) {
    if (selected && projects.some(p => p.project_id === selected)) el("project").value = selected;
    el("role").textContent = "Role: " + projects.find(p => p.project_id === el("project").value).role;
  }
}
async function loadMembers(after = null) {
  const project = el("project").value;
  const page = await request(projectPath() + "/memberships?limit=50" + (after ? "&after=" + encodeURIComponent(after) : ""));
  if (project !== el("project").value) return;
  el("members").replaceChildren();
  for (const member of page.items) { const row = document.createElement("li"); row.textContent = member.user_id + " · " + member.role; el("members").append(row); }
  memberCursor = page.next_cursor; el("more-members").hidden = !memberCursor;
}
el("create-project").addEventListener("submit", event => {
  event.preventDefault(); run(async () => {
    const project = el("new-project").value;
    await request("/v1/projects", {method:"POST", body:JSON.stringify({project_id:project})});
    el("new-project").value = ""; await loadProjects(project); await loadApplications(); message("Project created; you have writer membership.");
  });
});
el("refresh-members").addEventListener("click", () => run(() => loadMembers()));
el("more-members").addEventListener("click", () => run(() => loadMembers(memberCursor)));
el("set-membership").addEventListener("submit", event => {
  event.preventDefault(); run(async () => {
    const project = el("project").value;
    await request(projectPath() + "/memberships/" + encodeURIComponent(el("member-user").value),
      {method:"PUT", body:JSON.stringify({role:el("member-role").value || null, expected_role:el("expected-role").value || null})});
    await loadProjects(project);
    if (projects.length) await loadApplications();
    else el("workspace").hidden = true;
    message("Membership updated. Refresh the list before another edit.");
  });
});
