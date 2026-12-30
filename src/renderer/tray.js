const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const el = id => document.getElementById(id);
const action = action => invoke("tray_action", { action });
const states = {
  connected: "Подключено", disconnected: "Отключено", connecting: "Подключение",
  disconnecting: "Отключение", reconnecting: "Переподключение"
};
let model = { entries: [] };
let revision = 0;

function locationLabel(target, name, code) {
  const [title, ...parts] = name.split("|").map(part => part.trim()).filter(Boolean);
  const flag = document.createElement(/^[a-z]{2}$/.test(code) ? "img" : "span");
  flag.className = "flag";
  if (flag instanceof HTMLImageElement) {
    flag.alt = "";
    flag.src = "assets/flags/" + code + ".svg";
  } else flag.textContent = "⇄";
  const label = document.createElement("span");
  label.className = "label";
  const text = document.createElement("span");
  text.textContent = title || name;
  label.append(text);
  if (parts.length) {
    const details = document.createElement("span");
    details.className = "detail";
    details.textContent = parts.join(" · ");
    label.append(details);
  }
  target.title = name;
  target.replaceChildren(flag, label);
}

function renderList() {
  const rows = model.entries.map(([id, name, flag]) => {
    const row = document.createElement("button");
    locationLabel(row, name, flag);
    row.setAttribute("aria-pressed", String(id === model.selected));
    row.onclick = () => action("location:" + id);
    return row;
  });
  el("list").replaceChildren(...rows);
  positionList();
}

function positionList() {
  const list = el("list");
  list.scrollTop = 0;
  const current = list.querySelector('[aria-pressed="true"]');
  if (current && current.offsetTop + current.offsetHeight > list.offsetTop + list.clientHeight) {
    list.scrollTop = current.offsetTop - list.offsetTop;
  }
}

function home() {
  el("picker").hidden = true;
  el("home").hidden = false;
}

async function refresh() {
  const request = ++revision;
  const snapshot = await invoke("tray_snapshot");
  if (request !== revision) return;
  const { state } = snapshot;
  model = snapshot.model || { entries: [] };
  el("status").textContent = states[state] || "";
  el("status").classList.toggle("online", state === "connected");
  el("connect").disabled = !model.entries.length || state !== "disconnected";
  el("disconnect").disabled = !["connected", "reconnecting"].includes(state);
  el("location").disabled = !model.entries.length || !["connected", "disconnected"].includes(state);
  locationLabel(el("current"), model.title || "Нет локаций", model.flag);
  if (!el("picker").hidden) {
    if (el("location").disabled) back();
    else renderList();
  }
}

function back() {
  home();
  action("back");
  el("location").focus();
}
el("back").onclick = back;
el("location").onclick = () => {
  el("home").hidden = true;
  el("picker").hidden = false;
  action("expand");
  renderList();
  el("back").focus();
};
for (const id of ["connect", "disconnect", "quit"]) el(id).onclick = () => action(id);
document.addEventListener("contextmenu", event => event.preventDefault());
document.addEventListener("keydown", event => {
  if (event.key === "Escape") el("picker").hidden ? action("hide") : back();
  if (!["ArrowDown", "ArrowUp"].includes(event.key)) return;
  event.preventDefault();
  const buttons = [...document.querySelectorAll("section:not([hidden]) button:enabled")];
  const index = buttons.indexOf(document.activeElement);
  const next = event.key === "ArrowDown" ? index + 1 : (index <= 0 ? buttons.length - 1 : index - 1);
  buttons[next % buttons.length]?.focus();
});
window.addEventListener("resize", () => {
  if (!el("picker").hidden) positionList();
});
listen("tray:open", () => { home(); refresh(); });
listen("tray:refresh", refresh);
listen("vpn:state", refresh);
refresh();
