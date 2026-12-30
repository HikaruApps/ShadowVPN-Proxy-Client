let serverProfiles = [];
let requestBusy = false;

const autoConnectToggle = document.getElementById("autoConnectToggle");
const powerBtn = document.getElementById("powerBtn");
const statusText = document.getElementById("statusText");
const serverList = document.getElementById("serverList");
const pingBtn = document.getElementById("pingBtn");
const sortBtn = document.getElementById("sortBtn");
const sortMenu = document.getElementById("sortMenu");
const serversHeading = document.getElementById("serversHeading");
const serverCategoryTabs = document.getElementById("serverCategoryTabs");
const menuBtn = document.getElementById("menuBtn");
const appMenu = document.getElementById("appMenu");
const logsMenuItem = document.getElementById("logsMenuItem");
const syncSubscriptionBtn = document.getElementById("syncSubscriptionBtn");
const settingsMenuItem = document.getElementById("settingsMenuItem");
const groupsMenuItem = document.getElementById("groupsMenuItem");
const manageSubscriptionsBtn = document.getElementById("manageSubscriptionsBtn");
const settingsOverlay = document.getElementById("settingsOverlay");
const closeSettingsBtn = document.getElementById("closeSettingsBtn");
const dnsSelect = document.getElementById("dnsSelect");
const dnsDescription = document.getElementById("dnsDescription");
const subscriptionDohDescription = document.getElementById("subscriptionDohDescription");
const useSubscriptionDohBtn = document.getElementById("useSubscriptionDohBtn");
const customDnsFields = document.getElementById("customDnsFields");
const customDnsInput = document.getElementById("customDnsInput");
const customDnsError = document.getElementById("customDnsError");
const routingModeSelect = document.getElementById("routingModeSelect");
const routingModeDescription = document.getElementById("routingModeDescription");
const routingDomainsFields = document.getElementById("routingDomainsFields");
const routingDomainsInput = document.getElementById("routingDomainsInput");
const routingGeoDataFields = document.getElementById("routingGeoDataFields");
const geoIPURLInput = document.getElementById("geoIPURLInput");
const geoSiteURLInput = document.getElementById("geoSiteURLInput");
const geoDataError = document.getElementById("geoDataError");
const autoUpdateSelect = document.getElementById("autoUpdateSelect");
const autoUpdateDescription = document.getElementById("autoUpdateDescription");
const pingMethodSelect = document.getElementById("pingMethodSelect");
const pingMethodDescription = document.getElementById("pingMethodDescription");
const fragmentationToggle = document.getElementById("fragmentationToggle");
const killSwitchToggle = document.getElementById("killSwitchToggle");
const closeToTrayToggle = document.getElementById("closeToTrayToggle");
const autoReconnectToggle = document.getElementById("autoReconnectToggle");
const connectionModeSelect = document.getElementById("connectionModeSelect");
const connectionModeDescription = document.getElementById("connectionModeDescription");
const autoStartToggle = document.getElementById("autoStartToggle");
const autoStartDescription = document.getElementById("autoStartDescription");
const pingOnOpenToggle = document.getElementById("pingOnOpenToggle");
const deviceHwid = document.getElementById("deviceHwid");
const copyHwidBtn = document.getElementById("copyHwidBtn");
const appUpdateDescription = document.getElementById("appUpdateDescription");
const checkUpdateBtn = document.getElementById("checkUpdateBtn");
const logsOverlay = document.getElementById("logsOverlay");
const logsOutput = document.getElementById("logsOutput");
const logsCount = document.getElementById("logsCount");
const logsState = document.getElementById("logsState");
const logsLiveDot = document.getElementById("logsLiveDot");
const copyLogsBtn = document.getElementById("copyLogsBtn");
const clearLogsBtn = document.getElementById("clearLogsBtn");
const closeLogsBtn = document.getElementById("closeLogsBtn");
const connectedLocation = document.getElementById("connectedLocation");
const connectedLocationFlag = document.getElementById("connectedLocationFlag");
const serverDetail = document.getElementById("serverDetail");
const connectedLocationName = document.getElementById("connectedLocationName");
const connectionDetails = document.getElementById("connectionDetails");
const ipLabel = document.getElementById("ipLabel");
const ipValue = document.getElementById("ipValue");
const connectionDivider = document.getElementById("connectionDivider");
const connectionDuration = document.getElementById("connectionDuration");
const connectionTime = document.getElementById("connectionTime");
const trafficStats = document.getElementById("trafficStats");
const downloadSpeed = document.getElementById("downloadSpeed");
const downloadMetric = downloadSpeed.closest(".traffic-metric");
const uploadSpeed = document.getElementById("uploadSpeed");
const uploadMetric = uploadSpeed.closest(".traffic-metric");
const groupsOverlay = document.getElementById("groupsOverlay");
const closeGroupsBtn = document.getElementById("closeGroupsBtn");
const createGroupBtn = document.getElementById("createGroupBtn");
const groupsList = document.getElementById("groupsList");
const groupEditor = document.getElementById("groupEditor");
const groupEmpty = document.getElementById("groupEmpty");
const groupFields = document.getElementById("groupFields");
const groupNameInput = document.getElementById("groupNameInput");
const activateGroupBtn = document.getElementById("activateGroupBtn");
const groupAutoDescription = document.getElementById("groupAutoDescription");
const groupHostCount = document.getElementById("groupHostCount");
const groupSelectAllBtn = document.getElementById("groupSelectAllBtn");
const groupClearBtn = document.getElementById("groupClearBtn");
const groupHosts = document.getElementById("groupHosts");
const deleteGroupBtn = document.getElementById("deleteGroupBtn");
const subscriptionsOverlay = document.getElementById("subscriptionsOverlay");
const closeSubscriptionsBtn = document.getElementById("closeSubscriptionsBtn");
const addSubscriptionBtn = document.getElementById("addSubscriptionBtn");
const subscriptionsList = document.getElementById("subscriptionsList");
const subscriptionEditorForm = document.getElementById("subscriptionEditorForm");
const subscriptionScopeOverview = document.getElementById("subscriptionScopeOverview");
const subscriptionEditorTitle = document.getElementById("subscriptionEditorTitle");
const subscriptionEditorHint = document.getElementById("subscriptionEditorHint");
const managedSubscriptionUrl = document.getElementById("managedSubscriptionUrl");
const excludeDuplicates = document.getElementById("excludeDuplicates");
const managedSubscriptionError = document.getElementById("managedSubscriptionError");
const subscriptionMetadata = document.getElementById("subscriptionMetadata");
const subscriptionSupportBtn = document.getElementById("subscriptionSupportBtn");
const subscriptionDohInfo = document.getElementById("subscriptionDohInfo");
const removeSubscriptionBtn = document.getElementById("removeSubscriptionBtn");
const saveSubscriptionBtn = document.getElementById("saveSubscriptionBtn");

let selectedGroupId = "auto";
const AUTO_PROFILE_ID = "000000000000000000000000";
const AUTO_NO_RU_PROFILE_ID = "000000000000000000000001";
let currentState = "disconnected";
const pingResults = new Map();
let directIp = "";
let directIpPromise = null;
let encryptionTimer = null;
let connectionTimer = null;
let connectedAt = 0;
let menuOpen = false;
let logsLoading = false;
let pendingLogLines = [];
let logLineCount = 0;
let sortMenuOpen = false;
const { serverFlagAndName, sortServerProfiles, readFavorites, toggleFavorite, filterServerProfiles } = window.shadowVpnDisplay;
const { normalizeTraffic, formatBytes, formatSpeed } = window.shadowVpnTraffic;
const { dnsProviders, readDNS, writeDNS, readCustomDNS, writeCustomDNS, readFragmentation, writeFragmentation, readKillSwitch, writeKillSwitch, autoUpdateIntervals, readAutoUpdate, writeAutoUpdate, readLastSubscriptionSync, writeLastSubscriptionSync, pingMethods, readPingMethod, writePingMethod, readPingOnOpen, writePingOnOpen, readCloseToTray, writeCloseToTray, readAutoReconnect, writeAutoReconnect, connectionModes, readConnectionMode, writeConnectionMode, routingModes, readRoutingMode, writeRoutingMode, readRoutingDomains, writeRoutingDomains, readGeoIPURL, writeGeoIPURL, readGeoSiteURL, writeGeoSiteURL, validateGeoDataSources, parseCustomDNS } = window.shadowVpnSettings;
const groupStore = window.shadowVpnGroups;
const subscriptionStore = window.shadowVpnSubscriptions;

// Subscription links are access keys, so they live in the core's DPAPI vault
// instead of WebView localStorage. The store keeps its synchronous API through
// this in-memory storage; every change is written back to the vault.
const vaultKeys = [subscriptionStore.storageKey, subscriptionStore.legacyStorageKey];
const vaultValues = new Map();
let vaultReady = false;
let vaultSaveTimer = null;
const vaultStorage = {
  getItem: key => (vaultValues.has(key) ? vaultValues.get(key) : null),
  setItem: (key, value) => { vaultValues.set(key, String(value)); scheduleVaultSave(); },
  removeItem: key => { vaultValues.delete(key); scheduleVaultSave(); },
};
function vaultSnapshot() {
  return JSON.stringify(Object.fromEntries(vaultValues));
}
function scheduleVaultSave() {
  // Until the vault is read, a write would replace the saved list with an empty one.
  if (!vaultReady) return;
  window.clearTimeout(vaultSaveTimer);
  vaultSaveTimer = window.setTimeout(async () => {
    const reply = await window.vpnApi.saveVault(vaultSnapshot());
    if (!reply.ok) statusText.textContent = reply.error || "Не удалось сохранить подписки";
  }, 150);
}
async function loadSubscriptionVault() {
  const reply = await window.vpnApi.loadVault();
  if (!reply.ok) {
    // Keep new access keys in memory if the protected vault is unavailable.
    statusText.textContent = reply.error || "Защищённое хранилище недоступно. Изменения не сохранятся";
    return;
  }
  let saved = null;
  try { saved = reply.result?.data ? JSON.parse(reply.result.data) : null; } catch { saved = null; }
  if (saved && typeof saved === "object") {
    for (const key of vaultKeys) if (typeof saved[key] === "string") vaultValues.set(key, saved[key]);
  } else {
    // First start after the update: move the links out of localStorage.
    for (const key of vaultKeys) {
      try { const value = window.localStorage.getItem(key); if (value !== null) vaultValues.set(key, value); } catch { /* Nothing to move. */ }
    }
    if (vaultValues.size) {
      const moved = await window.vpnApi.saveVault(vaultSnapshot());
      if (moved.ok) for (const key of vaultKeys) try { window.localStorage.removeItem(key); } catch { /* Already gone. */ }
    }
  }
  vaultReady = true;
}
subscriptionStore.useStorage(vaultStorage);

let groupState = groupStore.readState();
let subscriptionState = subscriptionStore.readState();
let editingSubscriptionId = subscriptionState.selectedId;
let addingSubscription = false;
let editingGroupId = groupState.groups[0]?.id || "";
let selectedDNS = readDNS();
let customDNSValue = readCustomDNS();
let fragmentationEnabled = readFragmentation();
let killSwitchEnabled = readKillSwitch();
let closeToTrayEnabled = readCloseToTray();
let autoReconnectEnabled = readAutoReconnect();
let selectedConnectionMode = readConnectionMode();
let selectedAutoUpdate = readAutoUpdate();
let selectedPingMethod = readPingMethod();
let pingOnOpenEnabled = readPingOnOpen();
let selectedRoutingMode = readRoutingMode();
let routingDomainsValue = readRoutingDomains();
let geoIPURLValue = readGeoIPURL();
let geoSiteURLValue = readGeoSiteURL();
let autoUpdateTimer = null;
let pendingSubscriptionRefresh = false;
let currentHWID = "";
let availableUpdateVersion = "";
let updateBusy = false;
const sortStorageKey = "shadowvpn.serverSort";
const sortModes = new Set(["alphabetical", "subscription", "latency"]);
let selectedSort = "subscription";
const netInputs = Object.fromEntries(["customDoh", "backupDoh", "directDns", "preferIPv6", "debugNetwork", "bypassLan"]
  .map(id => [id, document.getElementById(id)]));
const networkError = document.getElementById("networkError");
for (const [id, input] of Object.entries(netInputs)) {
  const key = "shadowvpn.network." + id;
  const toggle = input.type === "checkbox";
  try {
    const saved = localStorage.getItem(key);
    if (toggle) input.checked = saved === "true";
    else input.value = saved || "";
  } catch { /* Defaults remain available. */ }
  input.addEventListener("input", () => {
    networkError.textContent = "";
    try { localStorage.setItem(key, toggle ? String(input.checked) : input.value.trim()); }
    catch { /* Keep the session value. */ }
  });
}

function networkSettings() {
  const settings = {
    lan: netInputs.bypassLan.checked,
    preferIPv6: netInputs.preferIPv6.checked,
    debug: netInputs.debugNetwork.checked,
    directDns: selectedRoutingMode === "full" ? "" : netInputs.directDns.value.trim(),
    backupDoh: netInputs.backupDoh.value.trim(),
  };
  if (settings.lan && killSwitchEnabled) throw new Error("Для Kill Switch отключите прямой доступ к локальной сети");
  if (settings.directDns) {
    const check = parseCustomDNS(settings.directDns);
    if (check.error || check.servers.length !== 1) throw new Error("Для прямых соединений укажите один IP DNS-сервера");
  }
  const primaryDoh = selectedDNS === "custom-doh" ? netInputs.customDoh.value.trim() : "";
  if (selectedDNS === "custom-doh" && !primaryDoh) throw new Error("Укажите адрес DoH");
  for (const value of [settings.backupDoh, primaryDoh]) {
    if (value) {
      try {
        const url = new URL(value);
        if (url.protocol === "https:" && !url.username && !url.password && !/[?#\s]/.test(value)) continue;
      } catch { /* Report a single validation message. */ }
      throw new Error("Укажите HTTPS-адрес DNS без пароля, параметров и фрагмента");
    }
  }
  return settings;
}

function bindNetworkCheck(buttonId, outputId, run) {
  const button = document.getElementById(buttonId);
  const output = document.getElementById(outputId);
  button.addEventListener("click", async () => {
    button.disabled = true;
    output.textContent = "Проверяем…";
    try {
      const reply = await run();
      output.classList.toggle("failed", !reply.ok);
      output.textContent = reply.ok ? reply.result : reply.error;
    } catch { output.classList.add("failed"); output.textContent = "Не удалось выполнить проверку"; }
    finally { button.disabled = false; }
  });
}

bindNetworkCheck("auditNetwork", "auditResult", () => window.vpnApi.auditNetwork());
bindNetworkCheck("checkRoute", "routeResult", async () => {
  const host = document.getElementById("routeHost").value.trim();
  const reply = await window.vpnApi.checkRoute(host);
  if (!reply.ok) return reply;
  const { direct, server, rule, mode } = reply.result;
  return { ok: true, result: [host, direct ? "Напрямую" : "Через VPN", rule, server,
    mode === "proxy" ? "Системный прокси" : "TUN"].filter(Boolean).join(" · ") };
});
bindNetworkCheck("prepareGeo", "geoStatus", async () => {
  const geo = updateGeoDataValidation();
  if (geo.error) return { ok: false, error: geo.error };
  const reply = await window.vpnApi.prepareGeo(selectedRoutingMode, routingDomainsValue.split(/\r?\n/), geo.geoIPURL, geo.geoSiteURL);
  return reply.ok ? { ok: true, result: "Базы готовы" } : reply;
});

const favorites = readFavorites();
const serverCountLabel = new Intl.PluralRules("ru");
const serverNoun = { one: "сервер", few: "сервера", many: "серверов" };
const selectionNote = document.getElementById("selectionNote");
let selectedCategory = "all";
try {
  const savedSort = localStorage.getItem(sortStorageKey);
  if (sortModes.has(savedSort)) selectedSort = savedSort;
} catch { /* Keep the subscription order when storage is unavailable. */ }

const STATUS_LABEL = {
  disconnected: "Нажмите, чтобы подключиться",
  connecting: "Подключение…",
  connected: "Подключено",
  disconnecting: "Отключение…",
  reconnecting: "Связь потеряна · переподключаемся…",
};

// One-shot render hints: cards slide in after a new list, sort or category;
// pings that just came back land with a small overshoot.
let revealNextRender = false;
let pingRun = 0;
let pingStopping = false;

let pingBusy = false;
function paintPing(ping, id, arrived) {
    ping.className = "server-ping";
    const result = pingResults.get(id);
    if (result === "pending") {
      ping.textContent = "…";
      ping.classList.add("pending");
    } else if (result?.available) {
      ping.textContent = `${result.latencyMs} мс`;
      ping.classList.add(result.latencyMs >= 250 ? "critical" : result.latencyMs >= 120 ? "slow" : "good");
    } else if (result) {
      ping.textContent = "н/д";
      ping.classList.add("unavailable");
    } else {
      ping.textContent = "—";
    }
    if (result && result !== "pending" && arrived) ping.classList.add("arrived");
}

function refreshPingRows() {
  if (selectedSort === "latency" && !pingBusy) { renderServerList(); return; }
  for (const row of serverList.querySelectorAll(".server-card")) {
    paintPing(row.querySelector(".server-ping"), row.dataset.groupId, !pingBusy);
  }
}

function selectProfile(profile) {
  if (requestBusy || !["connected","disconnected"].includes(currentState)) return;
  const switching = currentState === "connected" && selectedGroupId !== profile.id;
  if (currentState === "connected" && !switching) return;
  const previous = selectedGroupId;
  selectedGroupId = profile.id;
  serverList.querySelectorAll(".server-card").forEach(row => {
    const selected = row.dataset.groupId === profile.id;
    row.classList.toggle("selected", selected);
    row.querySelector(".server-select").setAttribute("aria-pressed", String(selected));
  });
  updateSelectionNote();
  syncTrayLocations();
  if (switching) void changeConnection("switch").then(success => {
    if (!success && selectedGroupId === profile.id) {
      selectedGroupId = previous;
      syncTrayLocations();
      renderServerList();
    }
  });
}

// Native Windows menus cannot reliably display regional emoji pairs.
async function trayFlag(code) {
  if (!code) return [];
  try {
    const image = new Image();
    image.src = `assets/flags/${code}.svg`;
    await image.decode();
    const canvas = document.createElement("canvas");
    canvas.width = canvas.height = 16;
    const ctx = canvas.getContext("2d");
    ctx.drawImage(image, 0, 0, 16, 16);
    return Array.from(ctx.getImageData(0, 0, 16, 16).data);
  } catch { return []; }
}

let trayRevision = 0;
let activeTrayLocation = null;
async function syncTrayLocations() {
  const revision = ++trayRevision;
  const selected = serverProfiles.find(p => p.id === selectedGroupId);
  const display = activeTrayLocation || (selected && serverFlagAndName(selected.name));
  const title = display?.name.split("|")[0].trim() || (selected ? "Локации" : "Нет локаций");
  const entries = serverProfiles.map(profile => {
    const { name, flagCode } = serverFlagAndName(profile.name);
    const suffix = flagCode ? "  |  " + flagCode.toUpperCase() : "";
    return [profile.id, (profile === selected ? "✓  " : "　 ") + name + suffix];
  });
  const flag = await trayFlag(display?.flagCode);
  if (revision !== trayRevision) return;
  await window.vpnApi.setTrayLocations(entries, title, flag);
}

function renderServerList() {
  const reveal = revealNextRender && !reducedMotion();
  revealNextRender = false;
  serverList.replaceChildren();
  const visibleProfiles = filterServerProfiles(serverProfiles, selectedCategory, favorites);
  updateSelectionNote();
  if (!visibleProfiles.length) {
    const empty = document.createElement("div");
    empty.className = "server-list-empty";
    empty.textContent = selectedCategory === "favorites"
      ? "Нажмите на сердце рядом с пингом, чтобы добавить сервер в избранное."
      : "В подписке пока нет серверов";
    serverList.append(empty);
    return;
  }
  for (const [index, profile] of sortServerProfiles(visibleProfiles, pingResults, selectedSort).entries()) {
    const card = document.createElement("div");
    const select = document.createElement("button");
    select.type = "button";
    select.className = "server-select";
    select.setAttribute("aria-pressed", String(profile.id === selectedGroupId));
    card.className = "server-card";
    card.style.setProperty("--i", String(Math.min(index, 12)));
    if (reveal) card.classList.add("reveal");
    card.classList.toggle("auto-card", Boolean(profile.auto));
    card.dataset.groupId = profile.id;
    card.classList.toggle("selected", profile.id === selectedGroupId);
    const activeAutoGroup = profile.auto ? groupStore.activeGroup(groupState) : null;
    const autoCandidates = profile.auto ? autoProfilesFor(profile.id) : [];
    const display = serverFlagAndName(profile.name);
    const icon = document.createElement("div");
    icon.className = "server-icon";
    icon.setAttribute("aria-hidden", "true");
    if (profile.auto || profile.memberCount) {
      icon.classList.add("auto-icon");
      icon.innerHTML = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h3c5 0 7 12 12 12h3m-3-3 3 3-3 3M3 18h3c2 0 3-2 4-3m4-6c1-2 2-3 4-3h3m-3-3 3 3-3 3"/></svg>';
    } else if (display.flagCode) {
      const image = document.createElement("img");
      image.src = `assets/flags/${display.flagCode}.svg`;
      image.alt = "";
      image.addEventListener("error", () => {
        icon.classList.remove("country-flag");
        icon.replaceChildren();
        icon.textContent = display.flag;
      }, { once: true });
      icon.classList.add("country-flag");
      icon.append(image);
    } else {
      icon.textContent = display.flag;
    }
    const text = document.createElement("div"); text.className = "server-text";
    const name = document.createElement("span"); name.className = "server-name"; name.textContent = display.name;
    const meta = document.createElement("span"); meta.className = "server-meta";
    name.title = display.name;
    if (profile.auto || profile.memberCount) {
      const count = activeAutoGroup ? autoCandidates.length : (profile.memberCount ?? autoCandidates.length);
      const strategy = profile.auto ? activeAutoGroup?.name || "По задержке" : xrayStrategyLabel(profile.transport);
      meta.textContent = `${strategy} · ${count} ${serverNoun[serverCountLabel.select(count)]}`;
    } else {
      meta.textContent = profile.protocol === "hysteria" ? "Hysteria2" : `${profile.protocol.toUpperCase()} · ${profile.transport.toUpperCase()}`;
    }
    const ping = document.createElement("span");
    paintPing(ping, profile.id, false);
    text.append(name, meta);
    select.append(icon, text, ping);
    card.append(select);
    if (!profile.auto) card.append(favoriteButton(profile, display.name));
    select.addEventListener("click", () => selectProfile(profile));
    serverList.append(card);
  }
}

function updateSelectionNote() {
  const selected = serverProfiles.find(item => item.id === selectedGroupId);
  selectionNote.hidden = !selected || selectedCategory !== "favorites" || favorites.has(selectedGroupId);
  selectionNote.textContent = selectionNote.hidden ? "" : "Выбран сервер · " + selected.name;
}

function favoriteButton(profile, name) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "favorite-btn";
  button.innerHTML = '<svg viewBox="0 0 24 24" width="19" height="19" aria-hidden="true"><path d="M12 21 3.8 13C-1 7.8 5 1 10 5l2 1.8L14 5c5-4 11 2.8 6.2 8Z"/></svg>';
  function sync() {
    const active = favorites.has(profile.id);
    button.setAttribute("aria-pressed", String(active));
    button.setAttribute("aria-label", "Избранное · " + name);
    button.title = active ? "Убрать из избранного" : "Добавить в избранное";
  }
  sync();
  button.addEventListener("click", () => {
    toggleFavorite(favorites, profile.id);
    if (selectedCategory === "favorites") {
      const row = button.parentElement;
      const next = row.nextElementSibling || row.previousElementSibling;
      row.remove();
      if (!next) renderServerList();
      else updateSelectionNote();
      (next?.querySelector(".favorite-btn") || serverCategoryTabs.querySelector(".active")).focus();
    } else sync();
  });
  return button;
}

function reducedMotion() {
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

// Status text fades through: the old line fades out, the new one fades in with
// a slight grow. Many places assign textContent, so the element's own setter
// is wrapped instead of touching each of them.
(() => {
  const native = Object.getOwnPropertyDescriptor(Node.prototype, "textContent");
  let shown = native.get.call(statusText);
  let pending = null;
  let fading = null;
  Object.defineProperty(statusText, "textContent", {
    configurable: true,
    get: () => pending ?? shown,
    set(value) {
      const next = String(value ?? "");
      if (next === (pending ?? shown)) return;
      if (reducedMotion() || !statusText.isConnected) {
        pending = null; shown = next; native.set.call(statusText, next); return;
      }
      pending = next;
      if (fading) return;
      fading = statusText.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 120, easing: "ease-in", fill: "forwards" });
      fading.finished.catch(() => {}).then(() => {
        fading = null;
        if (pending === null) return;
        shown = pending; pending = null;
        native.set.call(statusText, shown);
        statusText.animate(
          [{ opacity: 0, transform: "scale(.94)" }, { opacity: 1, transform: "scale(1)" }],
          { duration: 260, easing: "cubic-bezier(.16, 1, .3, 1)", fill: "forwards" },
        );
      });
    },
  });
})();

function showConnectionError(message) {
  statusText.textContent = message || "Ошибка подключения";
  if (currentState === "disconnected") {
    statusText.dataset.failure = statusText.textContent;
  }
}

// Clear the error styling when a new status replaces the message.
new MutationObserver(() => {
  if (statusText.dataset.failure !== statusText.textContent) delete statusText.dataset.failure;
}).observe(statusText, { childList: true });

function flashPowerError() {
  powerBtn.classList.remove("error");
  void powerBtn.offsetWidth;
  powerBtn.classList.add("error");
  window.setTimeout(() => powerBtn.classList.remove("error"), 1800);
}

function updateCategoryControl() {
  for (const tab of serverCategoryTabs.querySelectorAll("[data-server-category]")) {
    const active = tab.dataset.serverCategory === selectedCategory;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
  }
}

function setSortMenuOpen(open) {
  sortMenuOpen = open;
  sortMenu.hidden = !open;
  sortBtn.setAttribute("aria-expanded", String(open));
  if (open) sortMenu.querySelector(`[data-sort-mode="${selectedSort}"]`)?.focus({ preventScroll: true });
}

function updateSortControl() {
  const labels = {
    alphabetical: "По алфавиту",
    subscription: "Как в подписке",
    latency: "По минимальной задержке",
  };
  sortBtn.title = `Сортировка: ${labels[selectedSort]}`;
  sortBtn.setAttribute("aria-label", sortBtn.title);
  for (const item of sortMenu.querySelectorAll("[data-sort-mode]")) {
    const selected = item.dataset.sortMode === selectedSort;
    item.classList.toggle("selected", selected);
    item.setAttribute("aria-checked", String(selected));
  }
}

let receivedPush = false;

function isIPv4(value) {
  const parts = String(value).split(".");
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function setIpText(label, value, mode = "") {
  ipLabel.textContent = label;
  ipValue.textContent = value.replaceAll("*", "•");
  connectionDetails.classList.remove("protected", "unavailable");
  if (mode) connectionDetails.classList.add(mode);
}

function clearConnectedLocation() {
  if (activeTrayLocation) {
    activeTrayLocation = null;
    syncTrayLocations();
  }
  connectedLocation.hidden = true;
  connectedLocationFlag.replaceChildren();
  connectedLocationFlag.classList.remove("country-flag");
  serverDetail.textContent = "";
  connectedLocationName.textContent = "";
}

function setConnectedLocation(profile) {
  if (!profile?.name) return clearConnectedLocation();
  const display = serverFlagAndName(profile.name);
  connectedLocationFlag.replaceChildren();
  connectedLocationFlag.classList.remove("country-flag");
  if (display.flagCode) {
    const image = document.createElement("img");
    image.src = `assets/flags/${display.flagCode}.svg`;
    image.alt = "";
    image.addEventListener("error", () => {
      connectedLocationFlag.classList.remove("country-flag");
      connectedLocationFlag.replaceChildren();
      connectedLocationFlag.textContent = display.flag;
    }, { once: true });
    connectedLocationFlag.classList.add("country-flag");
    connectedLocationFlag.append(image);
  } else {
    connectedLocationFlag.textContent = display.flag;
  }
  const [name, ...details] = display.name.split("|").map(part => part.trim()).filter(Boolean);
  if (details.length && /^(tcp|grpc|ws|xhttp|udp|httpupgrade)$/i.test(details.at(-1))) details.pop();
  connectedLocationName.textContent = name || display.name;
  connectedLocation.title = display.name;
  serverDetail.textContent = details.join(" · ");
  connectedLocation.hidden = false;
  activeTrayLocation = display;
  syncTrayLocations();
}

function applyAutoProfileChange(profile) {
  if (currentState !== "connected" || !profile?.name) return;
  const previousName = connectedLocationName.textContent;
  setConnectedLocation(profile);
  if (previousName && previousName !== connectedLocationName.textContent && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    connectedLocation.animate(
      [{ opacity: .35, transform: "translateY(3px)" }, { opacity: 1, transform: "translateY(0)" }],
      { duration: 380, easing: "cubic-bezier(.16, 1, .3, 1)" },
    );
  }
}

function stopIpEncryption() {
  if (encryptionTimer) window.clearInterval(encryptionTimer);
  encryptionTimer = null;
  connectionDetails.classList.remove("encrypting");
}

function startIpEncryption(label = "Шифрование IP") {
  stopIpEncryption();
  connectionDetails.classList.add("encrypting");
  ipLabel.textContent = label;
  let tick = 0;
  const source = isIPv4(directIp) ? directIp.split(".") : ["000", "000", "000", "000"];
  const renderFrame = () => {
    const hiddenParts = Math.min(4, Math.floor(tick / 3));
    ipValue.textContent = source.map((part, index) => {
      if (index >= 4 - hiddenParts) return "•••";
      return [...part].map((digit, position) => (tick + index + position) % 3 === 0 ? String(Math.floor(Math.random() * 10)) : digit).join("");
    }).join(".");
    tick += 1;
    if (tick > 13) {
      window.clearInterval(encryptionTimer);
      encryptionTimer = null;
      ipValue.textContent = "•••.•••.•••.•••";
    }
  };
  renderFrame();
  encryptionTimer = window.setInterval(renderFrame, 85);
}

function formatDuration(totalSeconds) {
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  return [hours, minutes, seconds].map(value => String(value).padStart(2, "0")).join(":");
}

function updateConnectionTime() {
  if (!connectedAt) return;
  connectionTime.textContent = formatDuration(Math.max(0, Math.floor((Date.now() - connectedAt) / 1000)));
}

function startConnectionTimer() {
  if (!connectedAt) connectedAt = Date.now();
  connectionDivider.hidden = false;
  connectionDuration.hidden = false;
  updateConnectionTime();
  if (!connectionTimer) connectionTimer = window.setInterval(updateConnectionTime, 1000);
}

function stopConnectionTimer() {
  if (connectionTimer) window.clearInterval(connectionTimer);
  connectionTimer = null;
  connectedAt = 0;
  connectionTime.textContent = "00:00:00";
  connectionDivider.hidden = true;
  connectionDuration.hidden = true;
}

function resetTrafficDisplay(show = false) {
  downloadSpeed.textContent = "0 Б/с";
  downloadMetric.title = "Получено за сеанс 0 Б";
  uploadSpeed.textContent = "0 Б/с";
  uploadMetric.title = "Отправлено за сеанс 0 Б";
  trafficStats.hidden = !show;
}

function applyTraffic(sample) {
  if (currentState !== "connected") return;
  const traffic = normalizeTraffic(sample);
  downloadSpeed.textContent = formatSpeed(traffic.downloadBps);
  downloadMetric.title = "Получено за сеанс " + formatBytes(traffic.downloadBytes);
  uploadSpeed.textContent = formatSpeed(traffic.uploadBps);
  uploadMetric.title = "Отправлено за сеанс " + formatBytes(traffic.uploadBytes);
  trafficStats.hidden = false;
}

async function requestPublicIp(masked = false) {
  const reply = await window.vpnApi.publicIp(masked);
  const value = reply.result?.ip;
  const valid = masked ? /^\d{1,3}\.\d{1,3}\.\*{3}\.\*{3}$/.test(value) : isIPv4(value);
  if (!reply.ok || !valid) throw new Error(reply.error || "IP недоступен");
  return reply.result.ip;
}

async function loadDirectIp() {
  if (directIp) return directIp;
  if (!directIpPromise) {
    directIpPromise = requestPublicIp().then(ip => {
      if (currentState !== "disconnected") return "";
      directIp = ip;
      setIpText("Ваш IP", ip);
      return ip;
    }).catch(() => {
      if (currentState === "disconnected") setIpText("Ваш IP", "IP недоступен", "unavailable");
      return "";
    }).finally(() => { directIpPromise = null; });
  }
  return directIpPromise;
}

async function loadProtectedIp() {
  try {
    const ip = await requestPublicIp(true);
    if (currentState === "connected") setIpText("Защищённый IP", ip, "protected");
  } catch {
    if (currentState === "connected") setIpText("Защищённый IP", "IP скрыт", "protected");
  }
}

let reconnectedSession = false;

function applyState(state) {
  const previousState = currentState;
  currentState = state;
  document.getElementById("routeResult").textContent = "";
  document.getElementById("auditResult").textContent = "";
  dashboard.dataset.vpnState = state;
  statusText.textContent = STATUS_LABEL[state] ?? state;

  powerBtn.classList.remove("connected", "connecting", "disconnecting");
  if (state === "connected" || state === "connecting" || state === "disconnecting") powerBtn.classList.add(state);
  if (state === "reconnecting") powerBtn.classList.add("connecting");
  powerBtn.setAttribute("aria-label", state === "connected" || state === "reconnecting" ? "Отключить VPN" : "Подключить VPN");
  if (state === "reconnecting") reconnectedSession = true;
  if (state !== "connected") clearConnectedLocation();

  if (state === "connecting" || state === "reconnecting") {
    stopConnectionTimer();
    resetTrafficDisplay();
    startIpEncryption(state === "reconnecting" ? "Переподключение" : undefined);
  } else if (state === "connected") {
    stopIpEncryption();
    setIpText("Защищённый IP", "•••.•••.•••.•••", "protected");
    if (previousState !== "connected") {
      startConnectionTimer();
      resetTrafficDisplay(true);
    }
    // The core reconnected on its own, so no connect reply will fetch the IP.
    if (reconnectedSession && !requestBusy) {
      reconnectedSession = false;
      void loadProtectedIp();
    }
  } else if (state === "disconnecting") {
    startIpEncryption("Восстановление IP");
  } else if (state === "disconnected") {
    reconnectedSession = false;
    stopIpEncryption();
    stopConnectionTimer();
    resetTrafficDisplay();
    setIpText("Ваш IP", directIp || "Определяем…");
    if (!directIp && !directIpPromise) {
      window.setTimeout(() => {
        if (currentState === "disconnected") void loadDirectIp();
      }, 350);
    }
    if (pendingSubscriptionRefresh && !requestBusy) {
      window.setTimeout(() => {
        if (currentState === "disconnected" && pendingSubscriptionRefresh) void syncSubscription("automatic");
      }, 700);
    }
  }

  powerBtn.setAttribute("aria-pressed", String(state === "connected"));
  logsState.textContent = {
    disconnected: "Ядро запущено · VPN отключён",
    connecting: "Xray устанавливает соединение",
    connected: "Туннель активен",
    disconnecting: "Туннель закрывается",
    reconnecting: "Связь потеряна, ядро переподключается",
  }[state] || "Диагностика активна";
  updatePingButton();
}

function updatePingButton() {
  updateConnectionModeControl();
  powerBtn.disabled = requestBusy
    || currentState === "connecting"
    || currentState === "disconnecting"
    || (currentState === "disconnected" && !selectedGroupId);
  pingBtn.disabled = requestBusy || !["disconnected", "connected"].includes(currentState) || serverProfiles.length === 0 || pingStopping;
  syncSubscriptionBtn.disabled = requestBusy || currentState !== "disconnected";
  manageSubscriptionsBtn.disabled = requestBusy || currentState !== "disconnected";
  groupsMenuItem.disabled = requestBusy || currentState !== "disconnected";
}

function setMenuOpen(open) {
  menuOpen = open;
  appMenu.hidden = !open;
  menuBtn.setAttribute("aria-expanded", String(open));
  if (open) logsMenuItem.focus({ preventScroll: true });
}

function logClass(line) {
  const value = line.toLowerCase();
  if (value.includes("panic") || value.includes("error") || value.includes("failed") || value.includes("ошиб")) return "error";
  if (value.includes("warn") || value.includes("reject") || value.includes("timeout")) return "warning";
  if (value.includes("passed") || value.includes("ready") || value.includes("completed") || (value.includes("connected") && !value.includes("disconnected"))) return "success";
  if (value.includes("[bridge]")) return "bridge";
  return "";
}

function updateLogsCount() {
  logsCount.textContent = `${logLineCount} строк`;
}

function showEmptyLogs() {
  logsOutput.replaceChildren();
  logLineCount = 0;
  const empty = document.createElement("div");
  empty.className = "log-empty";
  empty.textContent = "Логи пока пусты\nПопробуйте подключиться к серверу";
  logsOutput.append(empty);
  updateLogsCount();
}

function appendLogLine(value) {
  const line = String(value || "").trimEnd();
  if (!line) return;
  logsOutput.querySelector(".log-empty")?.remove();
  const shouldFollow = logsOutput.scrollHeight - logsOutput.scrollTop - logsOutput.clientHeight < 48;
  const row = document.createElement("div");
  row.className = `log-line ${logClass(line)}`.trim();
  row.textContent = line;
  logsOutput.append(row);
  logLineCount += 1;
  while (logLineCount > 1500) {
    logsOutput.firstElementChild?.remove();
    logLineCount -= 1;
  }
  updateLogsCount();
  if (shouldFollow) logsOutput.scrollTop = logsOutput.scrollHeight;
}

async function openLogs() {
  setMenuOpen(false);
  logsOverlay.hidden = false;
  logsLoading = true;
  pendingLogLines = [];
  showEmptyLogs();
  closeLogsBtn.focus({ preventScroll: true });
  const reply = await window.vpnApi.getLogs();
  if (!logsOverlay.hidden) {
    logsOutput.replaceChildren();
    logLineCount = 0;
    if (reply.ok && Array.isArray(reply.result) && reply.result.length) {
      for (const line of reply.result) appendLogLine(line);
    } else if (!reply.ok) {
      appendLogLine(`[interface] Не удалось получить логи: ${reply.error}`);
    }
    for (const line of pendingLogLines) appendLogLine(line);
    if (!logsOutput.children.length) showEmptyLogs();
    logsOutput.scrollTop = logsOutput.scrollHeight;
  }
  pendingLogLines = [];
  logsLoading = false;
}

// Connection check, as in the Android client: the computer's network, the
// server's address, a real request through it and the internet via VPN.
const diagnosticsOverlay = document.getElementById("diagnosticsOverlay");
const diagnosticsMenuItem = document.getElementById("diagnosticsMenuItem");
const diagnosticsList = document.getElementById("diagnosticsList");
const diagnosticsVerdict = document.getElementById("diagnosticsVerdict");
const diagnosticsTarget = document.getElementById("diagnosticsTarget");
const diagnosticsRetryBtn = document.getElementById("diagnosticsRetryBtn");
const closeDiagnosticsBtn = document.getElementById("closeDiagnosticsBtn");
const DIAGNOSTIC_STEPS = [
  ["network", "Сеть компьютера", "Есть ли интернет без VPN"],
  ["dns", "Адрес сервера", "Находится ли сервер по имени"],
  ["server", "Доступность сервера", "Проходит ли трафик через сервер"],
  ["vpn", "Интернет через VPN", "Работает ли подключённый туннель"],
];
let diagnosticsRun = 0;

function setDiagnosticsStep(id, state, detail) {
  const row = diagnosticsList.querySelector(`[data-step="${id}"]`);
  if (!row) return;
  row.dataset.state = state;
  row.querySelector("small").textContent = detail || (state === "running" ? "Проверяем…" : "");
}

function renderDiagnosticsVerdict(error = "") {
  const state = id => diagnosticsList.querySelector(`[data-step="${id}"]`)?.dataset.state;
  const busy = DIAGNOSTIC_STEPS.some(([id]) => ["wait", "running"].includes(state(id)));
  let tone = "busy", title = "Проверяем…", note = "Это займёт до 15 секунд";
  if (error) {
    tone = "fail"; title = "Проверка не запустилась"; note = error;
  } else if (!busy) {
    if (state("network") === "fail") {
      tone = "fail"; title = "Нет интернета"; note = "Компьютер не в сети: проверьте Wi-Fi или кабель";
    } else if (state("dns") === "fail") {
      tone = "fail"; title = "Сервер не найден"; note = "Сеть не может найти адрес сервера. Смените сеть или DNS, или обновите подписку";
    } else if (state("server") === "fail") {
      tone = "fail"; title = "Сервер недоступен"; note = "Выберите другой сервер или обновите подписку";
    } else if (state("vpn") === "fail") {
      tone = "fail"; title = "VPN не пропускает интернет"; note = "Сервер доступен, но туннель не работает. Переподключитесь";
    } else {
      tone = "ok"; title = "Сервер доступен";
      note = state("vpn") === "ok" ? "Всё работает: интернет идёт через VPN" : "Можно подключаться";
    }
  }
  diagnosticsVerdict.dataset.tone = tone;
  diagnosticsVerdict.querySelector("b").textContent = title;
  diagnosticsVerdict.querySelector("small").textContent = note;
}

async function runDiagnostics() {
  if (requestBusy || !["disconnected", "connected"].includes(currentState)) {
    renderDiagnosticsVerdict("Дождитесь окончания текущей операции и проверьте снова");
    return;
  }
  const run = ++diagnosticsRun;
  const profile = serverProfiles.find(item => item.id === selectedGroupId);
  diagnosticsTarget.textContent = profile ? `Проверяем «${serverFlagAndName(profile.name).name}» и путь до него` : "Сервер не выбран";
  diagnosticsList.replaceChildren(...DIAGNOSTIC_STEPS.map(([id, title, hint], index) => {
    const row = document.createElement("li");
    row.className = "diag-row";
    row.dataset.step = id;
    row.dataset.state = "running";
    row.style.setProperty("--i", String(index));
    const mark = document.createElement("i");
    mark.className = "diag-mark";
    const copy = document.createElement("div");
    const heading = document.createElement("strong");
    heading.textContent = title;
    const detail = document.createElement("small");
    detail.textContent = hint;
    copy.append(heading, detail);
    row.append(mark, copy);
    return row;
  }));
  renderDiagnosticsVerdict();
  requestBusy = true;
  diagnosticsRetryBtn.disabled = true;
  updatePingButton();
  try {
    const restricted = [AUTO_PROFILE_ID, AUTO_NO_RU_PROFILE_ID].includes(selectedGroupId) && groupStore.activeGroup(groupState);
    const autoIds = restricted ? autoProfilesFor(selectedGroupId).map(item => item.id) : [];
    if (restricted && !autoIds.length) {
      for (const [id] of DIAGNOSTIC_STEPS) setDiagnosticsStep(id, "skip", "Пропущено");
      renderDiagnosticsVerdict("В группе нет подходящих серверов");
      return;
    }
    const reply = await window.vpnApi.diagnose(selectedGroupId, autoIds);
    if (run !== diagnosticsRun) return;
    if (!reply.ok) {
      for (const [id] of DIAGNOSTIC_STEPS) setDiagnosticsStep(id, "skip", "Пропущено");
      renderDiagnosticsVerdict(reply.error || "Не удалось выполнить проверку");
      return;
    }
    // Steps resolve one after another so the eye can follow the path.
    for (const [index, step] of (reply.result?.steps || []).entries()) {
      if (index) await new Promise(resolve => window.setTimeout(resolve, reducedMotion() ? 0 : 140));
      if (run !== diagnosticsRun) return;
      setDiagnosticsStep(String(step.id), String(step.state), String(step.detail || ""));
    }
    renderDiagnosticsVerdict();
  } finally {
    requestBusy = false;
    diagnosticsRetryBtn.disabled = false;
    updatePingButton();
  }
}

function openDiagnostics() {
  setMenuOpen(false);
  diagnosticsOverlay.hidden = false;
  closeDiagnosticsBtn.focus({ preventScroll: true });
  void runDiagnostics();
}

async function closeDiagnostics() {
  if (diagnosticsOverlay.hidden) return;
  diagnosticsRun += 1;
  if (!reducedMotion()) {
    await diagnosticsOverlay.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 150, easing: "ease-in" }).finished;
  }
  diagnosticsOverlay.hidden = true;
  menuBtn.focus({ preventScroll: true });
}

async function closeLogs() {
  if (logsOverlay.hidden) return;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reduceMotion) {
    await logsOverlay.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 150, easing: "ease-in" }).finished;
  }
  logsOverlay.hidden = true;
  menuBtn.focus({ preventScroll: true });
}

// Subscription cards in "Управление подписками": traffic used of the limit
// and the end date, from the panel's subscription-userinfo header.
const subscriptionQuotaSlot = document.getElementById("subscriptionQuotaSlot");

function hasQuota(item) {
  return Boolean(item && (item.total || item.upload || item.download || item.expire));
}

function quotaCard(item) {
  const used = (item.upload || 0) + (item.download || 0);
  const total = item.total || 0;
  const unlimited = total === 0;
  const share = unlimited ? 1 : Math.min(1, used / total);
  const card = document.createElement("section");
  card.className = "quota-card";
  card.setAttribute("aria-label", "Остаток подписки");
  const row = document.createElement("div");
  row.className = "quota-row";
  const title = document.createElement("span");
  title.textContent = "Трафик";
  const value = document.createElement("b");
  value.textContent = unlimited ? `${used ? `${formatBytes(used)} · ` : ""}без лимита` : `${formatBytes(used)} из ${formatBytes(total)}`;
  row.append(title, value);
  const track = document.createElement("div");
  track.className = "quota-track";
  const bar = document.createElement("i");
  bar.classList.toggle("unlimited", unlimited);
  bar.classList.toggle("warning", !unlimited && share >= .85 && share < 1);
  bar.classList.toggle("exhausted", !unlimited && share >= 1);
  track.append(bar);
  const expire = document.createElement("small");
  if (!item.expire) {
    expire.textContent = "Без срока действия";
  } else {
    const endsAt = new Date(item.expire * 1000);
    const date = endsAt.toLocaleDateString("ru-RU", { day: "numeric", month: "long", year: "numeric" });
    const daysLeft = Math.ceil((endsAt.getTime() - Date.now()) / 86400000);
    if (daysLeft <= 0) {
      expire.textContent = `Подписка истекла ${date}`;
      expire.classList.add("expired");
    } else if (daysLeft <= 3) {
      expire.textContent = `Осталось ${daysLeft} ${daysLeft === 1 ? "день" : "дня"} · до ${date}`;
      expire.classList.add("warning");
    } else {
      expire.textContent = `Действует до ${date}`;
    }
  }
  card.append(row, track, expire);
  // The bar grows in from empty once the card is on screen.
  window.requestAnimationFrame(() => window.requestAnimationFrame(() => { bar.style.transform = `scaleX(${share})`; }));
  return card;
}

function renderQuota(edited) {
  subscriptionQuotaSlot.replaceChildren(...(hasQuota(edited) ? [quotaCard(edited)] : []));
}

function updateDNSControl() {
  const dohSource = subscriptionStore.activeItems(subscriptionState).find(item => item.dnsDoh);
  const dohOption = dnsSelect.querySelector('option[value="subscription-doh"]');
  if (dohOption) {
    dohOption.disabled = !dohSource;
    dohOption.textContent = dohSource ? `DoH · ${dohSource.title || subscriptionStore.displayHost(dohSource.url)}` : "DoH подписки";
  }
  dnsSelect.value = selectedDNS;
  const provider = dnsProviders.find(item => item.id === selectedDNS) || dnsProviders[0];
  const providerDetail = selectedDNS === "subscription-doh" && dohSource
    ? new URL(dohSource.dnsDoh).hostname
    : provider.detail;
  dnsDescription.textContent = `${provider.name} · ${providerDetail} · применяется внутри туннеля`;
  if (dohSource) {
    const sourceTitle = dohSource.title || subscriptionStore.displayHost(dohSource.url);
    subscriptionDohDescription.textContent = `${subscriptionStore.displayHost(dohSource.dnsDoh)} · получен из «${sourceTitle}»`;
  } else {
    subscriptionDohDescription.textContent = "Текущая подписка не предоставила заголовок dns-doh";
  }
  useSubscriptionDohBtn.disabled = !dohSource || selectedDNS === "subscription-doh";
  useSubscriptionDohBtn.textContent = !dohSource
    ? "Недоступно"
    : selectedDNS === "subscription-doh" ? "Используется" : "Использовать";
  document.getElementById("customDohFields").hidden = selectedDNS !== "custom-doh";
  customDnsFields.hidden = selectedDNS !== "custom";
  if (selectedDNS === "custom") {
    const validation = parseCustomDNS(customDNSValue);
    customDnsError.textContent = customDNSValue ? validation.error : "";
  } else {
    customDnsError.textContent = "";
  }
}

function updateRoutingControl() {
  routingModeSelect.value = selectedRoutingMode;
  const mode = routingModes.find(item => item.id === selectedRoutingMode) || routingModes[0];
  routingModeDescription.textContent = mode.detail;
  routingDomainsFields.hidden = selectedRoutingMode === "full";
  routingGeoDataFields.hidden = selectedRoutingMode === "full";
  routingDomainsInput.value = routingDomainsValue;
  geoIPURLInput.value = geoIPURLValue;
  geoSiteURLInput.value = geoSiteURLValue;
  updateGeoDataValidation();
}

function updateGeoDataValidation() {
  if (selectedRoutingMode === "full") {
    geoDataError.textContent = "";
    geoIPURLInput.removeAttribute("aria-invalid");
    geoSiteURLInput.removeAttribute("aria-invalid");
    return { geoIPURL: "", geoSiteURL: "", error: "", field: "" };
  }
  const rules = routingDomainsValue.split(/[,\s]+/).map(item => item.trim()).filter(Boolean);
  const validation = validateGeoDataSources(rules, geoIPURLValue, geoSiteURLValue);
  geoDataError.textContent = validation.error;
  geoIPURLInput.toggleAttribute("aria-invalid", validation.field === "geoip");
  geoSiteURLInput.toggleAttribute("aria-invalid", validation.field === "geosite");
  return validation;
}

async function loadDeviceInfo() {
  if (currentHWID) return;
  const reply = await window.vpnApi.deviceInfo();
  if (reply.ok && /^[0-9a-f]{64}$/i.test(reply.result?.hwid || "")) {
    currentHWID = reply.result.hwid;
    deviceHwid.textContent = currentHWID.slice(0, 6) + "…" + currentHWID.slice(-5);
    copyHwidBtn.disabled = false;
  } else {
    deviceHwid.textContent = "Недоступен";
    copyHwidBtn.disabled = true;
  }
}

async function handleClientUpdate(background = false) {
  if (updateBusy || (background && availableUpdateVersion)) return;
  updateBusy = true;
  checkUpdateBtn.disabled = true;
  if (availableUpdateVersion) {
    checkUpdateBtn.textContent = "Скачиваем…";
    appUpdateDescription.textContent = `Скачиваем подписанное обновление ${availableUpdateVersion}`;
    const reply = await window.vpnApi.installUpdate();
    if (!reply.ok) {
      appUpdateDescription.textContent = reply.error || "Не удалось установить обновление";
      checkUpdateBtn.textContent = "Повторить обновление";
      checkUpdateBtn.disabled = false;
      updateBusy = false;
    }
    return;
  }
  checkUpdateBtn.textContent = "Проверяем…";
  appUpdateDescription.textContent = "Проверяем наличие новой версии";
  const reply = await window.vpnApi.checkUpdate();
  updateBusy = false;
  checkUpdateBtn.disabled = false;
  if (!reply.ok) {
    appUpdateDescription.textContent = reply.error || "Не удалось проверить обновление";
    checkUpdateBtn.textContent = "Повторить проверку";
    return;
  }
  if (reply.result?.available && /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(reply.result.version || "")) {
    availableUpdateVersion = reply.result.version;
    menuBtn.classList.add("update-ready");
    menuBtn.setAttribute("aria-label", "Открыть меню, доступно обновление");
    menuBtn.title = "Доступно обновление " + availableUpdateVersion;
    settingsMenuItem.querySelector("small").textContent = menuBtn.title;
    appUpdateDescription.textContent = `Доступна версия ${availableUpdateVersion}`;
    checkUpdateBtn.textContent = "Обновить клиент";
  } else {
    const currentVersion = reply.result?.currentVersion || "текущая";
    appUpdateDescription.textContent = `Установлена актуальная версия ${currentVersion}`;
    checkUpdateBtn.textContent = "Проверить обновление";
  }
}

async function loadAutoStart() {
  autoStartToggle.disabled = true;
  const reply = await window.vpnApi.getAutoStart();
  if (reply.ok) {
    autoStartToggle.checked = Boolean(reply.result);
    autoStartDescription.textContent = reply.result
      ? "ShadowVPN запускается после входа в Windows"
      : "Запускать ShadowVPN после входа в систему";
  } else {
    autoStartDescription.textContent = "Не удалось проверить автозапуск";
  }
  autoStartToggle.disabled = false;
}

function openSettings() {
  setMenuOpen(false);
  settingsOverlay.hidden = false;
  updateDNSControl();
  updateRoutingControl();
  void loadDeviceInfo();
  void loadAutoStart();
  settingsOverlay.querySelector(".settings-body").scrollTop = 0;
  closeSettingsBtn.focus({ preventScroll: true });
}

async function closeSettings() {
  if (settingsOverlay.hidden) return;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reduceMotion) {
    await settingsOverlay.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 150, easing: "ease-in" }).finished;
  }
  settingsOverlay.hidden = true;
  menuBtn.focus({ preventScroll: true });
}

function persistGroups() {
  groupState = groupStore.writeState(groupState);
  renderServerList();
}

function currentEditedGroup() {
  return groupState.groups.find(group => group.id === editingGroupId) || null;
}

function renderGroupList() {
  groupsList.replaceChildren();
  for (const group of groupState.groups) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "group-list-item";
    button.classList.toggle("selected", group.id === editingGroupId);
    button.classList.toggle("active", group.id === groupState.activeGroupId);
    const name = document.createElement("strong");
    name.textContent = group.name;
    const count = groupStore.availableProfileIds(group, serverProfiles).length;
    const detail = document.createElement("small");
    detail.textContent = `${count} серверов${group.id === groupState.activeGroupId ? " · AUTO" : ""}`;
    button.append(name, detail);
    button.addEventListener("click", () => { editingGroupId = group.id; renderGroupsEditor(); });
    groupsList.append(button);
  }
}

function renderGroupHosts(group) {
  groupHosts.replaceChildren();
  const realProfiles = serverProfiles.filter(profile => !profile.auto);
  const selected = new Set(group.profileIds);
  for (const profile of realProfiles) {
    const display = serverFlagAndName(profile.name);
    const label = document.createElement("label");
    label.className = "group-host";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.checked = selected.has(profile.id);
    const copy = document.createElement("span");
    copy.className = "group-host-copy";
    const name = document.createElement("strong");
    name.textContent = `${display.flag ? `${display.flag} ` : ""}${display.name}`;
    const meta = document.createElement("small");
    meta.textContent = profile.memberCount ? xrayStrategyLabel(profile.transport) : `${profile.protocol.toUpperCase()} / ${profile.transport.toUpperCase()}`;
    copy.append(name, meta);
    label.append(checkbox, copy);
    checkbox.addEventListener("change", () => {
      const ids = new Set(group.profileIds);
      if (checkbox.checked) ids.add(profile.id); else ids.delete(profile.id);
      group.profileIds = groupStore.cleanProfileIds([...ids]);
      persistGroups();
      renderGroupsEditor();
    });
    groupHosts.append(label);
  }
  if (!realProfiles.length) {
    const empty = document.createElement("div");
    empty.className = "group-empty";
    empty.textContent = "В подписке пока нет серверов";
    groupHosts.append(empty);
  }
}

function renderGroupsEditor() {
  if (!currentEditedGroup() && groupState.groups.length) editingGroupId = groupState.groups[0].id;
  const group = currentEditedGroup();
  renderGroupList();
  groupEmpty.hidden = Boolean(group);
  groupFields.hidden = !group;
  if (!group) return;
  groupNameInput.value = group.name;
  const active = group.id === groupState.activeGroupId;
  activateGroupBtn.classList.toggle("active", active);
  activateGroupBtn.setAttribute("aria-pressed", String(active));
  groupAutoDescription.textContent = active ? "Активная группа Auto" : "Только выбранные серверы";
  const availableCount = groupStore.availableProfileIds(group, serverProfiles).length;
  groupHostCount.textContent = `${availableCount} выбрано`;
  renderGroupHosts(group);
}

function openGroups() {
  if (currentState !== "disconnected") return;
  setMenuOpen(false);
  groupsOverlay.hidden = false;
  renderGroupsEditor();
  (currentEditedGroup() ? groupNameInput : createGroupBtn).focus({ preventScroll: true });
}

async function closeGroups() {
  if (groupsOverlay.hidden) return;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reduceMotion) await groupsOverlay.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 150, easing: "ease-in" }).finished;
  groupsOverlay.hidden = true;
  menuBtn.focus({ preventScroll: true });
}

function createGroup() {
  const group = groupStore.makeGroup(groupState.groups, []);
  groupState.groups.push(group);
  if (!groupState.activeGroupId) groupState.activeGroupId = group.id;
  editingGroupId = group.id;
  persistGroups();
  renderGroupsEditor();
  groupNameInput.select();
}

function activeAutoProfileIds() {
  const group = groupStore.activeGroup(groupState);
  return group ? groupStore.availableProfileIds(group, serverProfiles) : [];
}

function isRussianRendererProfile(profile) {
  const display = serverFlagAndName(profile?.name);
  if (display.flagCode === "ru" || String(profile?.name || "").includes("🇷🇺")) return true;
  return String(display.name || "").normalize("NFKC").toLocaleLowerCase("ru-RU")
    .split(/[^\p{L}]+/u)
    .some(part => ["ru", "rus", "russia", "россия", "рф"].includes(part));
}

function xrayStrategyLabel(strategy) {
  return { leastping: "По задержке", leastload: "По нагрузке", random: "Случайный выбор", roundrobin: "По очереди" }[strategy] || "Автовыбор";
}

function autoProfilesFor(autoId) {
  const group = groupStore.activeGroup(groupState);
  const allowed = group ? new Set(groupStore.availableProfileIds(group, serverProfiles)) : null;
  return serverProfiles.filter(profile => !profile.auto
    && (!allowed || allowed.has(profile.id))
    && (autoId !== AUTO_NO_RU_PROFILE_ID || !isRussianRendererProfile(profile)));
}

function refreshAutoPingForGroup() {
  for (const autoId of [AUTO_PROFILE_ID, AUTO_NO_RU_PROFILE_ID]) {
    const values = autoProfilesFor(autoId).map(profile => pingResults.get(profile.id)).filter(result => result?.available);
    pingResults.set(autoId, values.length
      ? { id: autoId, available: true, latencyMs: Math.min(...values.map(result => result.latencyMs)) }
      : { id: autoId, available: false });
  }
}

/**
 * onStateChange (push) and getState() (poll) travel over unrelated IPC
 * channels with no ordering guarantee between them. If the user clicks
 * connect right after page load, a slow-to-resolve initial getState()
 * poll can arrive AFTER a push already reported "connected", silently
 * clobbering the UI back to a stale state. Once any push has arrived,
 * we trust pushes only and drop stale poll results.
 */
function applyPolledState(state) {
  if (receivedPush) return;
  applyState(state);
}

function applyPushedState(state) {
  receivedPush = true;
  applyState(state);
}

async function changeConnection(action = "toggle") {
  if (requestBusy || currentState === "connecting" || currentState === "disconnecting") return;
  if (action === "connect" && (currentState === "connected" || currentState === "reconnecting")) return;
  if (action === "disconnect" && currentState === "disconnected") return;
  if (action === "switch" && currentState !== "connected") return;
  if (!serverProfiles.length) { statusText.textContent = "Сначала добавьте подписку"; return; }
  const disconnecting = action === "disconnect" || (action === "toggle" && (currentState === "connected" || currentState === "reconnecting"));
  if (!disconnecting && killSwitchEnabled && (selectedConnectionMode === "proxy" || selectedRoutingMode !== "full")) {
    statusText.textContent = "Kill Switch требует TUN и весь трафик через VPN";
    openSettings();
    killSwitchToggle.focus();
    return;
  }
  const switching = action === "switch";
  const selectedIsAuto = !disconnecting && [AUTO_PROFILE_ID, AUTO_NO_RU_PROFILE_ID].includes(selectedGroupId);
  const selectedAutoGroup = selectedIsAuto ? groupStore.activeGroup(groupState) : null;
  const candidates = selectedIsAuto ? autoProfilesFor(selectedGroupId) : [];
  // An empty restriction means all servers to Go. The backend applies the no-RU filter.
  const selectedAutoProfileIds = selectedAutoGroup ? candidates.map(profile => profile.id) : [];
  if (selectedIsAuto && !candidates.length) {
    statusText.textContent = selectedAutoGroup
      ? `В группе «${selectedAutoGroup.name}» нет подходящих серверов`
      : "Для этого режима Auto нет подходящих серверов";
    if (selectedAutoGroup) openGroups();
    return;
  }
  let customDNSServers = [];
  let network;
  if (!disconnecting) {
    try { network = networkSettings(); }
    catch (error) {
      openSettings();
      networkError.textContent = statusText.textContent = error.message;
      networkError.scrollIntoView({ block: "center" });
      return;
    }
  }
  const subscriptionDoh = selectedDNS === "custom-doh" ? netInputs.customDoh.value.trim() : subscriptionStore.activeItems(subscriptionState).find(item => item.dnsDoh)?.dnsDoh || "";
  if (!disconnecting && selectedDNS === "subscription-doh" && !subscriptionDoh) {
    statusText.textContent = "В выбранной подписке нет корректного dns-doh";
    openSettings();
    return;
  }
  if (!disconnecting && selectedDNS === "custom") {
    const validation = parseCustomDNS(customDNSValue);
    if (validation.error) {
      customDnsError.textContent = validation.error;
      statusText.textContent = validation.error;
      openSettings();
      customDnsInput.focus({ preventScroll: true });
      return;
    }
    customDNSServers = validation.servers;
  }
  // One rule per line: program paths in app: rules may contain spaces.
  const directDomains = selectedRoutingMode === "full" ? [] : routingDomainsValue.split(/\r?\n/).map(item => item.trim()).filter(Boolean);
  const geoData = disconnecting
    ? { geoIPURL: "", geoSiteURL: "", error: "", field: "" }
    : updateGeoDataValidation();
  if (!disconnecting && geoData.error) {
    statusText.textContent = geoData.error;
    openSettings();
    (geoData.field === "geosite" ? geoSiteURLInput : geoIPURLInput).focus({ preventScroll: true });
    return;
  }
  requestBusy = true; powerBtn.disabled = true;
  updatePingButton();
  try {
    if (!disconnecting && !directIp) {
      await Promise.race([
        loadDirectIp(),
        new Promise(resolve => window.setTimeout(resolve, 450)),
      ]);
    }
    const reply = disconnecting
      ? await window.vpnApi.disconnect()
      : switching
        ? await window.vpnApi.switchServer(selectedGroupId, selectedDNS, customDNSServers, fragmentationEnabled, killSwitchEnabled, selectedAutoProfileIds, selectedRoutingMode, directDomains, geoData.geoIPURL, geoData.geoSiteURL, subscriptionDoh, selectedConnectionMode, autoReconnectEnabled, network)
        : await window.vpnApi.connect(selectedGroupId, selectedDNS, customDNSServers, fragmentationEnabled, killSwitchEnabled, selectedAutoProfileIds, selectedRoutingMode, directDomains, geoData.geoIPURL, geoData.geoSiteURL, subscriptionDoh, selectedConnectionMode, autoReconnectEnabled, network);
    if (!reply.ok) {
      showConnectionError(reply.error);
      if (!disconnecting) flashPowerError();
    } else if (!disconnecting) {
      setConnectedLocation(reply.result);
      void loadProtectedIp();
    }
    return reply.ok;
  } catch { showConnectionError("Не удалось связаться с ядром"); }
  finally {
    requestBusy = false;
    powerBtn.disabled = false;
    updatePingButton();
    if (disconnecting && currentState === "disconnected" && pendingSubscriptionRefresh) {
      window.setTimeout(() => void requestAutomaticSubscriptionUpdate(), 700);
    }
  }
}

powerBtn.addEventListener("click", () => void changeConnection("toggle"));

function receivePingBatch({ run, samples }) {
  if (run !== pingRun || !pingBusy || pingStopping || requestBusy || !Array.isArray(samples)) return;
  const changed = new Set();
  for (const result of samples) {
    if (pingResults.get(result.id) !== "pending") continue;
    pingResults.set(result.id, result);
    changed.add(result.id);
  }
  if (!changed.size) return;
  for (const row of serverList.querySelectorAll(".server-card")) {
    const id = row.dataset.groupId;
    if (changed.has(id)) paintPing(row.querySelector(".server-ping"), id, true);
  }
}

async function runPingTest() {
  if (pingBusy && !pingStopping) {
    const run = pingRun;
    pingStopping = true;
    updatePingButton();
    const reply = await window.vpnApi.stopPing(run);
    if (!reply.ok && pingBusy && pingRun === run) {
      pingStopping = false;
      statusText.textContent = reply.error;
      updatePingButton();
    }
    return;
  }
  if (pingBusy || requestBusy || !["disconnected", "connected"].includes(currentState) || serverProfiles.length === 0) return;
  pingBusy = true;
  pingRun = (pingRun + 1) >>> 0 || 1;
  const previous = new Map(pingResults);
  const profiles = serverProfiles;
  updatePingMethodControl();
  pingBtn.classList.add("testing");
  for (const profile of serverProfiles) pingResults.set(profile.id, "pending");
  refreshPingRows();
  updatePingButton();
  const pingLabel = selectedPingMethod === "tcp" ? "TCP" : `HTTP ${selectedPingMethod.toUpperCase()}`;
  statusText.textContent = `Проверяем ${pingLabel}-пинг серверов…`;
  try {
    const reply = await window.vpnApi.ping(selectedPingMethod, pingRun);
    if (profiles !== serverProfiles || requestBusy) return;
    if (!reply.ok) throw new Error(reply.error);
    for (const result of reply.result) pingResults.set(result.id, result);
    if (groupStore.activeGroup(groupState)) refreshAutoPingForGroup();

    const realResults = reply.result.filter(result => ![AUTO_PROFILE_ID, AUTO_NO_RU_PROFILE_ID].includes(result.id));
    const available = realResults.filter(result => result.available).length;
    statusText.textContent = `${pingLabel}-пинг проверен: ${available} из ${realResults.length} доступны`;
  } catch (error) {
    if (!requestBusy && profiles === serverProfiles) statusText.textContent = error.message || "Не удалось проверить задержку";
  } finally {
    pingBusy = false;
    pingStopping = false;
    updatePingMethodControl();
    if (profiles === serverProfiles) {
      for (const { id } of profiles) {
        if (pingResults.get(id) !== "pending") continue;
        if (previous.has(id)) pingResults.set(id, previous.get(id));
        else pingResults.delete(id);
      }
      refreshPingRows();
    }
    pingBtn.classList.remove("testing");
    updatePingButton();
  }
}

pingBtn.addEventListener("click", runPingTest);

window.vpnApi.onPing(receivePingBatch);
window.vpnApi.onStateChange(applyPushedState);
window.vpnApi.onProfileChange(applyAutoProfileChange);
window.vpnApi.onTraffic(applyTraffic);
window.vpnApi.onLog(line => {
  const value = String(line);
  if (value.includes("Go core process exited")) {
    logsState.textContent = "Go/Xray завершил работу";
    logsLiveDot.classList.add("offline");
  } else if (value.includes("Go core process started")) {
    logsLiveDot.classList.remove("offline");
  }
  if (logsOverlay.hidden) return;
  if (logsLoading) pendingLogLines.push(line);
  else appendLogLine(line);
});
window.vpnApi.onUpdateProgress(progress => {
  if (!updateBusy || !availableUpdateVersion) return;
  if (progress?.finished) {
    checkUpdateBtn.textContent = "Устанавливаем…";
    appUpdateDescription.textContent = "Проверяем подпись и запускаем установщик";
    return;
  }
  const downloaded = Number(progress?.downloaded);
  const total = Number(progress?.total);
  if (Number.isFinite(downloaded) && Number.isFinite(total) && total > 0) {
    const percent = Math.min(100, Math.round(downloaded * 100 / total));
    checkUpdateBtn.textContent = `Скачиваем ${percent}%`;
  }
});
window.vpnApi.onTrayAction(action => {
  if (typeof action === "string" && action.startsWith("location:")) {
    const profile = serverProfiles.find(p => p.id === action.slice("location:".length));
    if (profile) selectProfile(profile);
    return;
  }
  if (action === "connect" || action === "disconnect") void changeConnection(action);
});
window.vpnApi.getState().then(applyPolledState);

updateCategoryControl();
renderServerList();
updatePingButton();

// The URL is retained locally; server credentials remain inside the Go process.
const welcomeScreen = document.getElementById("welcomeScreen");
const dashboard = document.getElementById("dashboard");
const subscriptionUrl = document.getElementById("subscriptionUrl");
const subscriptionError = document.getElementById("subscriptionError");
function autoUpdateIntervalMs() {
  return (autoUpdateIntervals.find(item => item.id === selectedAutoUpdate)?.minutes || 0) * 60000;
}
function clearAutoUpdateTimer() {
  if (autoUpdateTimer !== null) window.clearTimeout(autoUpdateTimer);
  autoUpdateTimer = null;
}
function scheduleSubscriptionUpdate(delayOverride) {
  clearAutoUpdateTimer();
  const interval = autoUpdateIntervalMs();
  if (!interval) return;
  const lastSync = readLastSubscriptionSync();
  const delay = Number.isFinite(delayOverride)
    ? Math.max(1000, delayOverride)
    : Math.max(1000, lastSync ? lastSync + interval - Date.now() : interval);
  autoUpdateTimer = window.setTimeout(() => {
    autoUpdateTimer = null;
    void requestAutomaticSubscriptionUpdate();
  }, delay);
}
async function requestAutomaticSubscriptionUpdate() {
  if (currentState !== "disconnected") {
    pendingSubscriptionRefresh = true;
    return;
  }
  if (requestBusy) {
    scheduleSubscriptionUpdate(60000);
    return;
  }
  await syncSubscription("automatic");
}
function subscriptionSyncSucceeded() {
  pendingSubscriptionRefresh = false;
  writeLastSubscriptionSync();
  scheduleSubscriptionUpdate();
}
// Saved copies come from the core's local cache; only a real download counts
// as a sync, so the auto-update timer keeps its schedule after a cached load.
function cachedSourceCount(imported) {
  if (Array.isArray(imported?.sources)) return imported.sources.filter(source => !source?.error && source?.cached).length;
  return imported?.cached ? 1 : 0;
}
function finishSubscriptionLoad(imported) {
  if (cachedSourceCount(imported)) scheduleSubscriptionUpdate();
  else subscriptionSyncSucceeded();
}
// Startup reads the saved servers; the network is used only when automatic
// updates are enabled and the interval has elapsed (or nothing is saved yet).
function startupSubscriptionTrigger() {
  const interval = autoUpdateIntervalMs();
  if (!interval) return "cache";
  const lastSync = readLastSubscriptionSync();
  return lastSync && Date.now() - lastSync < interval ? "cache" : "startup";
}
function updateAutoUpdateControl() {
  autoUpdateSelect.value = selectedAutoUpdate;
  autoUpdateDescription.textContent = selectedAutoUpdate === "off"
    ? "Автоматическое обновление выключено"
    : "Работает в фоне · активный VPN не прерывается";
}
function updatePingMethodControl() {
  pingMethodSelect.value = selectedPingMethod;
  const method = pingMethods.find(item => item.id === selectedPingMethod) || pingMethods[0];
  pingMethodDescription.textContent = method.detail;
  const label = method.id === "tcp" ? "TCP-пинг" : `HTTP ${method.id.toUpperCase()}-пинг`;
  pingBtn.title = pingBusy ? "Остановить проверку" : `Измерить ${label}`;
  pingBtn.setAttribute("aria-label", pingBtn.title);
}
function validSubscriptionUrl(value) {
  return subscriptionStore.validURL(value);
}
let screenTransitionRunning = false;
async function switchScreen(from, to, focusTarget) {
  if (screenTransitionRunning || !to.hidden) return;
  screenTransitionRunning = true;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  try {
    if (!reduceMotion) {
      await from.animate([
        { opacity: 1, transform: "translateY(0) scale(1)" },
        { opacity: 0, transform: "translateY(-8px) scale(.99)" },
      ], { duration: 180, easing: "cubic-bezier(.4,0,1,1)" }).finished;
    }
    from.hidden = true;
    to.hidden = false;
    if (!reduceMotion) {
      await to.animate([
        { opacity: 0, transform: "translateY(12px) scale(.99)" },
        { opacity: 1, transform: "translateY(0) scale(1)" },
      ], { duration: 420, easing: "cubic-bezier(.16,1,.3,1)" }).finished;
    }
    focusTarget.focus({ preventScroll: true });
  } finally { screenTransitionRunning = false; }
}
function openDashboard() {
  return switchScreen(welcomeScreen, dashboard, powerBtn);
}

function normalizeImportResult(value) {
  return Array.isArray(value) ? { profiles: value, skipped: 0, sources: [] } : value;
}

function failedSubscriptionCount(imported) {
  return Array.isArray(imported?.sources) ? imported.sources.filter(source => source?.error).length : 0;
}

function applyImportedProfiles(imported, previousSelection = selectedGroupId) {
  if (!Array.isArray(imported?.profiles) || !imported.profiles.length) throw new Error("В подписках нет серверов");
  serverProfiles = imported.profiles;
  groupState = groupStore.writeState(groupState);
  selectedGroupId = serverProfiles.some(profile => profile.id === previousSelection) ? previousSelection : serverProfiles[0].id;
  syncTrayLocations();
  pingResults.clear();
  revealNextRender = true;
  renderServerList();
}

async function requestSubscriptionList(state, trigger) {
  const urls = state.items.map(item => item.url);
  if (!urls.length) throw new Error("Сначала добавьте подписку");
  const filters = state.items.map(item => item.excludeDuplicates === true);
  const reply = await window.vpnApi.importSubscriptions(urls, trigger, filters);
  if (!reply.ok) throw new Error(reply.error);
  return normalizeImportResult(reply.result);
}

function activeSubscriptionState(state = subscriptionState) {
  return { items: subscriptionStore.activeItems(state) };
}

function stateWithImportedMetadata(state, requestedState, imported) {
  let next = state;
  if (Array.isArray(imported?.sources)) {
    for (const source of imported.sources) {
      const item = requestedState.items[source?.index];
      if (item && !source?.error && source?.metadata) next = subscriptionStore.updateMetadata(next, item.id, source.metadata);
    }
  } else if (requestedState.items.length === 1 && imported?.metadata) {
    next = subscriptionStore.updateMetadata(next, requestedState.items[0].id, imported.metadata);
  }
  return next;
}

function subscriptionDisplayName(item) {
  return item?.title || subscriptionStore.displayHost(item?.url);
}

async function importSubscriptionList(state, trigger) {
  const imported = await requestSubscriptionList(state, trigger);
  applyImportedProfiles(imported);
  return imported;
}

async function importSubscription(trigger = "manual") {
  if (requestBusy) return;
  const value = subscriptionUrl.value.trim();
  if (!validSubscriptionUrl(value)) {
    subscriptionError.textContent = "Введите корректную HTTPS-ссылку на подписку";
    subscriptionUrl.setAttribute("aria-invalid", "true"); subscriptionUrl.focus(); return;
  }
  requestBusy = true;
  const button = document.querySelector(".subscription-submit");
  button.disabled = true; subscriptionUrl.disabled = true;
  button.textContent = "Загружаем серверы…"; subscriptionError.textContent = "";
  try {
    const reply = await window.vpnApi.importSubscription(value, trigger);
    if (!reply.ok) throw new Error(reply.error);
    const imported = normalizeImportResult(reply.result);
    applyImportedProfiles(imported, "");
    const added = subscriptionStore.addItem(subscriptionState, value);
    if (added.error && !subscriptionState.items.some(item => item.url === value)) throw new Error(added.error);
    const importedItem = added.item || subscriptionState.items.find(item => item.url === value);
    if (importedItem) {
      const baseState = added.error ? subscriptionState : added.state;
      subscriptionState = subscriptionStore.writeState(stateWithImportedMetadata(baseState, { items: [importedItem] }, imported));
      editingSubscriptionId = importedItem.id;
      updateDNSControl();
    }
    if (imported?.skipped > 0) statusText.textContent = `Подписка загружена · пропущено: ${imported.skipped}`;
    subscriptionSyncSucceeded();
    await openDashboard();
    void loadDirectIp();
    if (trigger === "startup" && pingOnOpenEnabled) {
      window.setTimeout(() => void runPingTest(), 450);
    }
  } catch (e) { subscriptionError.textContent = e.message || "Ошибка импорта подписки"; }
  finally { requestBusy = false; button.disabled = false; subscriptionUrl.disabled = false; button.textContent = "Добавить подписку"; updatePingButton(); }
}

async function syncSubscription(trigger = "manual") {
  if (requestBusy || currentState !== "disconnected") return;
  if (!subscriptionState.items.length) {
    statusText.textContent = "Подписки не найдены";
    await switchScreen(dashboard, welcomeScreen, subscriptionUrl);
    return;
  }

  if (trigger === "manual") setMenuOpen(false);
  requestBusy = true;
  powerBtn.disabled = true;
  syncSubscriptionBtn.classList.add("syncing");
  updatePingButton();
  statusText.textContent = trigger === "automatic" ? "Автоматически обновляем подписки…" : "Синхронизируем подписки…";
  try {
    const requestedState = activeSubscriptionState();
    const imported = await importSubscriptionList(requestedState, trigger);
    subscriptionState = subscriptionStore.writeState(stateWithImportedMetadata(subscriptionState, requestedState, imported));
    updateDNSControl();
    const serverCount = serverProfiles.filter(profile => !profile.auto).length;
    const failed = failedSubscriptionCount(imported);
    const cached = cachedSourceCount(imported);
    if (cached) {
      statusText.textContent = `Не удалось обновить · показаны сохранённые серверы (${serverCount})`;
      scheduleSubscriptionUpdate(trigger === "automatic" ? 300000 : undefined);
    } else {
      statusText.textContent = `Подписки синхронизированы · ${serverCount} серверов${failed ? ` · ошибок: ${failed}` : ""}${imported.skipped ? ` · пропущено: ${imported.skipped}` : ""}`;
      subscriptionSyncSucceeded();
    }
  } catch (error) {
    statusText.textContent = error.message || "Не удалось обновить подписку";
    scheduleSubscriptionUpdate(trigger === "automatic" ? 300000 : undefined);
  } finally {
    requestBusy = false;
    powerBtn.disabled = false;
    syncSubscriptionBtn.classList.remove("syncing");
    updatePingButton();
  }
}

async function importSavedSubscriptions() {
  if (!subscriptionState.items.length || requestBusy) return;
  subscriptionUrl.value = subscriptionState.items[0].url;
  requestBusy = true;
  const button = document.querySelector(".subscription-submit");
  button.disabled = true;
  subscriptionUrl.disabled = true;
  button.textContent = "Загружаем серверы…";
  subscriptionError.textContent = "";
  let shouldConnect = false;
  try {
    let restoredAll = false;
    let imported;
    let requestedState = activeSubscriptionState();
    const trigger = startupSubscriptionTrigger();
    try {
      imported = await importSubscriptionList(requestedState, trigger);
    } catch (error) {
      if (!subscriptionState.activeId) throw error;
      const allSubscriptions = { ...subscriptionState, activeId: "" };
      requestedState = activeSubscriptionState(allSubscriptions);
      imported = await importSubscriptionList(requestedState, trigger);
      subscriptionState = subscriptionStore.writeState(allSubscriptions);
      restoredAll = true;
    }
    subscriptionState = subscriptionStore.writeState(stateWithImportedMetadata(subscriptionState, requestedState, imported));
    updateDNSControl();
    const failed = failedSubscriptionCount(imported);
    if (restoredAll) statusText.textContent = "Выбранная подписка недоступна · показаны все доступные";
    else if (failed) statusText.textContent = `Подписки загружены частично · недоступно: ${failed}`;
    else if (trigger !== "cache" && cachedSourceCount(imported)) statusText.textContent = "Нет связи с сервером подписки · показаны сохранённые серверы";
    if (trigger !== "cache" && cachedSourceCount(imported)) scheduleSubscriptionUpdate(300000);
    else finishSubscriptionLoad(imported);
    await openDashboard();
    void loadDirectIp();
    shouldConnect = autoConnectToggle.checked && !restoredAll;
    if (pingOnOpenEnabled) window.setTimeout(() => void runPingTest(), 450);
  } catch (error) {
    subscriptionError.textContent = error.message || "Ошибка импорта подписок";
  } finally {
    requestBusy = false;
    button.disabled = false;
    subscriptionUrl.disabled = false;
    button.textContent = "Добавить подписку";
    updatePingButton();
  }
  if (shouldConnect) void changeConnection("connect");
}

function currentEditedSubscription() {
  return subscriptionState.items.find(item => item.id === editingSubscriptionId) || null;
}

function renderSubscriptionManager() {
  const edited = currentEditedSubscription();
  subscriptionsList.replaceChildren();

  const allButton = document.createElement("button");
  allButton.type = "button";
  allButton.className = "subscription-list-item subscription-all-item";
  allButton.classList.toggle("selected", !subscriptionState.activeId);
  const allName = document.createElement("strong");
  allName.textContent = "Все подписки";
  const allDetail = document.createElement("small");
  allDetail.textContent = `${subscriptionState.items.length} ${subscriptionState.items.length === 1 ? "источник" : "источников"} · общий список`;
  allButton.append(allName, allDetail);
  allButton.addEventListener("click", () => { void selectSubscriptionScope(""); });
  subscriptionsList.append(allButton);

  subscriptionState.items.forEach((item, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "subscription-list-item";
    button.classList.toggle("selected", item.id === subscriptionState.activeId);
    button.classList.toggle("editing", item.id === editingSubscriptionId);
    const name = document.createElement("strong");
    name.textContent = subscriptionDisplayName(item);
    const detail = document.createElement("small");
    detail.textContent = `${item.id === subscriptionState.activeId ? "Только эта · " : ""}Подписка ${index + 1}`;
    button.append(name, detail);
    button.addEventListener("click", () => {
      void selectSubscriptionScope(item.id);
    });
    subscriptionsList.append(button);
  });

  const showForm = addingSubscription || Boolean(edited);
  subscriptionEditorForm.hidden = !showForm;
  subscriptionScopeOverview.hidden = showForm;
  subscriptionEditorTitle.textContent = edited ? subscriptionDisplayName(edited) : "Новая подписка";
  subscriptionEditorHint.textContent = edited
    ? (edited.id === subscriptionState.activeId ? "В списке серверов показана только эта подписка" : "Серверы этой подписки входят в общий список")
    : "Добавьте HTTPS-ссылку";
  managedSubscriptionUrl.value = edited?.url || "";
  excludeDuplicates.checked = edited?.excludeDuplicates === true;
  managedSubscriptionUrl.removeAttribute("aria-invalid");
  managedSubscriptionError.textContent = "";
  const hasMetadata = Boolean(edited?.supportUrl || edited?.dnsDoh);
  subscriptionMetadata.hidden = !hasMetadata;
  subscriptionSupportBtn.hidden = !edited?.supportUrl;
  subscriptionSupportBtn.dataset.url = edited?.supportUrl || "";
  subscriptionDohInfo.hidden = !edited?.dnsDoh;
  subscriptionDohInfo.textContent = edited?.dnsDoh ? new URL(edited.dnsDoh).hostname : "";
  removeSubscriptionBtn.hidden = !edited;
  saveSubscriptionBtn.textContent = edited ? "Сохранить" : "Добавить подписку";
  renderQuota(addingSubscription ? null : edited);
  addSubscriptionBtn.disabled = requestBusy || subscriptionState.items.length >= subscriptionStore.maxSubscriptions;
}

function openSubscriptions() {
  if (requestBusy || currentState !== "disconnected") return;
  setMenuOpen(false);
  addingSubscription = false;
  editingSubscriptionId = subscriptionState.activeId || "";
  subscriptionsOverlay.hidden = false;
  renderSubscriptionManager();
  subscriptionsList.querySelector(".selected")?.focus({ preventScroll: true });
}

async function closeSubscriptions() {
  if (subscriptionsOverlay.hidden || requestBusy) return;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reduceMotion) await subscriptionsOverlay.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 150, easing: "ease-in" }).finished;
  subscriptionsOverlay.hidden = true;
  menuBtn.focus({ preventScroll: true });
}

function setSubscriptionEditorBusy(busy) {
  managedSubscriptionUrl.disabled = busy;
  excludeDuplicates.disabled = busy;
  saveSubscriptionBtn.disabled = busy;
  removeSubscriptionBtn.disabled = busy;
  addSubscriptionBtn.disabled = busy || subscriptionState.items.length >= subscriptionStore.maxSubscriptions;
  for (const button of subscriptionsList.querySelectorAll("button")) button.disabled = busy;
}

async function selectSubscriptionScope(activeId) {
  if (requestBusy || currentState !== "disconnected") return;
  const targetId = subscriptionState.items.some(item => item.id === activeId) ? activeId : "";
  addingSubscription = false;
  editingSubscriptionId = targetId;
  renderSubscriptionManager();
  if (targetId === subscriptionState.activeId) return;

  const changedState = { ...subscriptionState, activeId: targetId, selectedId: targetId || subscriptionState.selectedId };
  requestBusy = true;
  setSubscriptionEditorBusy(true);
  statusText.textContent = targetId ? "Загружаем выбранную подписку…" : "Объединяем все подписки…";
  updatePingButton();
  try {
    const requestedState = activeSubscriptionState(changedState);
    const imported = await requestSubscriptionList(requestedState, "cache");
    applyImportedProfiles(imported);
    subscriptionState = subscriptionStore.writeState(stateWithImportedMetadata(changedState, requestedState, imported));
    updateDNSControl();
    renderSubscriptionManager();
    finishSubscriptionLoad(imported);
    const count = serverProfiles.filter(profile => !profile.auto).length;
    const failed = failedSubscriptionCount(imported);
    statusText.textContent = targetId
      ? `Выбрана подписка · ${count} серверов`
      : `Все подписки · ${count} серверов${failed ? ` · недоступно: ${failed}` : ""}`;
  } catch (error) {
    managedSubscriptionError.textContent = error.message || "Не удалось переключить подписку";
    statusText.textContent = managedSubscriptionError.textContent;
  } finally {
    requestBusy = false;
    setSubscriptionEditorBusy(false);
    updatePingButton();
  }
}

async function saveManagedSubscription() {
  if (requestBusy || currentState !== "disconnected") return;
  const value = managedSubscriptionUrl.value.trim();
  const edited = currentEditedSubscription();
  const changed = edited
    ? subscriptionStore.updateItem(subscriptionState, edited.id, value, excludeDuplicates.checked)
    : subscriptionStore.addItem(subscriptionState, value, excludeDuplicates.checked);
  if (changed.error) {
    managedSubscriptionError.textContent = changed.error;
    managedSubscriptionUrl.setAttribute("aria-invalid", "true");
    managedSubscriptionUrl.focus();
    return;
  }

  requestBusy = true;
  setSubscriptionEditorBusy(true);
  managedSubscriptionError.textContent = "Проверяем подписку…";
  updatePingButton();
  try {
    const changedId = edited?.id || changed.item.id;
    const changedIsVisible = !changed.state.activeId || changed.state.activeId === changedId;
    const requestedState = changedIsVisible
      ? activeSubscriptionState(changed.state)
      : { items: changed.state.items.filter(item => item.id === changedId) };
    const sourceIndex = changed.state.activeId ? 0 : changed.state.items.findIndex(item => item.id === changedId);
    // A filter change can reuse the raw feed even when the source is offline.
    const filterOnly = edited?.url === value && edited.excludeDuplicates !== excludeDuplicates.checked;
    const imported = await requestSubscriptionList(requestedState, edited && !filterOnly ? "manual" : "cache");
    const sourceError = imported.sources?.find(source => source.index === sourceIndex)?.error;
    if (sourceError) throw new Error(sourceError);
    if (changedIsVisible) applyImportedProfiles(imported);
    subscriptionState = subscriptionStore.writeState(stateWithImportedMetadata(changed.state, requestedState, imported));
    updateDNSControl();
    addingSubscription = false;
    editingSubscriptionId = changedId;
    subscriptionUrl.value = subscriptionState.items[0]?.url || "";
    renderSubscriptionManager();
    finishSubscriptionLoad(imported);
    const failed = failedSubscriptionCount(imported);
    statusText.textContent = `${edited ? "Подписка обновлена" : "Подписка добавлена"}${failed ? ` · недоступно других: ${failed}` : ""}`;
  } catch (error) {
    managedSubscriptionError.textContent = error.message || "Не удалось загрузить подписку";
    managedSubscriptionUrl.setAttribute("aria-invalid", "true");
  } finally {
    requestBusy = false;
    setSubscriptionEditorBusy(false);
    updatePingButton();
  }
}

async function removeManagedSubscription() {
  const edited = currentEditedSubscription();
  if (!edited || requestBusy || currentState !== "disconnected") return;
  const changedState = subscriptionStore.removeItem(subscriptionState, edited.id);
  if (!changedState.items.length) {
    subscriptionState = subscriptionStore.writeState(changedState);
    editingSubscriptionId = "";
    serverProfiles = [];
    selectedGroupId = "";
    syncTrayLocations();
    pingResults.clear();
    subscriptionUrl.value = "";
    renderServerList();
    await closeSubscriptions();
    await switchScreen(dashboard, welcomeScreen, subscriptionUrl);
    return;
  }

  requestBusy = true;
  setSubscriptionEditorBusy(true);
  managedSubscriptionError.textContent = "Обновляем список серверов…";
  updatePingButton();
  try {
    const requestedState = activeSubscriptionState(changedState);
    const imported = await requestSubscriptionList(requestedState, "cache");
    applyImportedProfiles(imported);
    subscriptionState = subscriptionStore.writeState(stateWithImportedMetadata(changedState, requestedState, imported));
    updateDNSControl();
    addingSubscription = false;
    editingSubscriptionId = subscriptionState.activeId || "";
    subscriptionUrl.value = subscriptionState.items[0].url;
    renderSubscriptionManager();
    finishSubscriptionLoad(imported);
    const failed = failedSubscriptionCount(imported);
    statusText.textContent = `Подписка удалена${failed ? ` · недоступно: ${failed}` : ""}`;
  } catch (error) {
    managedSubscriptionError.textContent = error.message || "Не удалось обновить список серверов";
  } finally {
    requestBusy = false;
    setSubscriptionEditorBusy(false);
    updatePingButton();
  }
}

document.getElementById("subscriptionForm").addEventListener("submit", event => { event.preventDefault(); void importSubscription("manual"); });
async function startWithSavedSubscriptions() {
  await loadSubscriptionVault();
  subscriptionState = subscriptionStore.readState();
  editingSubscriptionId = subscriptionState.selectedId;
  updateDNSControl();
  if (subscriptionState.items.length) void importSavedSubscriptions();
}
void startWithSavedSubscriptions();
// A crashed or hung core is replaced by the desktop shell; the new process has
// no servers yet, so hand it the saved copy without touching the network.
async function reloadAfterCoreRestart(attempt = 0) {
  if (!serverProfiles.length || !subscriptionState.items.length) return;
  if (requestBusy) {
    if (attempt < 20) window.setTimeout(() => void reloadAfterCoreRestart(attempt + 1), 500);
    return;
  }
  requestBusy = true;
  try {
    const imported = await requestSubscriptionList(activeSubscriptionState(), "cache");
    applyImportedProfiles(imported);
    statusText.textContent = "Ядро перезапущено после сбоя · сеть очищена";
  } catch (error) {
    statusText.textContent = error.message || "Ядро перезапущено · обновите подписку";
  } finally {
    requestBusy = false;
    updatePingButton();
  }
}
window.vpnApi.onCoreRestart(() => {
  window.setTimeout(() => void reloadAfterCoreRestart(), 400);
});
subscriptionUrl.addEventListener("input", () => {
  subscriptionError.textContent = "";
  subscriptionUrl.removeAttribute("aria-invalid");
});
menuBtn.addEventListener("click", event => {
  event.stopPropagation();
  if (!menuOpen) setSortMenuOpen(false);
  setMenuOpen(!menuOpen);
});
sortBtn.addEventListener("click", event => {
  event.stopPropagation();
  if (!sortMenuOpen) setMenuOpen(false);
  setSortMenuOpen(!sortMenuOpen);
});
sortMenu.addEventListener("click", event => {
  const item = event.target.closest("[data-sort-mode]");
  if (!item) return;
  selectedSort = sortModes.has(item.dataset.sortMode) ? item.dataset.sortMode : "subscription";
  try { localStorage.setItem(sortStorageKey, selectedSort); } catch { /* Keep it for this session. */ }
  setSortMenuOpen(false);
  updateSortControl();
  revealNextRender = true;
  renderServerList();
  const hasResults = [...pingResults.values()].some(result => result && result !== "pending");
  if (selectedSort === "latency" && !hasResults) void runPingTest();
});
serverCategoryTabs.addEventListener("click", event => {
  const tab = event.target.closest("[data-server-category]");
  if (!tab) return;
  selectedCategory = tab.dataset.serverCategory;
  updateCategoryControl();
  revealNextRender = true;
  renderServerList();
  updatePingButton();
});
serverCategoryTabs.addEventListener("keydown", event => {
  if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key)) return;
  event.preventDefault();
  const tabs = serverCategoryTabs.querySelectorAll("[role=tab]");
  const tab = event.key === "Home" ? tabs[0] : event.key === "End" ? tabs[1] : serverCategoryTabs.querySelector("[role=tab]:not(.active)");
  tab.focus();
  tab.click();
});
logsMenuItem.addEventListener("click", openLogs);
diagnosticsMenuItem.addEventListener("click", openDiagnostics);
syncSubscriptionBtn.addEventListener("click", () => { void syncSubscription("manual"); });
settingsMenuItem.addEventListener("click", openSettings);
groupsMenuItem.addEventListener("click", openGroups);
createGroupBtn.addEventListener("click", createGroup);
groupNameInput.addEventListener("input", () => {
  const group = currentEditedGroup();
  if (!group) return;
  group.name = groupNameInput.value.slice(0, 40);
  groupState = groupStore.writeState(groupState);
  renderGroupList();
  renderServerList();
});
groupNameInput.addEventListener("blur", () => {
  const group = currentEditedGroup();
  if (!group) return;
  group.name = groupStore.cleanName(group.name);
  persistGroups();
  renderGroupsEditor();
});
activateGroupBtn.addEventListener("click", () => {
  const group = currentEditedGroup();
  if (!group) return;
  groupState.activeGroupId = groupState.activeGroupId === group.id ? "" : group.id;
  persistGroups();
  refreshAutoPingForGroup();
  renderServerList();
  renderGroupsEditor();
});
deleteGroupBtn.addEventListener("click", () => {
  const group = currentEditedGroup();
  if (!group) return;
  groupState.groups = groupState.groups.filter(item => item.id !== group.id);
  if (groupState.activeGroupId === group.id) groupState.activeGroupId = "";
  editingGroupId = groupState.groups[0]?.id || "";
  persistGroups();
  refreshAutoPingForGroup();
  renderServerList();
  renderGroupsEditor();
});
groupSelectAllBtn.addEventListener("click", () => {
  const group = currentEditedGroup();
  if (!group) return;
  group.profileIds = serverProfiles.filter(profile => !profile.auto).map(profile => profile.id);
  persistGroups();
  renderGroupsEditor();
});
groupClearBtn.addEventListener("click", () => {
  const group = currentEditedGroup();
  if (!group) return;
  group.profileIds = [];
  persistGroups();
  renderGroupsEditor();
});
dnsSelect.addEventListener("change", () => {
  selectedDNS = writeDNS(dnsSelect.value);
  updateDNSControl();
  if (selectedDNS === "custom") customDnsInput.focus({ preventScroll: true });
});
useSubscriptionDohBtn.addEventListener("click", () => {
  const dohSource = subscriptionStore.activeItems(subscriptionState).find(item => item.dnsDoh);
  if (!dohSource) return;
  selectedDNS = writeDNS("subscription-doh");
  updateDNSControl();
});
customDnsInput.addEventListener("input", () => {
  customDNSValue = writeCustomDNS(customDnsInput.value);
  const validation = parseCustomDNS(customDNSValue);
  customDnsError.textContent = customDNSValue ? validation.error : "";
  customDnsInput.toggleAttribute("aria-invalid", Boolean(validation.error && customDNSValue));
});
fragmentationToggle.addEventListener("change", () => {
  fragmentationEnabled = writeFragmentation(fragmentationToggle.checked);
});
killSwitchToggle.addEventListener("change", () => {
  killSwitchEnabled = writeKillSwitch(killSwitchToggle.checked);
});
closeToTrayToggle.addEventListener("change", () => {
  closeToTrayEnabled = writeCloseToTray(closeToTrayToggle.checked);
  void window.vpnApi.setCloseToTray(closeToTrayEnabled);
});
autoReconnectToggle.addEventListener("change", () => {
  autoReconnectEnabled = writeAutoReconnect(autoReconnectToggle.checked);
});
function updateConnectionModeControl() {
  for (const input of connectionModeSelect.querySelectorAll("input")) {
    input.checked = input.value === selectedConnectionMode;
    input.disabled = currentState !== "disconnected" || requestBusy;
  }
  const mode = connectionModes.find(item => item.id === selectedConnectionMode) || connectionModes[0];
  connectionModeDescription.textContent = currentState === "disconnected"
    ? mode.detail : "Чтобы сменить режим, сначала отключитесь";
  serversHeading.textContent = mode.name;
}
connectionModeSelect.addEventListener("change", event => {
  selectedConnectionMode = writeConnectionMode(event.target.value);
  updateConnectionModeControl();
});
routingModeSelect.addEventListener("change", () => {
  selectedRoutingMode = writeRoutingMode(routingModeSelect.value);
  updateRoutingControl();
  if (selectedRoutingMode !== "full") routingDomainsInput.focus({ preventScroll: true });
});
routingDomainsInput.addEventListener("input", () => {
  routingDomainsValue = writeRoutingDomains(routingDomainsInput.value);
  updateGeoDataValidation();
});
geoIPURLInput.addEventListener("input", () => {
  geoIPURLValue = writeGeoIPURL(geoIPURLInput.value);
  updateGeoDataValidation();
});
geoSiteURLInput.addEventListener("input", () => {
  geoSiteURLValue = writeGeoSiteURL(geoSiteURLInput.value);
  updateGeoDataValidation();
});
autoStartToggle.addEventListener("change", async () => {
  const requested = autoStartToggle.checked;
  autoStartToggle.disabled = true;
  autoStartDescription.textContent = requested ? "Добавляем задачу запуска Windows…" : "Удаляем задачу запуска Windows…";
  const reply = await window.vpnApi.setAutoStart(requested);
  if (!reply.ok) {
    autoStartToggle.checked = !requested;
    autoStartDescription.textContent = reply.error || "Не удалось изменить автозапуск";
  } else {
    autoStartDescription.textContent = requested
      ? "ShadowVPN запускается после входа в Windows"
      : "Запускать ShadowVPN после входа в систему";
  }
  autoStartToggle.disabled = false;
});
pingOnOpenToggle.addEventListener("change", () => {
  pingOnOpenEnabled = writePingOnOpen(pingOnOpenToggle.checked);
});
autoUpdateSelect.addEventListener("change", () => {
  selectedAutoUpdate = writeAutoUpdate(autoUpdateSelect.value);
  pendingSubscriptionRefresh = false;
  updateAutoUpdateControl();
  scheduleSubscriptionUpdate();
});
pingMethodSelect.addEventListener("change", () => {
  selectedPingMethod = writePingMethod(pingMethodSelect.value);
  pingResults.clear();
  updatePingMethodControl();
  renderServerList();
});
copyHwidBtn.addEventListener("click", async () => {
  if (!currentHWID) return;
  try { await navigator.clipboard.writeText(currentHWID); }
  catch {
    const area = document.createElement("textarea");
    area.value = currentHWID;
    document.body.append(area);
    area.select();
    document.execCommand("copy");
    area.remove();
  }
  copyHwidBtn.textContent = "Скопировано";
  window.setTimeout(() => { copyHwidBtn.textContent = "Копировать"; }, 1200);
});
checkUpdateBtn.addEventListener("click", () => { void handleClientUpdate(); });
manageSubscriptionsBtn.addEventListener("click", openSubscriptions);
addSubscriptionBtn.addEventListener("click", () => {
  if (requestBusy || subscriptionState.items.length >= subscriptionStore.maxSubscriptions) return;
  addingSubscription = true;
  editingSubscriptionId = "";
  renderSubscriptionManager();
  managedSubscriptionUrl.focus({ preventScroll: true });
});
subscriptionEditorForm.addEventListener("submit", event => {
  event.preventDefault();
  void saveManagedSubscription();
});
managedSubscriptionUrl.addEventListener("input", () => {
  managedSubscriptionError.textContent = "";
  managedSubscriptionUrl.removeAttribute("aria-invalid");
});
subscriptionSupportBtn.addEventListener("click", async () => {
  const url = subscriptionSupportBtn.dataset.url || "";
  if (!url) return;
  const reply = await window.vpnApi.openExternalURL(url);
  if (!reply.ok) managedSubscriptionError.textContent = reply.error || "Не удалось открыть ссылку поддержки";
});
removeSubscriptionBtn.addEventListener("click", () => { void removeManagedSubscription(); });
closeSubscriptionsBtn.addEventListener("click", () => { void closeSubscriptions(); });
subscriptionsOverlay.addEventListener("click", event => { if (event.target === subscriptionsOverlay) void closeSubscriptions(); });
closeLogsBtn.addEventListener("click", closeLogs);
closeDiagnosticsBtn.addEventListener("click", closeDiagnostics);
diagnosticsOverlay.addEventListener("click", event => { if (event.target === diagnosticsOverlay) closeDiagnostics(); });
diagnosticsRetryBtn.addEventListener("click", () => void runDiagnostics());
logsOverlay.addEventListener("click", event => { if (event.target === logsOverlay) closeLogs(); });
closeSettingsBtn.addEventListener("click", closeSettings);
settingsOverlay.addEventListener("click", event => { if (event.target === settingsOverlay) closeSettings(); });
closeGroupsBtn.addEventListener("click", closeGroups);
groupsOverlay.addEventListener("click", event => { if (event.target === groupsOverlay) closeGroups(); });
copyLogsBtn.addEventListener("click", async () => {
  const text = [...logsOutput.querySelectorAll(".log-line")].map(row => row.textContent).join("\n");
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    copyLogsBtn.textContent = "Скопировано";
  } catch {
    const area = document.createElement("textarea");
    area.value = text;
    document.body.append(area);
    area.select();
    document.execCommand("copy");
    area.remove();
    copyLogsBtn.textContent = "Скопировано";
  }
  window.setTimeout(() => { copyLogsBtn.textContent = "Копировать"; }, 1200);
});
clearLogsBtn.addEventListener("click", async () => {
  const reply = await window.vpnApi.clearLogs();
  if (reply.ok) showEmptyLogs();
  else appendLogLine(`[interface] Не удалось очистить логи: ${reply.error}`);
});
document.addEventListener("click", event => {
  if (menuOpen && !event.target.closest(".menu-anchor")) setMenuOpen(false);
  if (sortMenuOpen && !event.target.closest(".sort-anchor")) setSortMenuOpen(false);
});
document.addEventListener("keydown", event => {
  if (event.key !== "Escape") return;
  if (!settingsOverlay.hidden) closeSettings();
  else if (!groupsOverlay.hidden) closeGroups();
  else if (!subscriptionsOverlay.hidden) void closeSubscriptions();
  else if (!logsOverlay.hidden) closeLogs();
  else if (!diagnosticsOverlay.hidden) closeDiagnostics();
  else if (menuOpen) setMenuOpen(false);
  else if (sortMenuOpen) setSortMenuOpen(false);
});
document.getElementById("subscriptionHelp").addEventListener("click", () => {
  const hint = document.getElementById("subscriptionHint");
  hint.hidden = !hint.hidden;
});

for (const provider of dnsProviders) {
  const option = document.createElement("option");
  option.value = provider.id;
  option.textContent = `${provider.name} · ${provider.detail}`;
  dnsSelect.append(option);
}
for (const interval of autoUpdateIntervals) {
  const option = document.createElement("option");
  option.value = interval.id;
  option.textContent = interval.name;
  autoUpdateSelect.append(option);
}
for (const method of pingMethods) {
  const option = document.createElement("option");
  option.value = method.id;
  option.textContent = method.name;
  pingMethodSelect.append(option);
}
for (const mode of routingModes) {
  const option = document.createElement("option");
  option.value = mode.id;
  option.textContent = mode.name;
  routingModeSelect.append(option);
}
customDnsInput.value = customDNSValue;
selectedRoutingMode = readRoutingMode();
routingDomainsValue = readRoutingDomains();
geoIPURLValue = readGeoIPURL();
geoSiteURLValue = readGeoSiteURL();
fragmentationToggle.checked = fragmentationEnabled;
killSwitchToggle.checked = killSwitchEnabled;
pingOnOpenToggle.checked = pingOnOpenEnabled;
closeToTrayToggle.checked = closeToTrayEnabled;
autoReconnectToggle.checked = autoReconnectEnabled;
autoConnectToggle.checked = window.shadowVpnSettings.readAutoConnect();
autoConnectToggle.addEventListener("change", () => window.shadowVpnSettings.writeAutoConnect(autoConnectToggle.checked));
void handleClientUpdate(true);
window.setInterval(() => void handleClientUpdate(true), 6 * 60 * 60 * 1000);
updateConnectionModeControl();
void window.vpnApi.setCloseToTray(closeToTrayEnabled);
dashboard.dataset.vpnState = currentState;
updateDNSControl();
updateRoutingControl();
updateAutoUpdateControl();
updatePingMethodControl();
updateSortControl();
