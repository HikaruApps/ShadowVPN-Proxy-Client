// Small UI-facing API over Tauri IPC.
(() => {
  const { invoke } = window.__TAURI__.core;
  const { listen } = window.__TAURI__.event;
  const subscribers = new Set();
  const profileSubscribers = new Set();
  const pingSubscribers = new Set();
  const trafficSubscribers = new Set();
  const logSubscribers = new Set();
  const updateProgressSubscribers = new Set();
  const trayActionSubscribers = new Set();
  const coreRestartSubscribers = new Set();
  const ready = listen('vpn:state', event => {
    for (const callback of subscribers) callback(event.payload);
  });
  listen('vpn:error', event => {
    document.getElementById('statusText').textContent = event.payload;
    document.getElementById('subscriptionError').textContent = event.payload;
  }).catch(() => {});
  listen('vpn:profile', event => {
    for (const callback of profileSubscribers) callback(event.payload);
  }).catch(() => {});
  listen('vpn:ping', event => {
    for (const callback of pingSubscribers) callback(event.payload);
  }).catch(() => {});
  listen('vpn:traffic', event => {
    for (const callback of trafficSubscribers) callback(event.payload);
  }).catch(() => {});
  listen('vpn:log', event => {
    for (const callback of logSubscribers) callback(event.payload);
  }).catch(() => {});
  listen('vpn:update-progress', event => {
    for (const callback of updateProgressSubscribers) callback(event.payload);
  }).catch(() => {});
  listen('vpn:core-exited', () => {
    for (const callback of coreRestartSubscribers) callback();
  }).catch(() => {});
  listen('vpn:tray-action', event => {
    for (const callback of trayActionSubscribers) callback(event.payload);
  }).catch(() => {});
  async function call(command, args = {}) {
    try { await ready; return { ok: true, result: await invoke(command, args) }; }
    catch (error) { return { ok: false, error: String(error) }; }
  }
  window.vpnApi = Object.freeze({
    importSubscription: (url, reason = 'manual') => call('vpn_import', { url, reason }),
    importSubscriptions: (urls, reason = 'manual', excludeDuplicates = []) => call('vpn_import_many', { urls, reason, excludeDuplicates }),
    openExternalURL: url => call('vpn_open_url', { url }),
    connect: (profileId, dns = 'cloudflare', dnsServers = [], fragmentation = false, killSwitch = false, autoProfileIds = [], routeMode = 'full', directDomains = [], geoIpUrl = '', geoSiteUrl = '', dnsDoh = '', connectionMode = 'tun', autoReconnect = true, network = {}) => call('vpn_connect', { profileId, dns, dnsServers, fragmentation, killSwitch, autoProfileIds, routeMode, directDomains, geoIpUrl, geoSiteUrl, dnsDoh, replaceCurrent: false, connectionMode, autoReconnect, network }),
    switchServer: (profileId, dns = 'cloudflare', dnsServers = [], fragmentation = false, killSwitch = false, autoProfileIds = [], routeMode = 'full', directDomains = [], geoIpUrl = '', geoSiteUrl = '', dnsDoh = '', connectionMode = 'tun', autoReconnect = true, network = {}) => call('vpn_connect', { profileId, dns, dnsServers, fragmentation, killSwitch, autoProfileIds, routeMode, directDomains, geoIpUrl, geoSiteUrl, dnsDoh, replaceCurrent: true, connectionMode, autoReconnect, network }),
    checkRoute: host => call('vpn_route_check', { host }),
    auditNetwork: () => call('vpn_network_audit'),
    prepareGeo: (routeMode, directDomains, geoIpUrl, geoSiteUrl) => call('vpn_prepare_geo', { routeMode, directDomains, geoIpUrl, geoSiteUrl }),
    disconnect: () => call('vpn_disconnect'),
    ping: (pingMethod = 'tcp', pingRun = 0) => call('vpn_ping', { pingMethod, pingRun }),
    stopPing: pingRun => call('vpn_stop_ping', { pingRun }),
    onPing: callback => { pingSubscribers.add(callback); return () => pingSubscribers.delete(callback); },
    loadVault: () => call('vpn_vault_load'),
    saveVault: data => call('vpn_vault_save', { data }),
    setTrayLocations: (entries, title, flag, selected) => call('vpn_tray_locations', { entries, title, flag, selected }),
    setCloseToTray: enabled => call('vpn_set_close_to_tray', { enabled }),
    diagnose: (profileId, autoProfileIds = []) => call('vpn_diagnose', { profileId, autoProfileIds }),
    publicIp: (masked = false) => call('vpn_public_ip', { masked }),
    deviceInfo: () => call('vpn_device_info'),
    checkUpdate: () => call('vpn_check_update'),
    installUpdate: () => call('vpn_install_update'),
    getAutoStart: () => call('vpn_get_autostart'),
    setAutoStart: enabled => call('vpn_set_autostart', { enabled }),
    getState: async () => { await ready; return invoke('vpn_get_state'); },
    getLogs: () => call('vpn_get_logs'),
    clearLogs: () => call('vpn_clear_logs'),
    onStateChange: callback => { subscribers.add(callback); return () => subscribers.delete(callback); },
    onProfileChange: callback => { profileSubscribers.add(callback); return () => profileSubscribers.delete(callback); },
    onTraffic: callback => { trafficSubscribers.add(callback); return () => trafficSubscribers.delete(callback); },
    onLog: callback => { logSubscribers.add(callback); return () => logSubscribers.delete(callback); },
    onUpdateProgress: callback => { updateProgressSubscribers.add(callback); return () => updateProgressSubscribers.delete(callback); },
    onCoreRestart: callback => { coreRestartSubscribers.add(callback); return () => coreRestartSubscribers.delete(callback); },
    onTrayAction: callback => { trayActionSubscribers.add(callback); return () => trayActionSubscribers.delete(callback); },
  });
})();
