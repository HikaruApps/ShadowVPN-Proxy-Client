#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
use serde_json::{json, Value};
use shadowvpn::backend::Backend;
use shadowvpn::settings::{valid_https_endpoint, validate_dns_request};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use tauri::{
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Manager, State,
};
use tauri_plugin_updater::UpdaterExt;

const AUTOSTART_TASK_NAME: &str = if cfg!(feature = "service-client") {
    "ShadowVPN Service UI"
} else {
    "ShadowVPN Auto Start"
};

type Spawner = Box<dyn Fn() -> Result<Arc<Backend>, String> + Send + Sync>;

/// Owns the Go core and starts a fresh one when the previous process exited
/// (crash, request timeout, or its own hung-TUN watchdog).
struct Service {
    current: Mutex<Result<Arc<Backend>, String>>,
    spawner: Spawner,
    closing: AtomicBool,
}

impl Service {
    fn new(spawner: Spawner) -> Self {
        let current = spawner();
        Self {
            current: Mutex::new(current),
            spawner,
            closing: AtomicBool::new(false),
        }
    }

    fn backend(&self) -> Result<Arc<Backend>, String> {
        let mut current = self.current.lock().unwrap();
        if let Ok(backend) = current.as_ref() {
            if !backend.is_finished() {
                return Ok(backend.clone());
            }
        }
        if self.closing.load(Ordering::Acquire) {
            return Err("Приложение завершает работу".into());
        }
        let previous_logs = current.as_ref().ok().map(|backend| backend.logs());
        let next = (self.spawner)();
        if let (Ok(backend), Some(logs)) = (&next, previous_logs) {
            backend.prepend_logs(logs);
        }
        *current = next.clone();
        next
    }

    fn peek(&self) -> Result<Arc<Backend>, String> {
        self.current.lock().unwrap().clone()
    }
}
#[derive(Default)]
struct Closing {
    active: AtomicBool,
    finished: AtomicBool,
}
#[derive(Default)]
struct Updating(Arc<AtomicBool>);
/// Closing the window hides it to the tray instead of quitting.
struct CloseToTray(AtomicBool);
struct UpdateGuard(Arc<AtomicBool>);

impl Drop for UpdateGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn begin_update(updating: &Updating) -> Result<UpdateGuard, String> {
    let active = updating.0.clone();
    active
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map_err(|_| "Проверка или установка обновления уже выполняется".to_string())?;
    Ok(UpdateGuard(active))
}

async fn call(service: &Service, method: &'static str, data: Value) -> Result<Value, String> {
    let backend = service.backend()?;
    tauri::async_runtime::spawn_blocking(move || backend.request(method, data))
        .await
        .map_err(|_| "Ошибка потока ядра".to_string())?
}
async fn query(service: &Service, method: &'static str, data: Value) -> Result<Value, String> {
    let backend = service.backend()?;
    tauri::async_runtime::spawn_blocking(move || backend.query(method, data))
        .await
        .map_err(|_| "Ошибка потока ядра".to_string())?
}

fn validate_geodata_url(value: Option<String>, title: &str) -> Result<String, String> {
    let value = value.unwrap_or_default().trim().to_string();
    if value.is_empty() {
        return Ok(value);
    }
    if value.len() > 2048
        || !value.starts_with("https://")
        || value.chars().any(char::is_whitespace)
        || value.contains('#')
    {
        return Err(format!("{title}: нужна корректная HTTPS-ссылка"));
    }
    Ok(value)
}
#[tauri::command]
async fn vpn_import(
    url: String,
    reason: Option<String>,
    service: State<'_, Service>,
) -> Result<Value, String> {
    if url.len() > 8192 || !url.starts_with("https://") {
        return Err("Нужна HTTPS-ссылка на подписку".into());
    }
    let reason = match reason.as_deref() {
        Some("startup") => "startup",
        Some("automatic") => "automatic",
        Some("cache") => "cache",
        _ => "manual",
    };
    call(&service, "import", json!({"url":url,"reason":reason})).await
}
#[tauri::command]
async fn vpn_import_many(
    urls: Vec<String>,
    exclude_duplicates: Option<Vec<bool>>,
    reason: Option<String>,
    service: State<'_, Service>,
) -> Result<Value, String> {
    if urls.is_empty() || urls.len() > 16 {
        return Err("Добавьте от 1 до 16 подписок".into());
    }
    let total_length: usize = urls.iter().map(String::len).sum();
    if total_length > 48 * 1024
        || urls
            .iter()
            .any(|url| url.len() > 8192 || !url.starts_with("https://"))
    {
        return Err("Для каждой подписки нужна HTTPS-ссылка".into());
    }
    let reason = match reason.as_deref() {
        Some("startup") => "startup",
        Some("automatic") => "automatic",
        Some("cache") => "cache",
        _ => "manual",
    };
    let filters = exclude_duplicates.unwrap_or_default();
    if !filters.is_empty() && filters.len() != urls.len() {
        return Err("Проверьте настройки подписок".into());
    }
    call(
        &service,
        "importMany",
        json!({"urls":urls,"reason":reason,"excludeDuplicates":filters}),
    )
    .await
}
#[tauri::command]
fn vpn_open_url(url: String) -> Result<(), String> {
    if !valid_https_endpoint(&url, true) {
        return Err("Некорректная HTTPS-ссылка".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", &url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|_| "Не удалось открыть ссылку".to_string())?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = url;
        Err("Открытие ссылок поддерживается только в Windows".into())
    }
}
#[tauri::command]
async fn vpn_connect(
    profile_id: String,
    dns: Option<String>,
    dns_servers: Option<Vec<String>>,
    dns_doh: Option<String>,
    fragmentation: Option<bool>,
    kill_switch: Option<bool>,
    auto_profile_ids: Option<Vec<String>>,
    route_mode: Option<String>,
    direct_domains: Option<Vec<String>>,
    geo_ip_url: Option<String>,
    geo_site_url: Option<String>,
    replace_current: Option<bool>,
    connection_mode: Option<String>,
    auto_reconnect: Option<bool>,
    network: Option<Value>,
    service: State<'_, Service>,
) -> Result<Value, String> {
    let network = shadowvpn::settings::validate_network(network)?;
    let connection_mode = match connection_mode.as_deref() {
        Some("proxy") => "proxy",
        _ => "tun",
    };
    if connection_mode == "proxy" && kill_switch.unwrap_or(false) {
        return Err("Kill Switch работает только в режиме TUN".into());
    }
    if profile_id.len() != 24 || !profile_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Выберите сервер".into());
    }
    let auto_profile_ids = auto_profile_ids.unwrap_or_default();
    let route_mode = route_mode.unwrap_or_else(|| "full".into());
    if !["full", "bypass", "proxy_only"].contains(&route_mode.as_str()) {
        return Err("Неизвестный режим маршрутизации".into());
    }
    let direct_domains = direct_domains.unwrap_or_default();
    if direct_domains.len() > 512 || direct_domains.iter().any(|domain| domain.len() > 255) {
        return Err("Слишком много правил маршрутизации".into());
    }
    let (geo_ip_url, geo_site_url) = if route_mode == "full" {
        (String::new(), String::new())
    } else {
        (
            validate_geodata_url(geo_ip_url, "GeoIP")?,
            validate_geodata_url(geo_site_url, "GeoSite")?,
        )
    };
    if auto_profile_ids.len() > 512
        || auto_profile_ids.iter().any(|id| {
            id.len() != 24
                || !id.bytes().all(|b| b.is_ascii_hexdigit())
                || id.bytes().all(|b| b == b'0')
        })
    {
        return Err("Некорректный состав Auto-группы".into());
    }
    if profile_id != "000000000000000000000000"
        && profile_id != "000000000000000000000001"
        && !auto_profile_ids.is_empty()
    {
        return Err("Группу можно использовать только с Auto".into());
    }
    let (dns, dns_servers, dns_doh) = validate_dns_request(dns, dns_servers, dns_doh)?;
    let method = if replace_current.unwrap_or(false) {
        "switch"
    } else {
        "connect"
    };
    call(
        &service,
        method,
        json!({"network":network,"profileId":profile_id,"dns":dns,"dnsServers":dns_servers,"dnsDoh":dns_doh,"fragmentation":fragmentation.unwrap_or(false),"killSwitch":kill_switch.unwrap_or(false),"autoProfileIds":auto_profile_ids,"routeMode":route_mode,"directDomains":direct_domains,"geoIpUrl":geo_ip_url,"geoSiteUrl":geo_site_url,"connectionMode":connection_mode,"autoReconnect":auto_reconnect.unwrap_or(true)}),
    )
    .await
}
#[tauri::command]
async fn vpn_route_check(host: String, service: State<'_, Service>) -> Result<Value, String> {
    if host.is_empty() || host.len() > 253 {
        return Err("Введите домен или IP".into());
    }
    call(&service, "routeCheck", json!({"data": host})).await
}

#[tauri::command]
async fn vpn_network_audit(service: State<'_, Service>) -> Result<Value, String> {
    call(&service, "networkAudit", json!({})).await
}

#[tauri::command]
async fn vpn_prepare_geo(
    route_mode: String,
    direct_domains: Vec<String>,
    geo_ip_url: Option<String>,
    geo_site_url: Option<String>,
    service: State<'_, Service>,
) -> Result<Value, String> {
    if direct_domains.len() > 512
        || direct_domains.iter().any(|d| d.len() > 255)
        || !["bypass", "proxy_only"].contains(&route_mode.as_str())
    {
        return Err("Проверьте правила маршрутизации".into());
    }
    let ip = validate_geodata_url(geo_ip_url, "GeoIP")?;
    let site = validate_geodata_url(geo_site_url, "GeoSite")?;
    query(&service,"prepareGeo",json!({"routeMode":route_mode,"directDomains":direct_domains,"geoIpUrl":ip,"geoSiteUrl":site})).await
}

#[tauri::command]
async fn vpn_disconnect(service: State<'_, Service>) -> Result<Value, String> {
    call(&service, "disconnect", json!({})).await
}
#[tauri::command]
async fn vpn_ping(
    ping_method: Option<String>,
    ping_run: Option<u32>,
    service: State<'_, Service>,
) -> Result<Value, String> {
    let ping_method = match ping_method.as_deref() {
        Some("head") => "head",
        Some("get") => "get",
        _ => "tcp",
    };
    query(
        &service,
        "ping",
        json!({"pingMethod":ping_method,"pingRun":ping_run.unwrap_or(0)}),
    )
    .await
}
#[tauri::command]
async fn vpn_stop_ping(ping_run: u32, service: State<'_, Service>) -> Result<Value, String> {
    query(&service, "stopPing", json!({"pingRun":ping_run})).await
}
/// The subscription list (its links are access keys) is kept by the core,
/// sealed with DPAPI, instead of WebView localStorage.
#[tauri::command]
async fn vpn_vault_load(service: State<'_, Service>) -> Result<Value, String> {
    query(&service, "vaultLoad", json!({})).await
}
#[tauri::command]
async fn vpn_vault_save(data: String, service: State<'_, Service>) -> Result<Value, String> {
    if data.len() > 512 * 1024 {
        return Err("Слишком большой объём настроек".into());
    }
    query(&service, "vaultSave", json!({"data":data})).await
}
#[tauri::command]
fn vpn_set_close_to_tray(enabled: bool, close_to_tray: State<'_, CloseToTray>) {
    close_to_tray.0.store(enabled, Ordering::Release);
}
#[tauri::command]
async fn vpn_diagnose(
    profile_id: String,
    auto_profile_ids: Option<Vec<String>>,
    service: State<'_, Service>,
) -> Result<Value, String> {
    let auto_profile_ids = auto_profile_ids.unwrap_or_default();
    let valid_id = |id: &String| id.len() == 24 && id.bytes().all(|b| b.is_ascii_hexdigit());
    if !valid_id(&profile_id)
        || auto_profile_ids.len() > 512
        || !auto_profile_ids.iter().all(valid_id)
    {
        return Err("Выберите сервер из загруженной подписки".into());
    }
    call(
        &service,
        "diagnose",
        json!({"profileId":profile_id,"autoProfileIds":auto_profile_ids}),
    )
    .await
}
#[tauri::command]
async fn vpn_public_ip(masked: bool, service: State<'_, Service>) -> Result<Value, String> {
    query(&service, "publicIp", json!({"masked":masked})).await
}
#[tauri::command]
async fn vpn_device_info(service: State<'_, Service>) -> Result<Value, String> {
    query(&service, "deviceInfo", json!({})).await
}
#[tauri::command]
async fn vpn_check_update(
    app: tauri::AppHandle,
    updating: State<'_, Updating>,
) -> Result<Value, String> {
    if cfg!(feature = "service-client") {
        return Err("Обновите клиент и службу Windows вместе вручную".into());
    }
    let _guard = begin_update(&updating)?;
    let current_version = app.package_info().version.to_string();
    let update = app
        .updater()
        .map_err(|error| format!("Не удалось запустить проверку обновлений: {error}"))?
        .check()
        .await
        .map_err(|error| format!("Не удалось проверить обновления: {error}"))?;
    Ok(match update {
        Some(update) => json!({
            "available": true,
            "currentVersion": current_version,
            "version": update.version,
            "notes": update.body.unwrap_or_default().chars().take(1000).collect::<String>(),
        }),
        None => json!({
            "available": false,
            "currentVersion": current_version,
        }),
    })
}
#[tauri::command]
async fn vpn_install_update(
    app: tauri::AppHandle,
    service: State<'_, Service>,
    updating: State<'_, Updating>,
) -> Result<(), String> {
    if cfg!(feature = "service-client") {
        return Err("Обновите клиент и службу Windows вместе вручную".into());
    }
    let _guard = begin_update(&updating)?;
    let backend = service.peek()?;
    let exit_app = app.clone();
    let updater = app
        .updater_builder()
        .on_before_exit(move || {
            let _ = backend.shutdown();
            exit_app.cleanup_before_exit();
        })
        .build()
        .map_err(|error| format!("Не удалось запустить установщик обновления: {error}"))?;
    let update = updater
        .check()
        .await
        .map_err(|error| format!("Не удалось проверить обновление перед установкой: {error}"))?
        .ok_or_else(|| "Новая версия больше недоступна".to_string())?;
    let progress_app = app.clone();
    let finished_app = app.clone();
    let mut downloaded = 0usize;
    update
        .download_and_install(
            move |chunk, total| {
                downloaded = downloaded.saturating_add(chunk);
                let _ = progress_app.emit(
                    "vpn:update-progress",
                    json!({"downloaded": downloaded, "total": total}),
                );
            },
            move || {
                let _ = finished_app.emit("vpn:update-progress", json!({"finished": true}));
            },
        )
        .await
        .map_err(|error| format!("Не удалось установить обновление: {error}"))
}
#[tauri::command]
fn vpn_get_autostart() -> Result<bool, String> {
    #[cfg(windows)]
    {
        return Ok(std::process::Command::new("schtasks.exe")
            .args(["/Query", "/TN", AUTOSTART_TASK_NAME])
            .output()
            .map_err(|_| "Не удалось проверить автозапуск Windows".to_string())?
            .status
            .success());
    }
    #[cfg(not(windows))]
    Err("Автозапуск поддерживается только в Windows".into())
}
#[tauri::command]
fn vpn_set_autostart(enabled: bool) -> Result<bool, String> {
    #[cfg(windows)]
    {
        let output = if enabled {
            let executable = std::env::current_exe()
                .map_err(|_| "Не удалось определить путь ShadowVPN".to_string())?;
            // Started at logon, the app stays in the tray until opened.
            let command = format!("\"{}\" --hidden", executable.display());
            std::process::Command::new("schtasks.exe")
                .args([
                    "/Create",
                    "/TN",
                    AUTOSTART_TASK_NAME,
                    "/SC",
                    "ONLOGON",
                    "/TR",
                    &command,
                    "/RL",
                    if cfg!(feature = "service-client") {
                        "LIMITED"
                    } else {
                        "HIGHEST"
                    },
                    "/F",
                ])
                .output()
        } else {
            std::process::Command::new("schtasks.exe")
                .args(["/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"])
                .output()
        }
        .map_err(|_| "Не удалось изменить автозапуск Windows".to_string())?;
        if !output.status.success() {
            return Err("Windows не разрешила изменить автозапуск".into());
        }
        Ok(enabled)
    }
    #[cfg(not(windows))]
    Err("Автозапуск поддерживается только в Windows".into())
}
#[tauri::command]
fn vpn_get_state(service: State<'_, Service>) -> String {
    service
        .peek()
        .map(|b| b.state.lock().unwrap().clone())
        .unwrap_or_else(|_| "disconnected".into())
}
#[tauri::command]
fn vpn_get_logs(service: State<'_, Service>) -> Result<Vec<String>, String> {
    let backend = service.peek()?;
    Ok(backend.logs())
}
#[tauri::command]
fn vpn_clear_logs(service: State<'_, Service>) -> Result<(), String> {
    let backend = service.peek()?;
    backend.clear_logs();
    Ok(())
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn request_exit(app: tauri::AppHandle) {
    if app.state::<Closing>().active.swap(true, Ordering::AcqRel) {
        return;
    }
    let service = app.state::<Service>();
    service.closing.store(true, Ordering::Release);
    let backend = service.peek();
    tauri::async_runtime::spawn(async move {
        let result = if let Ok(backend) = backend {
            tauri::async_runtime::spawn_blocking(move || backend.shutdown())
                .await
                .unwrap_or_else(|_| Err("Ошибка завершения ядра".into()))
        } else {
            Ok(())
        };
        match result {
            Ok(()) => {
                app.state::<Closing>()
                    .finished
                    .store(true, Ordering::Release);
                app.exit(0);
            }
            Err(e) => {
                app.state::<Closing>()
                    .active
                    .store(false, Ordering::Release);
                let _ = app.emit("vpn:error", e);
            }
        }
    });
}

#[derive(Default)]
struct TrayPanel {
    data: Mutex<Value>,
    anchor: Mutex<(f64, f64)>,
}

#[tauri::command]
fn vpn_tray_locations(
    app: tauri::AppHandle,
    panel: State<'_, TrayPanel>,
    entries: Vec<(String, String, String)>,
    title: String,
    flag: String,
    selected: String,
) {
    *panel.data.lock().unwrap() =
        json!({ "entries": entries, "title": title, "flag": flag, "selected": selected });
    let _ = app.emit_to("tray", "tray:refresh", ());
}

#[tauri::command]
fn tray_snapshot(panel: State<'_, TrayPanel>, service: State<'_, Service>) -> Value {
    json!({"model": panel.data.lock().unwrap().clone(), "state": vpn_get_state(service)})
}

// Tray clicks use physical desktop coordinates, including negative monitor origins.
fn place_tray(window: &tauri::WebviewWindow, x: f64, y: f64, expanded: bool) -> tauri::Result<()> {
    let Some(monitor) = window
        .monitor_from_point(x, y)?
        .or(window.primary_monitor()?)
    else {
        return Ok(());
    };
    let area = monitor.work_area();
    let scale = monitor.scale_factor();
    let width = ((312.0 * scale).round() as u32).min(area.size.width);
    let height =
        ((if expanded { 422.0 } else { 246.0 } * scale).round() as u32).min(area.size.height);
    let gap = (8.0 * scale) as i32;
    let left = area.position.x;
    let top = area.position.y;
    let right = left + (area.size.width - width) as i32;
    let bottom = top + (area.size.height - height) as i32;
    let px = (x as i32 - width as i32 + gap).clamp(left, right);
    let above = y as i32 - height as i32 - gap;
    let py = if above >= top { above } else { y as i32 + gap }.clamp(top, bottom);
    window.set_position(tauri::PhysicalPosition::new(px, py))?;
    window.set_size(tauri::PhysicalSize::new(width, height))
}

#[tauri::command]
fn tray_action(window: tauri::WebviewWindow, action: String) -> tauri::Result<()> {
    if window.label() != "tray" {
        return Ok(());
    }
    let app = window.app_handle();
    match action.as_str() {
        "expand" | "back" => {
            let (x, y) = *app.state::<TrayPanel>().anchor.lock().unwrap();
            place_tray(&window, x, y, action == "expand")?;
        }
        "quit" => {
            window.hide()?;
            request_exit(app.clone());
        }
        "hide" => window.hide()?,
        id if matches!(id, "connect" | "disconnect") || id.starts_with("location:") => {
            window.hide()?;
            app.emit_to("main", "vpn:tray-action", id)?;
        }
        _ => {}
    }
    Ok(())
}

// Tauri reads only the first ICO frame (16px). Supply native raster sizes
// for the tray and title bar instead of upscaling that frame at high DPI.
fn small_icon(scale: f64) -> tauri::image::Image<'static> {
    match (16.0 * scale).round() as u32 {
        0..=16 => tauri::include_image!("icons/16x16.png"),
        17..=20 => tauri::include_image!("icons/20x20.png"),
        21..=24 => tauri::include_image!("icons/24x24.png"),
        25..=32 => tauri::include_image!("icons/32x32.png"),
        _ => tauri::include_image!("icons/64x64.png"),
    }
}

#[cfg(windows)]
fn set_taskbar_icon(window: &tauri::WebviewWindow) {
    use windows_sys::Win32::{
        System::LibraryLoader::GetModuleHandleW,
        UI::WindowsAndMessaging::{LoadIconW, SendMessageW, ICON_BIG, WM_SETICON},
    };
    let Ok(hwnd) = window.hwnd() else { return };
    // Tauri/tao set ICON_SMALL only. LoadIconW selects the system large
    // size from tauri-build's multi-resolution resource (ID 32512).
    // SAFETY: the live window and the shared icon belong to this process.
    // LoadIconW keeps the resource alive until the module unloads.
    unsafe {
        let module = GetModuleHandleW(std::ptr::null());
        if !module.is_null() {
            let icon = LoadIconW(module, 32512usize as *const u16);
            if !icon.is_null() {
                SendMessageW(hwnd.0, WM_SETICON, ICON_BIG as usize, icon as isize);
            }
        }
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(Closing::default())
        .manage(CloseToTray(AtomicBool::new(true)))
        .manage(Updating::default())
        .setup(|app| {
            app.manage(TrayPanel::default());
            tauri::WebviewWindowBuilder::new(
                app,
                "tray",
                tauri::WebviewUrl::App("tray.html".into()),
            )
            .title("ShadowVPN")
            .visible(false)
            .focused(false)
            .decorations(false)
            .transparent(true)
            .shadow(false)
            .always_on_top(true)
            .skip_taskbar(true)
            .resizable(false)
            .inner_size(312.0, 246.0)
            .build()?;
            let tray_builder = TrayIconBuilder::new()
                .tooltip("ShadowVPN")
                .on_tray_icon_event(|tray, event| {
                    let app = tray.app_handle();
                    if let TrayIconEvent::Click {
                        button,
                        position,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        match button {
                            MouseButton::Left => show_main_window(app),
                            MouseButton::Right => {
                                if let Some(window) = app.get_webview_window("tray") {
                                    *app.state::<TrayPanel>().anchor.lock().unwrap() =
                                        (position.x, position.y);
                                    let _ = place_tray(&window, position.x, position.y, false);
                                    let _ = window.emit_to("tray", "tray:open", ());
                                    let _ = window.show();
                                    let _ = window.set_focus();
                                }
                            }
                            _ => {}
                        }
                    }
                });
            let tray_scale = app.primary_monitor()?.map_or(1.0, |m| m.scale_factor());
            tray_builder.icon(small_icon(tray_scale)).build(app)?;
            if let Some(window) = app.get_webview_window("main") {
                window.set_icon(small_icon(window.scale_factor()?))?;
                #[cfg(windows)]
                set_taskbar_icon(&window);
            }
            if std::env::args().any(|argument| argument == "--hidden") {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }

            let name = if cfg!(windows) {
                "shadowvpn-core.exe"
            } else {
                "shadowvpn-core"
            };
            let directory = if cfg!(debug_assertions) {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../bin")
            } else {
                app.path().resource_dir()?.join("bin")
            };
            let executable = directory.join(name);
            let handle = app.handle().clone();
            let spawner: Spawner = Box::new(move || {
                let state_handle = handle.clone();
                let profile_handle = handle.clone();
                let traffic_handle = handle.clone();
                let ping_handle = handle.clone();
                let log_handle = handle.clone();
                let exit_handle = handle.clone();
                Backend::spawn(
                    &executable,
                    move |state| {
                        let _ = state_handle.emit("vpn:state", state);
                    },
                    move |profile| {
                        let _ = profile_handle.emit("vpn:profile", profile);
                    },
                    move |traffic| {
                        let _ = traffic_handle.emit("vpn:traffic", traffic);
                    },
                    move |progress| {
                        let _ = ping_handle.emit("vpn:ping", progress);
                    },
                    move |line| {
                        let _ = log_handle.emit("vpn:log", line);
                    },
                    move || {
                        let closing = exit_handle
                            .try_state::<Service>()
                            .map(|service| service.closing.load(Ordering::Acquire))
                            .unwrap_or(false);
                        if !closing {
                            let _ = exit_handle.emit("vpn:core-exited", ());
                        }
                    },
                )
            });
            app.manage(Service::new(spawner));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            vpn_import,
            vpn_import_many,
            vpn_open_url,
            vpn_connect,
            vpn_disconnect,
            vpn_ping,
            vpn_stop_ping,
            vpn_route_check,
            vpn_network_audit,
            vpn_prepare_geo,
            vpn_public_ip,
            vpn_diagnose,
            vpn_vault_load,
            vpn_vault_save,
            vpn_set_close_to_tray,
            vpn_tray_locations,
            tray_snapshot,
            tray_action,
            vpn_device_info,
            vpn_check_update,
            vpn_install_update,
            vpn_get_autostart,
            vpn_set_autostart,
            vpn_get_state,
            vpn_get_logs,
            vpn_clear_logs
        ])
        .on_window_event(|window, event| {
            if window.label() == "tray" {
                match event {
                    tauri::WindowEvent::Focused(false) => {
                        let _ = window.hide();
                    }
                    tauri::WindowEvent::CloseRequested { api, .. } => {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                    _ => {}
                }
                return;
            }
            if let tauri::WindowEvent::ScaleFactorChanged { scale_factor, .. } = event {
                let _ = window.set_icon(small_icon(*scale_factor));
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                if !app.state::<Closing>().finished.load(Ordering::Acquire) {
                    api.prevent_close();
                    if app.state::<CloseToTray>().0.load(Ordering::Acquire)
                        && !app.state::<Closing>().active.load(Ordering::Acquire)
                    {
                        let _ = window.hide();
                    } else {
                        request_exit(app.clone());
                    }
                }
            }
        })
        .build(tauri::generate_context!())
        .expect("Не удалось запустить ShadowVPN")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { api, .. } = event {
                if !app.state::<Closing>().finished.load(Ordering::Acquire) {
                    api.prevent_exit();
                    request_exit(app.clone());
                }
            }
        });
}
