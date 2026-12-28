use serde::Serialize;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use tauri::Manager;

mod deep_link;
#[cfg(target_os = "macos")]
mod native_clipboard;
mod worker;

#[derive(Serialize)]
pub struct SecOutput {
    stdout: String,
    stderr: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    gen: Option<u64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    unchanged: bool,
}

static SEC_BIN_CACHE: Mutex<Option<PathBuf>> = Mutex::new(None);

fn invalidate_sec_binary() {
    SEC_BIN_CACHE.lock().unwrap_or_else(|e| e.into_inner()).take();
}

/// Путь к бинарю sec: env SEC_BIN → brew (arm/intel) → go install → PATH.
/// GUI-приложение, запущенное из Finder, не наследует brew-PATH шелла,
/// поэтому кандидаты — абсолютные пути.
fn sec_binary() -> Result<PathBuf, String> {
    if let Some(cached) = SEC_BIN_CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
    {
        return Ok(cached.clone());
    }
    let resolved = resolve_sec_binary()?;
    *SEC_BIN_CACHE.lock().unwrap_or_else(|e| e.into_inner()) = Some(resolved.clone());
    Ok(resolved)
}

fn resolve_sec_binary() -> Result<PathBuf, String> {
    if let Ok(p) = std::env::var("SEC_BIN") {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Ok(p);
        }
    }
    let mut candidates: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin/sec"),
        PathBuf::from("/usr/local/bin/sec"),
    ];
    if let Some(home) = dirs_home() {
        candidates.push(home.join("go/bin/sec"));
    }
    for c in candidates {
        if c.is_file() {
            return Ok(c);
        }
    }
    if let Ok(out) = Command::new("which").arg("sec").output() {
        if out.status.success() {
            let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !p.is_empty() {
                return Ok(PathBuf::from(p));
            }
        }
    }
    Err(
        "бинарь sec не найден. Установи: brew install kaidstor/tap/sec — или задай путь в SEC_BIN."
            .into(),
    )
}

const CLI_CASK: &str = "kaidstor/tap/sec";

fn brew_binary() -> Option<PathBuf> {
    ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
}

/// /opt/homebrew/bin/sec — симлинк в Caskroom; бинарь из go install или
/// ручной копии brew не обновит, даже если сам brew установлен.
fn installed_via_cask(sec: &Path) -> bool {
    std::fs::canonicalize(sec)
        .map(|p| p.to_string_lossy().contains("/Caskroom/sec/"))
        .unwrap_or(false)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CliInstall {
    path: String,
    upgradable: bool,
}

#[tauri::command]
async fn cli_install() -> Result<CliInstall, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let sec = sec_binary()?;
        Ok(CliInstall {
            upgradable: brew_binary().is_some() && installed_via_cask(&sec),
            path: sec.to_string_lossy().into_owned(),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn upgrade_cli(worker: tauri::State<'_, worker::SecWorker>) -> Result<(), String> {
    let worker = worker.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let sec = sec_binary()?;
        if !installed_via_cask(&sec) {
            return Err(format!(
                "sec установлен не через Homebrew ({}) — обнови его тем же способом, каким ставил",
                sec.display()
            ));
        }
        let brew = brew_binary().ok_or("brew не найден в /opt/homebrew и /usr/local")?;
        let brew_dir = brew
            .parent()
            .map(|d| d.display().to_string())
            .unwrap_or_default();
        let out = Command::new(&brew)
            .args(["upgrade", "--cask", CLI_CASK])
            // у приложения из Finder PATH без brew, а brew зовёт git и curl
            .env("PATH", format!("{brew_dir}:/usr/bin:/bin:/usr/sbin:/sbin"))
            .env("HOMEBREW_NO_ENV_HINTS", "1")
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("запуск brew: {e}"))?;
        if out.status.success() {
            invalidate_sec_binary();
            worker.reset();
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let text = if stderr.trim().is_empty() {
            String::from_utf8_lossy(&out.stdout)
        } else {
            stderr
        };
        let tail: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        let tail = tail[tail.len().saturating_sub(4)..].join("\n");
        Err(format!("brew upgrade --cask {CLI_CASK}: {tail}"))
    })
    .await
    .map_err(|e| e.to_string())?
}

fn dirs_home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

/// die() в CLI пишет "sec: <текст>" в stderr — префикс срезается для показа.
fn clean_stderr(s: &str) -> String {
    s.lines()
        .map(|l| l.strip_prefix("sec: ").unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

/// С --json отказ приходит конвертом в stdout, stderr пуст: {"error": {"message": …}}.
fn envelope_error(stdout: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(stdout).ok()?;
    Some(v.get("error")?.get("message")?.as_str()?.to_string())
}

pub(crate) fn format_error(exit_code: i32, stdout: &str, stderr: &str) -> String {
    let mut msg = clean_stderr(stderr);
    if msg.is_empty() {
        msg = envelope_error(stdout).unwrap_or_default();
    }
    if msg.is_empty() {
        format!("sec завершился с кодом {exit_code}")
    } else {
        msg
    }
}

fn spawn_oneshot(
    bin: &Path,
    args: &[String],
    stdin: Option<&str>,
) -> Result<worker::RawOutput, std::io::Error> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(input) = stdin {
        let mut pipe = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("stdin недоступен"))?;
        pipe.write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    Ok(worker::RawOutput {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        gen: 0,
        unchanged: false,
    })
}

fn run_sec_raw(
    worker: &worker::SecWorker,
    args: &[String],
    stdin: Option<&str>,
    since_gen: Option<u64>,
) -> Result<worker::RawOutput, String> {
    let mut bin = sec_binary()?;
    if worker::is_worker_eligible(args, stdin.is_some()) {
        match worker.try_run(&bin, args, stdin, since_gen) {
            worker::WorkerAttempt::Output(out) => return Ok(out),
            worker::WorkerAttempt::BinaryNotFound => {
                invalidate_sec_binary();
                bin = sec_binary()?;
                if let worker::WorkerAttempt::Output(out) =
                    worker.try_run(&bin, args, stdin, since_gen)
                {
                    return Ok(out);
                }
            }
            worker::WorkerAttempt::Fallback => {}
        }
    }
    match spawn_oneshot(&bin, args, stdin) {
        Ok(out) => Ok(out),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            invalidate_sec_binary();
            let new_bin = sec_binary()?;
            spawn_oneshot(&new_bin, args, stdin).map_err(|err| format!("запуск sec: {err}"))
        }
        Err(e) => Err(format!("запуск sec: {e}")),
    }
}

#[tauri::command]
async fn run_sec(
    worker: tauri::State<'_, worker::SecWorker>,
    args: Vec<String>,
    stdin: Option<String>,
    since_gen: Option<u64>,
) -> Result<SecOutput, String> {
    let worker = worker.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(target_os = "macos")]
        if let Some(action) = native_clipboard::clip_action(&args, stdin.is_some()) {
            return native_clipboard::run_clip(action, |cmd_args| {
                run_sec_raw(&worker, cmd_args, None, None)
            });
        }
        let out = run_sec_raw(&worker, &args, stdin.as_deref(), since_gen)?;
        if out.exit_code == 0 {
            Ok(SecOutput {
                stdout: out.stdout,
                stderr: out.stderr,
                gen: (out.gen != 0).then_some(out.gen),
                unchanged: out.unchanged,
            })
        } else {
            Err(format_error(out.exit_code, &out.stdout, &out.stderr))
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Показывает главное окно на старте: Regular-политика (фокус, Dock) на macOS.
fn reveal_window(app: &tauri::AppHandle) {
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.set_focus();
    }
}

/// Фронтенд вызывает это после первого отрисованного кадра. Окно создаётся
/// скрытым (visible: false), геометрию восстанавливает window-state-плагин —
/// показ готового содержимого убирает «растягивание» окна на старте.
#[tauri::command]
fn reveal_main_window(app: tauri::AppHandle) {
    reveal_window(&app);
}

/// Перезапуск после установки обновления. На macOS — `open -n` на бандл:
/// app.restart() порождает процесс мимо LaunchServices, и новое окно
/// оказывается позади остальных.
#[tauri::command]
fn relaunch_app(app: tauri::AppHandle) {
    #[cfg(target_os = "macos")]
    {
        // …/sec.app/Contents/MacOS/sec → …/sec.app
        let bundle = std::env::current_exe().ok().and_then(|exe| {
            let b = exe.ancestors().nth(3)?;
            b.extension()
                .is_some_and(|e| e == "app")
                .then(|| b.to_path_buf())
        });
        if let Some(bundle) = bundle {
            let spawned = Command::new("open").arg("-n").arg(&bundle).spawn().is_ok();
            if spawned {
                app.exit(0);
                return;
            }
        }
    }
    // Вне бандла (dev-запуск) или не macOS — обычный рестарт.
    app.restart();
}

/// Пункт «sec» в menu-bar: ЛКМ — показать окно, ПКМ — меню (Открыть/Выйти).
#[cfg(target_os = "macos")]
fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let show = MenuItem::with_id(app, "show", "Открыть sec", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Выйти", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &quit])?;
    TrayIconBuilder::with_id("main")
        // template-иконка обязана быть чёрной с альфой: цвет задаёт сама
        // macOS под тему; цветная картинка станет сплошным силуэтом
        .icon(include!(concat!(env!("OUT_DIR"), "/tray.rs")))
        .icon_as_template(true)
        .menu(&menu)
        // ЛКМ открывает окно только пока меню на ЛКМ выключено: с
        // show_menu_on_left_click(true) Click-событие не приходит
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "show" => reveal_window(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                reveal_window(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(deep_link::PendingAdd::default())
        .manage(worker::SecWorker::new())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(
            tauri_plugin_window_state::Builder::new()
                .with_state_flags(
                    tauri_plugin_window_state::StateFlags::SIZE
                        | tauri_plugin_window_state::StateFlags::POSITION
                        | tauri_plugin_window_state::StateFlags::MAXIMIZED,
                )
                .build(),
        )
        .setup(|app| {
            #[cfg(target_os = "macos")]
            setup_tray(app)?;
            // Прогреваем воркер (CLI + Keychain + каталог) в фоне параллельно
            // с инициализацией WebView, чтобы первый ls --json отработал мгновенно.
            let prewarm_worker = app.state::<worker::SecWorker>().inner().clone();
            std::thread::spawn(move || {
                if let Ok(bin) = sec_binary() {
                    prewarm_worker.prewarm(&bin);
                }
            });
            // страховка: если фронтенд не показал окно (JS-ошибка, зависшая
            // загрузка), показать его самим, чтобы не осталось невидимым
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(1));
                if let Some(win) = handle.get_webview_window("main") {
                    if !win.is_visible().unwrap_or(true) {
                        reveal_window(&handle);
                    }
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            run_sec,
            cli_install,
            upgrade_cli,
            reveal_main_window,
            relaunch_app,
            deep_link::take_add_request
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                // macOS: крестик прячет окно и убирает приложение из Dock
                // (Accessory), процесс живёт в menu-bar. Выход — из меню трея;
                // Cmd+Q у скрытого Accessory-приложения недоступен.
                #[cfg(target_os = "macos")]
                {
                    api.prevent_close();
                    let _ = window.hide();
                    let _ = window
                        .app_handle()
                        .set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
                #[cfg(not(target_os = "macos"))]
                let _ = (window, api);
            }
        })
        .build(tauri::tauri_build_context!())
        .expect("error while running tauri application")
        .run(|app, event| match event {
            tauri::RunEvent::Exit => app.state::<worker::SecWorker>().shutdown(),
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Reopen { .. } => reveal_window(app),
            #[cfg(target_os = "macos")]
            tauri::RunEvent::Opened { urls } => deep_link::open(app, &urls),
            _ => {}
        });
}
