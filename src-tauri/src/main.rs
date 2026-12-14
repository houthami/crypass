// No console in any build: a console window takes focus at launch, which
// dismisses the popup.
#![windows_subsystem = "windows"]

mod platform;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crypass_vault::matching::{self, Warning};
use crypass_vault::Vault;
use serde::{Deserialize, Serialize};
use tauri::menu::{CheckMenuItem, Menu, MenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, PhysicalPosition, State, WebviewWindow, WindowEvent};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};
use zeroize::Zeroizing;

const SHORTCUT: &str = "ctrl+shift+space";
/// Added to the startup entry, so a launch at sign-in can be told from a manual one.
const AUTOSTART_ARG: &str = "--autostart";
const AUTO_LOCK_IDLE: Duration = Duration::from_secs(10 * 60);
const AUTO_LOCK_CHECK: Duration = Duration::from_secs(2);
/// A much longer gap between checks than expected means the PC was asleep.
const SLEEP_GAP: Duration = Duration::from_secs(30);
const PROMPT_FOCUS_TIME: Duration = Duration::from_secs(15);
const PROMPT_FOCUS_RETRY: Duration = Duration::from_millis(250);
/// How long the account just used stays preselected for the same window.
const REMEMBER_ACCOUNT: Duration = Duration::from_secs(120);
/// A page can still be settling just after focus returns, so the check made
/// right before typing gets a few tries.
const RECHECK_ATTEMPTS: u32 = 4;
const RECHECK_DELAY: Duration = Duration::from_millis(150);
const CAPTURE_RETRIES: u32 = 4;
const CAPTURE_RETRY_DELAY: Duration = Duration::from_millis(200);

/// The window and field the popup was opened for.
#[derive(Clone)]
struct Session {
    target: platform::Target,
    /// What accounts are matched against, if it can be confirmed.
    key: Option<String>,
    label: String,
    is_password: Option<bool>,
}

impl Session {
    fn capture(target: platform::Target) -> Self {
        let process = platform::target_process_name(target);
        let in_browser = process.as_deref().is_some_and(matching::is_browser);
        let mut focus = platform::inspect_focus();
        let mut key = matching::context_key(process.as_deref(), focus.url.as_deref());
        // Browsers only build this information once something asks for it, so
        // the first read after a browser starts usually comes back empty.
        let mut retries = 0;
        while in_browser && key.is_none() && retries < CAPTURE_RETRIES {
            std::thread::sleep(CAPTURE_RETRY_DELAY);
            focus = platform::inspect_focus();
            key = matching::context_key(process.as_deref(), focus.url.as_deref());
            retries += 1;
        }

        let title = platform::target_title(target);
        let label = match &key {
            Some(key) if in_browser => matching::display_key(key).to_string(),
            None if in_browser => format!("{title} (site not confirmed)"),
            _ => title,
        };
        Self {
            target,
            key,
            label,
            is_password: focus.is_password,
        }
    }
}

struct LastFill {
    account_id: u32,
    field: Field,
    target: platform::Target,
    at: Instant,
}

#[derive(Default)]
struct AppState {
    session: Mutex<Option<Session>>,
    last_fill: Mutex<Option<LastFill>>,
    vault: Mutex<Option<Vault>>,
    vault_path: OnceLock<PathBuf>,
    /// While a form is open, the popup stays up if the user switches away,
    /// for example to copy a password from another app.
    pinned: AtomicBool,
    /// The popup opened by itself to ask for the master password. Startup apps
    /// can take focus at any moment, so it stays up until answered or dismissed.
    unlock_prompt: AtomicBool,
    /// Chosen in the file dialog. The page never supplies a path itself.
    restore_path: Mutex<Option<PathBuf>>,
    /// The user came back to the PC (unlock, wake, screen on). The master
    /// password is asked for once the desktop is showing.
    prompt_due: AtomicBool,
    /// The tray's "Start with Windows" item, kept so it can show changes made
    /// outside the menu.
    autostart_item: OnceLock<CheckMenuItem<tauri::Wry>>,
}

impl AppState {
    fn path(&self) -> &PathBuf {
        self.vault_path.get().expect("set during setup")
    }

    fn with_vault<T>(
        &self,
        action: impl FnOnce(&mut Vault) -> Result<T, crypass_vault::Error>,
    ) -> Result<T, String> {
        let mut guard = self.vault.lock().unwrap();
        let vault = guard.as_mut().ok_or("Crypass is locked.")?;
        action(vault).map_err(|e| e.to_string())
    }
}

/// Passwords are never part of this: they stay on the Rust side.
#[derive(Clone, Serialize)]
struct AccountSummary {
    id: u32,
    label: String,
    username: String,
    /// Saved for the window being filled.
    matched: bool,
    sites: Vec<SavedSite>,
}

#[derive(Clone, Serialize)]
struct SavedSite {
    key: String,
    label: String,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum VaultStatus {
    Setup,
    Locked,
    Unlocked,
}

#[derive(Clone, Serialize)]
struct PopupView {
    status: VaultStatus,
    target_title: String,
    accounts: Vec<AccountSummary>,
    selected_id: Option<u32>,
    initial_field: Field,
    min_password_chars: usize,
    hello_enabled: bool,
    sign_in_unlock: bool,
    /// The site or app being filled, if it's confirmed. A new account can be
    /// saved for it straight away.
    site: Option<SavedSite>,
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Field {
    Username,
    Password,
    /// The username, then Tab, then the password.
    Both,
}

/// How hard a warning is to get past.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum ConfirmKind {
    /// The account may be going to the wrong site. Needs Ctrl+Enter, so a
    /// habitual second Enter can't send it.
    Site,
    /// The password would be visible. A second Enter is enough.
    Field,
}

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum FillOutcome {
    Done,
    /// Nothing was typed. Filling again with `confirmed` set goes ahead.
    Confirm { message: String, kind: ConfirmKind },
    /// The username was typed, but the password field couldn't be confirmed.
    Partial { message: String },
}

fn main_window(app: &AppHandle) -> WebviewWindow {
    app.get_webview_window("main")
        .expect("the main window is defined in tauri.conf.json")
}

/// Accounts saved for this window come first.
fn summaries(vault: &Vault, key: Option<&str>) -> Vec<AccountSummary> {
    let mut accounts: Vec<AccountSummary> = vault
        .entries()
        .iter()
        .map(|e| AccountSummary {
            id: e.id,
            label: e.label.clone(),
            username: e.username.clone(),
            matched: key.is_some_and(|key| e.matches.iter().any(|m| m == key)),
            sites: e
                .matches
                .iter()
                .map(|m| SavedSite {
                    key: m.clone(),
                    label: matching::display_key(m).to_string(),
                })
                .collect(),
        })
        .collect();
    accounts.sort_by_key(|a| !a.matched);
    accounts
}

fn current_view(state: &AppState) -> PopupView {
    let session = state.session.lock().unwrap().clone();
    let key = session.as_ref().and_then(|s| s.key.as_deref());
    let guard = state.vault.lock().unwrap();
    let (status, accounts) = match guard.as_ref() {
        Some(vault) => (VaultStatus::Unlocked, summaries(vault, key)),
        None if state.path().exists() => (VaultStatus::Locked, Vec::new()),
        None => (VaultStatus::Setup, Vec::new()),
    };

    // Filling the same window again usually means the next field of one login.
    let last_fill = state.last_fill.lock().unwrap();
    let recent = last_fill.as_ref().filter(|last| {
        session.as_ref().is_some_and(|s| s.target == last.target)
            && last.at.elapsed() < REMEMBER_ACCOUNT
            && accounts.iter().any(|a| a.id == last.account_id)
    });

    let is_password = session.as_ref().and_then(|s| s.is_password);
    let initial_field = match (is_password, recent) {
        (Some(true), _) => Field::Password,
        (Some(false), _) => Field::Username,
        (None, Some(last)) if last.field == Field::Username => Field::Password,
        (None, _) => Field::Username,
    };

    PopupView {
        status,
        site: key.map(|key| SavedSite {
            key: key.to_string(),
            label: matching::display_key(key).to_string(),
        }),
        target_title: session.as_ref().map(|s| s.label.clone()).unwrap_or_default(),
        selected_id: recent.map(|last| last.account_id),
        initial_field,
        accounts,
        min_password_chars: crypass_vault::MIN_PASSWORD_CHARS,
        hello_enabled: crypass_vault::quick_unlock_enabled(state.path()),
        sign_in_unlock: crypass_vault::sign_in_unlock_enabled(state.path()),
    }
}

fn on_shortcut(app: &AppHandle) {
    // This must happen before the popup is shown and takes focus.
    let target = platform::capture_target();
    if main_window(app).is_visible().unwrap_or(false) {
        // The unlock prompt can be open while the user is in another window, so
        // the shortcut means that window's field. Otherwise it closes the popup.
        let prompting = app.state::<AppState>().unlock_prompt.load(Ordering::SeqCst);
        if !(prompting && target.is_some()) {
            close_and_restore(app);
            return;
        }
    }
    show_popup(app, target.map(Session::capture), false);
}

/// With "Unlock with Windows sign-in" on, opens the vault without asking.
/// Returns whether the vault is open afterwards. Any failure just means the
/// master password is asked for as usual.
fn try_sign_in_unlock(state: &AppState) -> bool {
    let mut vault = state.vault.lock().unwrap();
    if vault.is_some() {
        return true;
    }
    if !crypass_vault::sign_in_unlock_enabled(state.path()) {
        return false;
    }
    match Vault::open_with_sign_in(state.path(), platform::unprotect_for_user) {
        Ok(opened) => {
            *vault = Some(opened);
            true
        }
        Err(_) => false,
    }
}

/// Keeps "Unlock with Windows sign-in" working after the vault key changed.
fn renew_sign_in_unlock(state: &AppState) -> Result<(), String> {
    state.with_vault(|v| v.enable_sign_in_unlock(platform::protect_for_user))
}

/// Asks for the master password without waiting for the shortcut.
fn prompt_unlock(app: &AppHandle) {
    let state = app.state::<AppState>();
    // Nothing to ask: signing in to Windows was enough.
    if state.path().exists() && try_sign_in_unlock(&state) {
        return;
    }
    // Several signals can arrive for one return to the PC. Showing the prompt
    // again would wipe anything already typed into it.
    if state.unlock_prompt.load(Ordering::SeqCst) && main_window(app).is_visible().unwrap_or(false) {
        return;
    }
    let needs_unlock = state.vault.lock().unwrap().is_none() && state.path().exists();
    if needs_unlock {
        show_popup(app, None, true);
        hold_prompt_focus(app.clone());
    }
}

/// Windows can refuse a background app focus, and startup apps can take it, which
/// would leave the prompt on screen but not ready to type in. This keeps asking
/// until the user does something, so it never pulls focus away from their work.
fn hold_prompt_focus(app: AppHandle) {
    std::thread::spawn(move || {
        let started = Instant::now();
        while started.elapsed() < PROMPT_FOCUS_TIME {
            std::thread::sleep(PROMPT_FOCUS_RETRY);
            let user_acted = platform::idle_time().is_some_and(|idle| idle < started.elapsed());
            let prompting = app.state::<AppState>().unlock_prompt.load(Ordering::SeqCst);
            if user_acted || !prompting {
                return;
            }
            let window = main_window(&app);
            // Hidden while Windows Hello asks: focusing it then would pull
            // focus away from Hello's own window.
            if !window.is_visible().unwrap_or(false) {
                continue;
            }
            if !window.is_focused().unwrap_or(true) {
                let _ = window.set_focus();
            }
        }
    });
}

fn show_popup(app: &AppHandle, session: Option<Session>, unlock_prompt: bool) {
    let window = main_window(app);
    let state = app.state::<AppState>();

    state.pinned.store(false, Ordering::SeqCst);
    state.unlock_prompt.store(unlock_prompt, Ordering::SeqCst);
    *state.session.lock().unwrap() = session;
    if state.path().exists() {
        try_sign_in_unlock(&state);
    }

    if let Ok(size) = window.outer_size() {
        if let Some((x, y)) = platform::popup_position(size.width, size.height) {
            let _ = window.set_position(PhysicalPosition::new(x, y));
        }
    }

    let _ = window.emit("popup-opened", current_view(&state));
    let _ = window.show();
    let _ = window.set_focus();
}

fn close_and_restore(app: &AppHandle) {
    let _ = main_window(app).hide();
    let state = app.state::<AppState>();
    state.pinned.store(false, Ordering::SeqCst);
    state.unlock_prompt.store(false, Ordering::SeqCst);
    let session = state.session.lock().unwrap().take();
    if let Some(session) = session {
        platform::restore_focus(session.target);
    }
}

fn lock(app: &AppHandle) {
    let state = app.state::<AppState>();
    // Dropping the vault wipes the key and accounts from its memory.
    *state.vault.lock().unwrap() = None;
    *state.last_fill.lock().unwrap() = None;
    state.pinned.store(false, Ordering::SeqCst);
    state.unlock_prompt.store(false, Ordering::SeqCst);
    let window = main_window(app);
    // Clears anything still typed into a form.
    let _ = window.emit("locked", ());
    let _ = window.hide();
}

fn lock_if_unlocked(app: &AppHandle) {
    let unlocked = app.state::<AppState>().vault.lock().unwrap().is_some();
    if unlocked {
        lock(app);
    }
}

/// Asks for the master password if the user left the PC and is now back at
/// the desktop. While the lock screen is up it waits, and a later call asks.
fn prompt_if_back(app: &AppHandle) {
    if platform::session_is_locked() {
        return;
    }
    if app.state::<AppState>().prompt_due.swap(false, Ordering::SeqCst) {
        prompt_unlock(app);
    }
}

/// What Windows reports straight away. Leaving locks at once; coming back asks
/// for the master password. Coming back never locks: it can arrive just after
/// the user has already unlocked.
fn on_system_event(app: &AppHandle, event: platform::SystemEvent) {
    match event {
        platform::SystemEvent::Away => lock_if_unlocked(app),
        platform::SystemEvent::Back => {
            app.state::<AppState>().prompt_due.store(true, Ordering::SeqCst);
            prompt_if_back(app);
        }
    }
}

/// Locks after inactivity, when Windows locks, and after the PC sleeps. After
/// the last two, it asks for the master password once the user is back.
///
/// Windows' own notifications (`on_system_event`) handle most of this as it
/// happens. This check is the fallback for anything they miss, and it shows a
/// prompt that had to wait for the lock screen to go.
fn start_auto_lock(app: AppHandle, idle_limit: Duration) {
    std::thread::spawn(move || {
        let mut last_check = SystemTime::now();
        loop {
            std::thread::sleep(AUTO_LOCK_CHECK);

            let now = SystemTime::now();
            let woke_up = now
                .duration_since(last_check)
                .map_or(true, |gap| gap > SLEEP_GAP);
            last_check = now;

            let idle = platform::idle_time().is_some_and(|idle| idle >= idle_limit);
            if woke_up || idle || platform::session_is_locked() {
                lock_if_unlocked(&app);
            }

            if woke_up || platform::lock_screen_is_up() {
                app.state::<AppState>().prompt_due.store(true, Ordering::SeqCst);
            }
            prompt_if_back(&app);
        }
    });
}

/// The startup entry holds the path of the exe that turned it on. If the exe
/// has since been moved or replaced, this points it at the copy now running, so
/// the next sign-in still starts Crypass. An entry turned off in Windows
/// Settings counts as not enabled and is left alone.
fn refresh_autostart(app: &AppHandle) {
    // A development build must never take over the startup entry.
    if cfg!(debug_assertions) {
        return;
    }
    let manager = app.autolaunch();
    if manager.is_enabled().unwrap_or(false) {
        let _ = manager.enable();
    }
}

/// A new vault is only useful if Crypass is running when the user needs it, so
/// it starts with Windows from then on. The tray menu can turn that off.
fn enable_autostart(app: &AppHandle) {
    if cfg!(debug_assertions) {
        return;
    }
    if app.autolaunch().enable().is_ok() {
        if let Some(item) = app.state::<AppState>().autostart_item.get() {
            let _ = item.set_checked(true);
        }
    }
}

fn auto_lock_idle_limit() -> Duration {
    // Lets automated tests avoid a 10 minute wait. Not compiled into release builds.
    #[cfg(debug_assertions)]
    if let Some(seconds) = std::env::var("CRYPASS_IDLE_SECS")
        .ok()
        .and_then(|value| value.parse().ok())
    {
        return Duration::from_secs(seconds);
    }
    AUTO_LOCK_IDLE
}

fn back_up_vault(app: &AppHandle) {
    let app = app.clone();
    // Dialogs block, so they can't run on the UI thread.
    std::thread::spawn(move || {
        let vault_path = app.state::<AppState>().path().clone();
        if !vault_path.exists() {
            show_message(&app, "Create your vault first.", MessageDialogKind::Info);
            return;
        }

        let Some(destination) = app
            .dialog()
            .file()
            .set_title("Save vault backup")
            .set_file_name("crypass-backup.crypass")
            .add_filter("Crypass vault", &["crypass"])
            .blocking_save_file()
        else {
            return;
        };

        let result = destination.into_path().map_err(|e| e.to_string()).and_then(|path| {
            crypass_vault::export_backup(&vault_path, &path).map_err(|e| e.to_string())
        });
        match result {
            Ok(()) => show_message(
                &app,
                "Backup saved. It's encrypted and opens with your master password.",
                MessageDialogKind::Info,
            ),
            Err(message) => show_message(
                &app,
                &format!("The backup failed. {message}"),
                MessageDialogKind::Error,
            ),
        }
    });
}

fn show_message(app: &AppHandle, message: &str, kind: MessageDialogKind) {
    app.dialog()
        .message(message)
        .title("Crypass")
        .kind(kind)
        .blocking_show();
}

#[tauri::command]
fn popup_state(state: State<'_, AppState>) -> PopupView {
    current_view(&state)
}

/// Nothing works until a vault exists, so setup opens by itself on first run.
/// The page calls this once it has loaded: a popup shown before then loses
/// focus while the webview starts, which closes it straight away.
#[tauri::command]
fn page_ready(app: AppHandle, state: State<'_, AppState>) {
    if !state.path().exists() {
        show_popup(&app, None, false);
    } else if std::env::args().any(|arg| arg == AUTOSTART_ARG) {
        prompt_unlock(&app);
    }
}

#[tauri::command]
fn cancel(app: AppHandle) {
    close_and_restore(&app);
}

#[tauri::command]
fn set_pinned(state: State<'_, AppState>, pinned: bool) {
    state.pinned.store(pinned, Ordering::SeqCst);
}

// Key derivation is deliberately slow, so these two run off the UI thread and
// don't hold the vault lock while it runs.
#[tauri::command]
async fn create_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<PopupView, String> {
    let password = Zeroizing::new(password);
    let vault = Vault::create(state.path(), &password).map_err(|e| e.to_string())?;
    *state.vault.lock().unwrap() = Some(vault);
    enable_autostart(&app);
    Ok(current_view(&state))
}

#[tauri::command]
async fn unlock(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<PopupView, String> {
    let password = Zeroizing::new(password);
    let vault = Vault::open(state.path(), &password).map_err(|e| e.to_string())?;
    *state.vault.lock().unwrap() = Some(vault);
    close_if_prompted(&app, &state);
    Ok(current_view(&state))
}

/// The unlock prompt wasn't opened for a field, so there's nothing to pick an
/// account for. Returns whether it closed.
fn close_if_prompted(app: &AppHandle, state: &AppState) -> bool {
    let prompted = state.unlock_prompt.swap(false, Ordering::SeqCst);
    if prompted {
        let _ = main_window(app).hide();
    }
    prompted
}

fn show_again(window: &WebviewWindow) {
    let _ = window.show();
    let _ = window.set_focus();
}

// Windows Hello waits for the user, so its commands run off the UI thread. The
// popup hides meanwhile because it's always on top and would cover Hello's window.
#[tauri::command]
async fn unlock_with_hello(app: AppHandle, state: State<'_, AppState>) -> Result<PopupView, String> {
    let window = main_window(&app);
    let _ = window.hide();
    let opened = platform::hello_secret().map(Zeroizing::new).and_then(|secret| {
        Vault::open_with_quick_unlock(state.path(), &secret).map_err(|e| e.to_string())
    });
    match opened {
        Ok(vault) => {
            *state.vault.lock().unwrap() = Some(vault);
            if !close_if_prompted(&app, &state) {
                show_again(&window);
            }
            Ok(current_view(&state))
        }
        Err(message) => {
            show_again(&window);
            Err(message)
        }
    }
}

#[tauri::command]
async fn enable_hello(app: AppHandle, state: State<'_, AppState>) -> Result<PopupView, String> {
    let window = main_window(&app);
    let _ = window.hide();
    let secret = platform::hello_enrol().map(Zeroizing::new);
    show_again(&window);
    let secret = secret?;
    state.with_vault(|v| v.enable_quick_unlock(&secret))?;
    Ok(current_view(&state))
}

#[tauri::command]
async fn disable_hello(state: State<'_, AppState>) -> Result<PopupView, String> {
    crypass_vault::disable_quick_unlock(state.path()).map_err(|e| e.to_string())?;
    platform::hello_remove();
    Ok(current_view(&state))
}

#[tauri::command]
fn enable_sign_in_unlock(state: State<'_, AppState>) -> Result<PopupView, String> {
    renew_sign_in_unlock(&state)?;
    Ok(current_view(&state))
}

#[tauri::command]
fn disable_sign_in_unlock(state: State<'_, AppState>) -> Result<PopupView, String> {
    crypass_vault::disable_sign_in_unlock(state.path()).map_err(|e| e.to_string())?;
    Ok(current_view(&state))
}

#[tauri::command]
async fn change_master_password(
    state: State<'_, AppState>,
    current: String,
    new: String,
) -> Result<PopupView, String> {
    let current = Zeroizing::new(current);
    let new = Zeroizing::new(new);
    let sign_in = crypass_vault::sign_in_unlock_enabled(state.path());
    state.with_vault(|v| v.change_password(&current, &new))?;
    // The change removed the saved key, which was for the old password. The
    // setting stays on, so it's saved again for the new one.
    if sign_in {
        let _ = renew_sign_in_unlock(&state);
    }
    Ok(current_view(&state))
}

/// Returns the chosen file's name, or nothing if the dialog was cancelled.
#[tauri::command]
async fn pick_backup(app: AppHandle, state: State<'_, AppState>) -> Result<Option<String>, String> {
    // The dialog takes focus, which must not dismiss the popup behind it.
    state.pinned.store(true, Ordering::SeqCst);
    let window = main_window(&app);
    let Some(file) = app
        .dialog()
        .file()
        .set_title("Choose a Crypass backup")
        .add_filter("Crypass vault", &["crypass", "before-restore", "bak"])
        .set_parent(&window)
        .blocking_pick_file()
    else {
        return Ok(None);
    };

    let path = file.into_path().map_err(|e| e.to_string())?;
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    *state.restore_path.lock().unwrap() = Some(path);
    Ok(Some(name))
}

#[tauri::command]
async fn restore_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    password: String,
) -> Result<PopupView, String> {
    let password = Zeroizing::new(password);
    let backup = state
        .restore_path
        .lock()
        .unwrap()
        .clone()
        .ok_or("Choose a backup first.")?;
    let sign_in = crypass_vault::sign_in_unlock_enabled(state.path());
    let vault = crypass_vault::restore_backup(&backup, state.path(), &password)
        .map_err(|e| e.to_string())?;

    *state.vault.lock().unwrap() = Some(vault);
    // The restore removed the old vault's saved key. Keep the setting as it was.
    if sign_in {
        let _ = renew_sign_in_unlock(&state);
    }
    // Account numbers from the replaced vault mean nothing in this one.
    *state.last_fill.lock().unwrap() = None;
    *state.restore_path.lock().unwrap() = None;
    close_if_prompted(&app, &state);
    Ok(current_view(&state))
}

#[tauri::command]
fn generate_password() -> String {
    crypass_vault::generator::generate(crypass_vault::generator::DEFAULT_LENGTH)
}

/// With `save_site`, the account is saved for the site or app being filled, so
/// its first fill there needs no extra step.
#[tauri::command]
fn add_account(
    state: State<'_, AppState>,
    label: String,
    username: String,
    password: String,
    save_site: bool,
) -> Result<PopupView, String> {
    let password = Zeroizing::new(password);
    // Taken from the session, never from the page.
    let site = save_site
        .then(|| state.session.lock().unwrap().as_ref().and_then(|s| s.key.clone()))
        .flatten();
    state.with_vault(|v| {
        let id = v.add(&label, &username, &password)?;
        if let Some(site) = &site {
            v.add_match(id, site)?;
        }
        Ok(id)
    })?;
    Ok(current_view(&state))
}

/// An empty password keeps the current one.
#[tauri::command]
fn update_account(
    state: State<'_, AppState>,
    id: u32,
    label: String,
    username: String,
    password: String,
) -> Result<PopupView, String> {
    let password = Zeroizing::new(password);
    let new_password = (!password.is_empty()).then_some(password.as_str());
    state.with_vault(|v| v.update(id, &label, &username, new_password))?;
    Ok(current_view(&state))
}

#[tauri::command]
fn remove_site(state: State<'_, AppState>, id: u32, key: String) -> Result<PopupView, String> {
    state.with_vault(|v| v.remove_match(id, &key))?;
    Ok(current_view(&state))
}

#[tauri::command]
fn delete_account(state: State<'_, AppState>, id: u32) -> Result<PopupView, String> {
    state.with_vault(|v| v.remove(id))?;
    Ok(current_view(&state))
}

// Async so waiting on focus and typing run off the UI thread.
#[tauri::command]
async fn fill(
    app: AppHandle,
    state: State<'_, AppState>,
    account_id: u32,
    field: Field,
    confirmed: bool,
) -> Result<FillOutcome, String> {
    let session = state
        .session
        .lock()
        .unwrap()
        .clone()
        .ok_or("No window to fill. Click a field and press the shortcut again.")?;
    let target = session.target;
    if platform::target_is_elevated(target) {
        return Err(
            "This app is running as administrator, so Windows blocks Crypass from typing into it."
                .into(),
        );
    }

    // Filling both starts in the username field.
    if field == Field::Both && session.is_password == Some(true) {
        return Err(
            "The password field is selected. Click the email field first, or press Enter to fill only the password."
                .into(),
        );
    }

    let (first, then_password, learn) = {
        let guard = state.vault.lock().unwrap();
        let vault = guard.as_ref().ok_or("Crypass is locked.")?;
        let entry = vault
            .entry(account_id)
            .ok_or("That account no longer exists.")?;

        let decision = matching::check(&entry.matches, session.key.as_deref());
        if !confirmed {
            if let Some((message, kind)) =
                confirmation_message(&entry.label, &session, field, &decision)
            {
                return Ok(FillOutcome::Confirm { message, kind });
            }
        }

        let username = || Zeroizing::new(entry.username.clone());
        let password = || Zeroizing::new(entry.password.clone());
        let (first, then_password) = match field {
            Field::Username => (username(), None),
            Field::Password => (password(), None),
            Field::Both => (username(), Some(password())),
        };
        (first, then_password, decision.learn)
    };
    if first.is_empty() {
        return Err("This account has no email saved.".into());
    }

    let window = main_window(&app);
    let result = window
        .hide()
        .map_err(|e| e.to_string())
        .and_then(|_| type_into(&session, &first));

    if let Err(message) = result {
        // Bring the popup back because it's the only place to show the error.
        show_again(&window);
        return Err(message);
    }

    state.session.lock().unwrap().take();
    if let Some(key) = learn {
        // The fill already worked. If this save fails, the site is just
        // learned on a later fill.
        let _ = state.with_vault(|v| v.add_match(account_id, &key));
    }

    let outcome = match then_password {
        Some(password) => match type_password_after_tab(&session, &password) {
            Ok(()) => FillOutcome::Done,
            Err(message) => FillOutcome::Partial { message },
        },
        None => FillOutcome::Done,
    };
    // After only the username, opening Crypass again offers this account's password.
    let filled = match outcome {
        FillOutcome::Partial { .. } => Field::Username,
        _ => field,
    };
    *state.last_fill.lock().unwrap() = Some(LastFill {
        account_id,
        field: filled,
        target,
        at: Instant::now(),
    });
    if matches!(outcome, FillOutcome::Partial { .. }) {
        show_again(&window);
    }
    Ok(outcome)
}

fn confirmation_message(
    label: &str,
    session: &Session,
    field: Field,
    decision: &matching::Decision,
) -> Option<(String, ConfirmKind)> {
    let anyway = "Press Ctrl+Enter to fill anyway.";
    match &decision.warning {
        Some(Warning::DifferentSite { saved }) => {
            let here = session.key.as_deref().map_or("", matching::display_key);
            Some((
                format!("{label} is saved for {saved}, but this page is {here}. Check the address. {anyway}"),
                ConfirmKind::Site,
            ))
        }
        Some(Warning::UnconfirmedSite { saved }) => Some((
            format!("{label} is saved for {saved}, but this page's address can't be read. {anyway}"),
            ConfirmKind::Site,
        )),
        None if field == Field::Password && session.is_password == Some(false) => Some((
            "This isn't a password field, so the password would be visible. Press Enter again to fill anyway."
                .into(),
            ConfirmKind::Field,
        )),
        None => None,
    }
}

/// Moves to the next field and types the password there, but only once that
/// field is confirmed to be a password field on the same site. Many sign-ins
/// ask for the email and the password on separate pages, and then the next
/// field is something else.
fn type_password_after_tab(session: &Session, password: &str) -> Result<(), String> {
    let stopped = "The email was filled, but the password wasn't typed";
    platform::press_tab(session.target)?;

    let mut in_password_field = false;
    for _ in 0..RECHECK_ATTEMPTS {
        std::thread::sleep(RECHECK_DELAY);
        if platform::inspect_focus().is_password == Some(true) {
            in_password_field = true;
            break;
        }
    }
    if !in_password_field {
        return Err(format!(
            "{stopped} because the next field isn't a password field. Click the password field and press Ctrl+Shift+Space."
        ));
    }
    if !site_is_unchanged(session) {
        return Err(format!("{stopped} because the page changed."));
    }
    platform::type_text(session.target, password)
        .map_err(|message| format!("{stopped} completely. {message}"))
}

fn type_into(session: &Session, value: &str) -> Result<(), String> {
    if !platform::wait_for_keys_released() {
        return Err("Nothing was typed because a key was still held down.".into());
    }
    if !platform::restore_focus(session.target) {
        return Err("Nothing was typed because the original window couldn't get focus back.".into());
    }
    if !site_is_unchanged(session) {
        return Err(
            "Nothing was typed because the page changed. Press Esc, check the address, and open Crypass again."
                .into(),
        );
    }
    platform::type_text(session.target, value)
}

/// The page may have navigated while the popup was open, and a secret must only
/// reach the site the user was shown.
fn site_is_unchanged(session: &Session) -> bool {
    let Some(expected) = session.key.as_deref() else {
        return true;
    };
    let process = platform::target_process_name(session.target);
    for attempt in 0..RECHECK_ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(RECHECK_DELAY);
        }
        let focus = platform::inspect_focus();
        let key = matching::context_key(process.as_deref(), focus.url.as_deref());
        if key.as_deref() == Some(expected) {
            return true;
        }
    }
    false
}

fn toggle_autostart(app: &AppHandle, item: &CheckMenuItem<tauri::Wry>) {
    let enable = item.is_checked().unwrap_or(false);
    let manager = app.autolaunch();
    let result = if enable {
        manager.enable()
    } else {
        manager.disable()
    };
    if let Err(error) = result {
        // Show what's really set, not what was clicked.
        let _ = item.set_checked(!enable);
        let app = app.clone();
        std::thread::spawn(move || {
            show_message(
                &app,
                &format!("Couldn't change the startup setting. {error}"),
                MessageDialogKind::Error,
            );
        });
    }
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open Crypass", true, None::<&str>)?;
    let lock_item = MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?;
    let backup = MenuItem::with_id(app, "backup", "Back Up Vault...", true, None::<&str>)?;
    let autostart = CheckMenuItem::with_id(
        app,
        "autostart",
        "Start with Windows",
        true,
        app.autolaunch().is_enabled().unwrap_or(false),
        None::<&str>,
    )?;
    let _ = app.state::<AppState>().autostart_item.set(autostart.clone());
    let quit = MenuItem::with_id(app, "quit", "Quit Crypass", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &lock_item, &backup, &autostart, &quit])?;
    let mut tray = TrayIconBuilder::new()
        .tooltip("Crypass (Ctrl+Shift+Space)")
        .menu(&menu)
        .on_menu_event(move |app, event| match event.id().as_ref() {
            // No fill target: the foreground window is the taskbar here.
            "open" => show_popup(app, None, false),
            "lock" => lock(app),
            "backup" => back_up_vault(app),
            "autostart" => toggle_autostart(app, &autostart),
            "quit" => app.exit(0),
            _ => {}
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

fn vault_path(app: &AppHandle) -> Result<PathBuf, Box<dyn std::error::Error>> {
    // Lets automated tests use a throwaway vault. Not compiled into release builds.
    #[cfg(debug_assertions)]
    if let Ok(path) = std::env::var("CRYPASS_VAULT_PATH") {
        return Ok(path.into());
    }
    let dir = app.path().app_data_dir()?;
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join("vault.crypass"))
}

fn main() {
    tauri::Builder::default()
        // Must come first. Starting Crypass again, for example from its icon
        // while it's already in the tray, opens the copy that's running.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_popup(app, None, false);
        }))
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec![AUTOSTART_ARG]),
        ))
        .plugin(tauri_plugin_dialog::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state() == ShortcutState::Pressed {
                        on_shortcut(app);
                    }
                })
                .build(),
        )
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            popup_state,
            page_ready,
            cancel,
            set_pinned,
            create_vault,
            unlock,
            add_account,
            update_account,
            remove_site,
            delete_account,
            fill,
            unlock_with_hello,
            enable_hello,
            disable_hello,
            enable_sign_in_unlock,
            disable_sign_in_unlock,
            change_master_password,
            pick_backup,
            restore_backup,
            generate_password
        ])
        .on_window_event(|window, event| {
            // Clicking elsewhere dismisses the popup. Focus stays where the user clicked.
            if let WindowEvent::Focused(false) = event {
                let state = window.state::<AppState>();
                let stays_open = state.pinned.load(Ordering::SeqCst)
                    || state.unlock_prompt.load(Ordering::SeqCst);
                if !stays_open {
                    let _ = window.hide();
                }
            }
        })
        .setup(|app| {
            let handle = app.handle();
            let path = vault_path(handle)?;
            let _ = handle.state::<AppState>().vault_path.set(path);

            setup_tray(handle)?;
            refresh_autostart(handle);
            let events_app = handle.clone();
            platform::watch_system_events(move |event| on_system_event(&events_app, event));
            // Without the shortcut, the tray still works, so Crypass keeps running
            // and says why instead of closing without a word.
            if let Err(error) = app.global_shortcut().register(SHORTCUT) {
                let app = handle.clone();
                std::thread::spawn(move || {
                    show_message(
                        &app,
                        &format!(
                            "Ctrl+Shift+Space is already used by another app, so it won't open Crypass. \
                             Use the tray icon instead, or close the other app and restart Crypass.\n\n{error}"
                        ),
                        MessageDialogKind::Warning,
                    );
                });
            }
            start_auto_lock(handle.clone(), auto_lock_idle_limit());
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Crypass");
}
