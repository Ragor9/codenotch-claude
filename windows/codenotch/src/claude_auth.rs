//! User-initiated sign-in through the standalone Claude Code CLI. OAuth stays in
//! the CLI: no codes, tokens, browser URLs or credential writes cross widget IPC.
use serde::Serialize;
use std::{process::{Child, Command}, sync::{atomic::{AtomicBool, AtomicU64, Ordering}, Mutex}, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

static BUSY: AtomicBool = AtomicBool::new(false);
static MESSAGE: Mutex<String> = Mutex::new(String::new());
static PROFILE_ID: Mutex<Option<String>> = Mutex::new(None);
/// When the running sign-in is given up on, in ms since the epoch; 0 when none is running.
static DEADLINE: AtomicU64 = AtomicU64::new(0);
const LOGIN_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// The lock guards one short line of status text. A panic while it is held would
/// poison it and take the whole card down with `unwrap`, which is a steep price
/// for a string nobody has to trust — so take it back and carry on.
fn message() -> std::sync::MutexGuard<'static, String> {
    MESSAGE.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Serialize)]
pub struct AuthState { pub busy: bool, pub message: String, pub profile_id: Option<String>, pub deadline: u64 }

pub fn state() -> AuthState {
    // Do not hold the message mutex while acquiring the profile mutex: usage
    // acknowledgement holds the profile while clearing the corresponding line.
    let status_message = message().clone();
    let profile_id = PROFILE_ID.lock().unwrap_or_else(|e| e.into_inner()).clone();
    AuthState { busy: BUSY.load(Ordering::Acquire), message: status_message, profile_id, deadline: DEADLINE.load(Ordering::Acquire) }
}

/// Shared with background renewal so the two native clients cannot rotate the
/// same credential at once. Drop also releases the gate on spawn/error paths.
pub struct AuthGuard;
pub fn try_acquire() -> Option<AuthGuard> {
    BUSY.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).ok().map(|_| AuthGuard)
}
impl Drop for AuthGuard {
    fn drop(&mut self) { BUSY.store(false, Ordering::Release); }
}

pub fn usage_succeeded(profile_id: &str) {
    // A new login writes its profile before its message. Holding this lock
    // prevents an older successful read from erasing that newly-written message.
    let current_profile = PROFILE_ID.lock().unwrap_or_else(|e| e.into_inner());
    if !BUSY.load(Ordering::Acquire) && current_profile.as_deref() == Some(profile_id) { message().clear(); }
}

// No interpolated shell input: even paths containing apostrophes arrive in env.
///
/// Claude-only edition: written for someone who has never opened a terminal. When Claude Code is
/// not installed yet, the official installer runs first, in a child PowerShell of its own: it
/// calls `exit` and sets StrictMode, which would end this window if it ran inline (`irm | iex`).
#[cfg(windows)]
const LOGIN_SCRIPT: &str = "\
$Host.UI.RawUI.WindowTitle = 'Codenotch - Conectar ao Claude'; \
$cli = $env:CODENOTCH_CLAUDE_CLI; \
Write-Host ''; Write-Host '  Conectando o Codenotch a sua conta do Claude' -ForegroundColor Cyan; Write-Host ''; \
if (-not (Test-Path -LiteralPath $cli)) { \
  Write-Host '  Primeira vez: instalando o Claude Code (programa oficial da Anthropic).'; \
  Write-Host '  Isso leva um ou dois minutos. Nao feche esta janela.'; Write-Host ''; \
  & \"$env:SystemRoot\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoLogo -NoProfile -ExecutionPolicy Bypass -Command '[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12; irm https://claude.ai/install.ps1 | iex'; \
  if (-not (Test-Path -LiteralPath $cli)) { \
    Write-Host ''; Write-Host '  Nao deu para instalar. Confira a internet e tente de novo pelo Codenotch.' -ForegroundColor Red; \
    Start-Sleep -Seconds 20; exit 1 \
  } \
  Write-Host ''; \
}; \
Write-Host '  1. Uma pagina do Claude vai abrir no navegador.'; \
Write-Host '  2. Entre com a MESMA conta que voce usa no Claude e clique em Autorizar.'; \
Write-Host '  3. Se aparecer um codigo, copie, cole aqui nesta janela e aperte Enter.'; Write-Host ''; \
& $cli auth login --claudeai; $loginResult = $LASTEXITCODE; \
if ($loginResult -eq 0) { \
  Write-Host ''; Write-Host '  Pronto! Pode fechar esta janela. O Codenotch ja vai mostrar seu uso.' -ForegroundColor Green; Start-Sleep -Seconds 4 \
} else { \
  Write-Host ''; Write-Host '  O login nao terminou. Tente de novo pelo botao Conectar no Codenotch.' -ForegroundColor Yellow; Start-Sleep -Seconds 12 \
}; \
exit $loginResult";

/// Where the official installer puts Claude Code, for a sign-in that has to install it first.
#[cfg(windows)]
fn installer_cli_path() -> Option<std::path::PathBuf> {
    Some(dirs::home_dir()?.join(".local").join("bin").join("claude.exe"))
}

/// The same sign-in, driven by a POSIX shell inside a terminal window. The CLI path
/// travels in the environment here too, so a path with quotes in it is never parsed.
#[cfg(not(windows))]
const LOGIN_SH: &str = "echo 'Complete sign-in in your browser. Paste any code in this window.'; \"$CODENOTCH_CLAUDE_CLI\" auth login --claudeai; r=$?; if [ $r -eq 0 ]; then echo 'Sign-in complete. Codenotch will refresh automatically.'; sleep 2; else echo 'Sign-in failed or cancelled. Retry from Codenotch.'; sleep 8; fi; exit $r";

/// A terminal emulator that can run a command, in the order a desktop is likely to have one.
/// `-e` is understood by all of these; the Debian alternative comes first so the user's own
/// choice wins.
#[cfg(not(windows))]
fn terminal_emulator() -> Option<std::path::PathBuf> {
    const CANDIDATES: [&str; 8] = [
        "x-terminal-emulator",
        "gnome-terminal",
        "konsole",
        "xfce4-terminal",
        "kgx",
        "alacritty",
        "kitty",
        "xterm",
    ];
    let path = std::env::var_os("PATH")?;
    for name in CANDIDATES {
        for dir in std::env::split_paths(&path) {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn login_command(cli: &std::path::Path, profile_dir: &std::path::Path) -> Result<Command, String> {
    let term = terminal_emulator().ok_or("No terminal emulator found. Run `claude auth login` yourself.")?;
    let mut cmd = Command::new(term);
    cmd.args(["-e", "sh", "-c", LOGIN_SH]).env("CODENOTCH_CLAUDE_CLI", cli);
    cmd.current_dir(dirs::home_dir().ok_or("Home directory unavailable.")?);
    for (key, _) in std::env::vars_os() {
        let k = key.to_string_lossy();
        if k == "CLAUDECODE" || k.starts_with("CLAUDE_CODE_")
            || matches!(k.as_ref(), "CLAUDE_CONFIG_DIR" | "ANTHROPIC_API_KEY" | "ANTHROPIC_AUTH_TOKEN") {
            cmd.env_remove(&key);
        }
    }
    cmd.env("CLAUDE_CONFIG_DIR", profile_dir);
    Ok(cmd)
}

#[cfg(windows)]
fn login_command(cli: &std::path::Path, profile_dir: &std::path::Path) -> Result<Command, String> {
    let root = std::env::var_os("SystemRoot").ok_or("Windows directory unavailable.")?;
    let mut cmd = Command::new(std::path::PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe"));
    cmd.args(["-NoLogo", "-NoProfile", "-Command", LOGIN_SCRIPT]).env("CODENOTCH_CLAUDE_CLI", cli);
    cmd.current_dir(dirs::home_dir().ok_or("Home directory unavailable.")?);
    // A widget launched inside a Claude session must not inherit that session's
    // auth or take the headless refresh-token login branch instead of the browser.
    for (key, _) in std::env::vars_os() {
        let k = key.to_string_lossy();
        if k == "CLAUDECODE" || k.starts_with("CLAUDE_CODE_")
            || matches!(k.as_ref(), "CLAUDE_CONFIG_DIR" | "ANTHROPIC_API_KEY" | "ANTHROPIC_AUTH_TOKEN") {
            cmd.env_remove(&key);
        }
    }
    #[cfg(windows)] {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0000_0010); // visible console only after a user's click
    }
    cmd.env("CLAUDE_CONFIG_DIR", profile_dir);
    Ok(cmd)
}

fn terminate(child: &mut Child) {
    #[cfg(windows)] {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        if let Some(root) = std::env::var_os("SystemRoot") {
            // A .cmd CLI may have node children: terminate only this owned tree.
            let _ = Command::new(std::path::PathBuf::from(root).join("System32/taskkill.exe"))
                .args(["/PID", &child.id().to_string(), "/T", "/F"])
                .creation_flags(0x0800_0000).stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_child(child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(250)),
            _ => { terminate(child); return false; }
        }
    }
}

pub fn start_login() -> Result<(), String> {
    let home = dirs::home_dir().ok_or("Home directory unavailable")?;
    start_profile_login(&home.join(".claude"), "default")
}

pub fn start_profile_login(profile_dir: &std::path::Path, profile_id: &str) -> Result<(), String> {
    start_profile_login_within(profile_dir, profile_id, LOGIN_TIMEOUT, |_| {})
}

/// `ended` runs once the sign-in window has closed or been given up on, before another sign-in
/// can start, with whether the CLI reported success.
pub fn start_profile_login_within(profile_dir: &std::path::Path, profile_id: &str, timeout: Duration,
    ended: impl FnOnce(bool) + Send + 'static) -> Result<(), String> {
    // Windows: no Claude Code yet is not an error here — the sign-in window installs it first.
    #[cfg(windows)]
    let cli = crate::usage::find_cli().or_else(installer_cli_path).ok_or("Home directory unavailable")?;
    #[cfg(not(windows))]
    let cli = crate::usage::find_cli().ok_or("Claude Code CLI not found. Install the standalone CLI first.")?;
    let guard = try_acquire().ok_or("Claude sign-in or renewal is already running.")?;
    let mut cmd = login_command(&cli, profile_dir)?;
    let mut child = cmd.spawn().map_err(|_| "Unable to open Claude sign-in window.")?;
    *PROFILE_ID.lock().unwrap_or_else(|e| e.into_inner()) = Some(profile_id.to_string());
    *message() = "Complete sign-in in the browser or terminal window.".into();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    DEADLINE.store((now + timeout).as_millis() as u64, Ordering::Release);
    let profile_id = profile_id.to_string();
    std::thread::spawn(move || {
        let ok = wait_child(&mut child, timeout);
        *message() = if ok { "Sign-in complete. Refreshing usage..." } else {
            "Sign-in cancelled, failed or timed out. Try again."
        }.into();
        DEADLINE.store(0, Ordering::Release);
        ended(ok);
        drop(guard);
        if ok { crate::usage::request_account_refresh(&profile_id); }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gate_excludes_login_and_renewal_and_releases_on_drop() {
        let guard = try_acquire().unwrap();
        assert!(try_acquire().is_none());
        assert!(state().busy);
        drop(guard);
        assert!(!state().busy);
        assert!(try_acquire().is_some());
        *PROFILE_ID.lock().unwrap_or_else(|e| e.into_inner()) = Some("work".into());
        *message() = "Sign-in complete. Refreshing usage...".into();
        usage_succeeded("default");
        assert!(!state().message.is_empty(), "an unrelated account cannot acknowledge this account's sign-in");
        usage_succeeded("work");
        assert!(state().message.is_empty());
        *PROFILE_ID.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
    #[test]
    #[cfg(windows)]
    fn paths_are_data_not_shell_source() {
        let path = std::path::Path::new(r"C:\fixture with spaces\O'Brien\claude.cmd");
        let profile = std::path::Path::new(r"C:\Users\fixture\.claude-work");
        let cmd = login_command(path, profile).unwrap();
        assert!(cmd.get_envs().any(|(k,v)| k == "CLAUDE_CONFIG_DIR" && v == Some(profile.as_os_str())));
        assert!(cmd.get_args().all(|arg| !arg.to_string_lossy().contains("O'Brien")));
        assert!(cmd.get_envs().any(|(k,v)| k == "CODENOTCH_CLAUDE_CLI" && v == Some(path.as_os_str())));
    }
    /// The sign-in script is only ever run on a click, so a typo in it would surface as a window
    /// that flashes and closes. Windows PowerShell's own parser checks it here instead.
    #[test]
    #[cfg(windows)]
    fn login_script_parses_in_windows_powershell() {
        let root = std::env::var_os("SystemRoot").unwrap();
        let ps = std::path::PathBuf::from(root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
        let out = Command::new(ps)
            .args(["-NoLogo", "-NoProfile", "-Command",
                "$e = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($env:CODENOTCH_TEST_SCRIPT, [ref]$null, [ref]$e); $e.Count; $e | ForEach-Object { $_.Message }"])
            .env("CODENOTCH_TEST_SCRIPT", LOGIN_SCRIPT)
            .output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(text.lines().next().map(str::trim), Some("0"), "parse errors:\n{text}");
    }
    #[test]
    #[cfg(windows)]
    fn failed_exit_and_timeout_are_reaped() {
        use std::os::windows::process::CommandExt;
        let root = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let where_exe = root.join("System32/where.exe");
        let mut child = Command::new(&where_exe)
            .arg("codenotch-no-such-command-394.exe").creation_flags(0x0800_0000)
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
        assert!(!wait_child(&mut child, Duration::from_secs(5)));
        let mut child = Command::new(&where_exe)
            .arg("cmd.exe").creation_flags(0x0800_0000)
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
        assert!(wait_child(&mut child, Duration::from_secs(5)));
        let mut child = Command::new(root.join("System32/ping.exe"))
            .args(["-n", "30", "127.0.0.1"]).creation_flags(0x0800_0000)
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap();
        let start = Instant::now();
        assert!(!wait_child(&mut child, Duration::from_millis(300)));
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(child.try_wait().unwrap().is_some());
    }
}
