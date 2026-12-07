//! "Administrator rights once, then never again".
//!
//! TUN needs an elevated process, and Windows asks for UAC on every elevated start. The way around
//! it that Windows itself provides: a scheduled task that runs this program with the highest
//! privileges. Creating the task needs one UAC approval (the installer does it). After that any
//! normal launch asks the task scheduler to start the elevated copy, and no prompt appears.
//!
//! Safety: the task runs whatever file sits at the registered path, so it is only registered for a
//! program under `Program Files` (writable by administrators only). A portable copy in a folder the
//! user can write to would let any user program gain admin rights through the task.

use std::{
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
    time::{Duration, Instant},
};

use base64::Engine;
use winreg::{enums::HKEY_CURRENT_USER, RegKey};

use crate::{
    error::{Error, Result},
    util::CREATE_NO_WINDOW,
};

pub const TASK_NAME: &str = crate::channel::NOW.task;
/// Passed by the task so a launch that came from it never delegates again (no loops).
pub const VIA_TASK: &str = "--via-task";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = crate::channel::NOW.task;

fn exe() -> Result<PathBuf> {
    Ok(std::env::current_exe()?)
}

/// True when `exe` lives under `%ProgramFiles%` or `%ProgramFiles(x86)%`.
pub fn is_protected_location(exe: &Path) -> bool {
    ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"]
        .iter()
        .filter_map(std::env::var_os)
        .any(|root| exe.starts_with(root))
}

/// PowerShell `-EncodedCommand` payload: base64 of the UTF-16LE script. Avoids every quoting problem.
fn ps_encode(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn powershell(script: &str) -> Result<()> {
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &ps_encode(script)])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        let text = String::from_utf8_lossy(&out.stderr);
        Err(Error::msg(format!("task scheduler: {}", text.lines().find(|l| !l.trim().is_empty()).unwrap_or("failed").trim())))
    }
}

fn schtasks(args: &[&str]) -> bool {
    Command::new("schtasks.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn install_script(exe: &Path) -> String {
    let quoted = exe.display().to_string().replace('\'', "''");
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         $exe = '{quoted}'\n\
         $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name\n\
         $action = New-ScheduledTaskAction -Execute $exe -Argument '{VIA_TASK}' -WorkingDirectory (Split-Path $exe)\n\
         $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest\n\
         $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances Parallel -Priority 4\n\
         Register-ScheduledTask -TaskName '{TASK_NAME}' -Action $action -Principal $principal -Settings $settings -Description 'Starts PrismRoute with administrator rights without a UAC prompt' -Force | Out-Null\n"
    )
}

static CACHE: Mutex<Option<(Instant, bool)>> = Mutex::new(None);

/// Is the elevated-start task registered? Cached for a few seconds: this is asked on every state refresh.
pub fn task_installed() -> bool {
    let mut c = CACHE.lock().unwrap();
    if let Some((at, v)) = *c {
        if at.elapsed() < Duration::from_secs(20) {
            return v;
        }
    }
    let v = schtasks(&["/query", "/tn", TASK_NAME]);
    *c = Some((Instant::now(), v));
    v
}

fn forget_cache() {
    *CACHE.lock().unwrap() = None;
}

/// Like `task_installed` but ignores the cache: another (elevated) process may just have changed it.
pub fn task_installed_fresh() -> bool {
    forget_cache();
    task_installed()
}

/// Register the task. Must run elevated (the installer, or `--install-tasks` after one UAC prompt).
pub fn install_task() -> Result<()> {
    let exe = exe()?;
    if !is_protected_location(&exe) && std::env::var_os("PRISM_ALLOW_UNPROTECTED_TASK").is_none() {
        return Err(Error::msg(
            "the program is not in Program Files: a task for a folder you can write to would let any program of yours gain admin rights",
        ));
    }
    powershell(&install_script(&exe))?;
    forget_cache();
    Ok(())
}

pub fn remove_task() -> Result<()> {
    let _ = set_autostart(false);
    let r = schtasks(&["/delete", "/tn", TASK_NAME, "/f"]);
    forget_cache();
    if r || !schtasks(&["/query", "/tn", TASK_NAME]) {
        Ok(())
    } else {
        Err(Error::msg("could not remove the scheduled task (administrator rights needed)"))
    }
}

/// Ask the task scheduler to start the elevated copy. The caller exits afterwards.
pub fn run_task() -> Result<()> {
    if schtasks(&["/run", "/tn", TASK_NAME]) {
        Ok(())
    } else {
        forget_cache();
        Err(Error::msg("could not start the elevated task"))
    }
}

// ---------------------------------------------------------------- process priority

/// A program started by the task scheduler gets the task's priority, and its children inherit it. Tasks registered
/// without `-Priority` run at 7 (`BELOW_NORMAL`): the WebView2 and mihomo processes ran below every other program,
/// and after a cold boot the window took minutes to appear. Lift this process back to normal before it starts any.
pub fn ensure_normal_priority() {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetPriorityClass, SetPriorityClass, BELOW_NORMAL_PRIORITY_CLASS, IDLE_PRIORITY_CLASS,
        NORMAL_PRIORITY_CLASS,
    };
    // SAFETY: the pseudo-handle of the current process needs no closing and is always valid
    unsafe {
        let me = GetCurrentProcess();
        let class = GetPriorityClass(me);
        if class == BELOW_NORMAL_PRIORITY_CLASS || class == IDLE_PRIORITY_CLASS {
            SetPriorityClass(me, NORMAL_PRIORITY_CLASS);
        }
    }
}

/// The task's `<Priority>` (Task Scheduler's default, 7, when the XML names none).
fn task_priority_in(xml: &str) -> u8 {
    xml.split_once("<Priority>")
        .and_then(|(_, rest)| rest.split_once("</Priority>"))
        .and_then(|(n, _)| n.trim().parse().ok())
        .unwrap_or(7)
}

/// True when the registered task starts the program below normal priority (Task Scheduler levels 7–10).
pub fn task_priority_low() -> bool {
    let Ok(out) = Command::new("schtasks.exe")
        .args(["/query", "/tn", TASK_NAME, "/xml"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    // the XML may come as UTF-16: its tags are ASCII, so dropping the zero bytes is enough to find them
    out.status.success() && task_priority_in(&String::from_utf8_lossy(&out.stdout).replace('\0', "")) >= 7
}

// ---------------------------------------------------------------- hand-over of arguments

/// `schtasks /run` cannot pass arguments, so the intent (`--connect`, `--hidden`...) goes through a file.
pub fn stash_args(dir: &Path, args: &[String]) {
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(dir.join("launch.args"), args.join("\n"));
}

/// Read and delete what `stash_args` left. Ignored when older than ten minutes (a stale leftover): on a cold start
/// of Windows the task can start a minute or more after the Run entry, and a lost `--hidden` showed the window.
pub fn take_args(dir: &Path) -> Vec<String> {
    let f = dir.join("launch.args");
    let fresh = std::fs::metadata(&f)
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().is_ok_and(|e| e < Duration::from_secs(600)));
    let text = if fresh { std::fs::read_to_string(&f).unwrap_or_default() } else { String::new() };
    let _ = std::fs::remove_file(&f);
    text.lines().map(str::trim).filter(|l| l.starts_with("--") || is_app_link(l)).map(String::from).collect()
}

// ---------------------------------------------------------------- kometfy:// links (a key from a Telegram post)

/// A kometfy:// link the system started this program with.
pub fn is_app_link(s: &str) -> bool {
    s.len() <= 8000 && s.get(..8).is_some_and(|p| p.eq_ignore_ascii_case("kometfy:"))
}

/// A second launch with a link hands it to the running copy through a file, then asks that copy to show itself.
pub fn stash_link(dir: &Path, link: &str) {
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(dir.join("open.link"), link);
}

/// What `stash_link` left, once; ignored when older than ten minutes.
pub fn take_link(dir: &Path) -> Option<String> {
    let f = dir.join("open.link");
    let fresh = std::fs::metadata(&f).and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|e| e < Duration::from_secs(600)));
    let text = fresh.then(|| std::fs::read_to_string(&f).ok()).flatten();
    let _ = std::fs::remove_file(&f);
    text.map(|t| t.trim().to_string()).filter(|t| is_app_link(t))
}

/// The kometfy:// scheme for this user (no admin needed): a link opens this program with the link as its argument.
/// Only for the installed copy, so a test build elsewhere never takes the links over.
pub fn register_url_scheme() -> Result<()> {
    let exe = exe()?;
    if !is_protected_location(&exe) {
        return Ok(());
    }
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(r"Software\Classes\kometfy")?;
    key.set_value("", &"URL:Kometfy")?;
    key.set_value("URL Protocol", &"")?;
    let (icon, _) = key.create_subkey("DefaultIcon")?;
    icon.set_value("", &format!("\"{}\",0", exe.display()))?;
    let (cmd, _) = key.create_subkey(r"shell\open\command")?;
    cmd.set_value("", &format!("\"{}\" \"%1\"", exe.display()))?;
    Ok(())
}

// ---------------------------------------------------------------- start with Windows (no admin needed)

pub fn autostart_enabled() -> bool {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(RUN_KEY)
        .and_then(|k| k.get_value::<String, _>(RUN_VALUE))
        .is_ok()
}

/// A per-user Run entry. The program started by it delegates to the task, so it still ends up elevated.
pub fn set_autostart(on: bool) -> Result<()> {
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN_KEY)?;
    if on {
        key.set_value(RUN_VALUE, &format!("\"{}\" --hidden", exe()?.display()))?;
    } else {
        let _ = key.delete_value(RUN_VALUE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_reaches_the_running_copy_once_and_survives_the_task() {
        let dir = std::env::temp_dir().join(format!("kometfy-link-{}", std::process::id()));
        stash_link(&dir, "kometfy://key/KMTF-AAAA-BBBB");
        assert_eq!(take_link(&dir).as_deref(), Some("kometfy://key/KMTF-AAAA-BBBB"));
        assert_eq!(take_link(&dir), None);
        stash_link(&dir, "https://not-ours.example");
        assert_eq!(take_link(&dir), None);
        // through the scheduled task the link goes with the flags
        stash_args(&dir, &["--connect".into(), "KOMETFY://key/x".into(), "junk".into()]);
        assert_eq!(take_args(&dir), ["--connect", "KOMETFY://key/x"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encoded_command_is_utf16le_base64() {
        // "A" -> 41 00 -> QQA=
        assert_eq!(ps_encode("A"), "QQA=");
    }

    #[test]
    fn script_escapes_quotes_in_the_path() {
        let s = install_script(Path::new(r"C:\Program Files\O'Neil\prismroute.exe"));
        assert!(s.contains(r"$exe = 'C:\Program Files\O''Neil\prismroute.exe'"));
        assert!(s.contains("-RunLevel Highest"));
        assert!(s.contains("-Priority 4"), "the task scheduler's default 7 starts the app below normal");
    }

    #[test]
    fn task_priority_defaults_to_seven_when_the_xml_names_none() {
        assert_eq!(task_priority_in("<Settings><RunLevel>HighestAvailable</RunLevel></Settings>"), 7);
        assert_eq!(task_priority_in("<Settings>\r\n  <Priority>4</Priority>\r\n</Settings>"), 4);
        assert_eq!(task_priority_in("<Priority>x</Priority>"), 7);
    }

    #[test]
    fn only_program_files_is_protected() {
        std::env::set_var("ProgramFiles", r"C:\Program Files");
        assert!(is_protected_location(Path::new(r"C:\Program Files\PrismRoute\prismroute.exe")));
        assert!(!is_protected_location(Path::new(r"C:\Users\me\Downloads\prismroute.exe")));
        assert!(!is_protected_location(Path::new(r"C:\Program Files Evil\prismroute.exe")));
    }

    #[test]
    fn args_roundtrip_and_stale_files_are_ignored() {
        let dir = std::env::temp_dir().join(format!("prism-launch-{}", std::process::id()));
        stash_args(&dir, &["--connect".into(), "rm -rf".into(), "--hidden".into()]);
        assert_eq!(take_args(&dir), vec!["--connect", "--hidden"]);
        assert!(take_args(&dir).is_empty(), "consumed once");
        let _ = std::fs::remove_dir_all(dir);
    }
}
