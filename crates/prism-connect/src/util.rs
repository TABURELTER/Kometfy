use std::{
    fs,
    io::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};

use serde_yaml::{Mapping, Value};

use crate::error::Result;

#[cfg_attr(not(windows), allow(dead_code))]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Write-temp-then-rename so a crash never leaves a half-written file.
/// Uses a unique per-call temp filename to avoid races between concurrent writers in the same
/// process, cleans up on error, and retries brief Windows sharing/AV rename locks.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let seq = TMP_SEQ.fetch_add(1, Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id(),
        seq
    );
    let tmp = path.with_file_name(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    let mut last_err = None;
    for attempt in 0..4u32 {
        match fs::rename(&tmp, path) {
            Ok(()) => return Ok(()),
            Err(e) if cfg!(windows) && attempt < 3 && e.kind() == std::io::ErrorKind::PermissionDenied => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(15 * (1 << attempt)));
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err(last_err.expect("rename error").into())
}

pub fn k(s: &str) -> Value {
    Value::String(s.to_string())
}

pub fn put(m: &mut Mapping, key: &str, v: impl Into<Value>) {
    m.insert(k(key), v.into());
}

pub fn strs<I, S>(it: I) -> Value
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    Value::Sequence(it.into_iter().map(|s| Value::String(s.into())).collect())
}

pub fn str_of<'a>(m: &'a Mapping, key: &str) -> Option<&'a str> {
    m.get(key).and_then(Value::as_str)
}
