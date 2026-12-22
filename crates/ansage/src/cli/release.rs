//! The binary side of `ansage upgrade --github`: downloads the latest release
//! next to the installed binary, checks it, and swaps the two.

use std::{
    fs::{self, File},
    io,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

use semver::Version;
use sha2::{Digest, Sha256};

use super::client;

const LATEST: &str = "https://github.com/miggish/ansage/releases/latest/download";

/// A verified release, staged on the file system of the installed binary.
pub struct Release {
    /// The binary the running ansage was started from.
    installed: PathBuf,
    stage: Stage,
    /// Held until the upgrade is over: one upgrade at a time.
    _lock: File,
}

/// Removed with everything in it when the upgrade is over.
struct Stage(PathBuf);

impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Release {
    /// Downloads the latest release for the ansage on `socket` and checks it
    /// against its SHA256SUMS. Does not touch the installed binary.
    pub fn download(socket: &Path) -> Result<Self, String> {
        let arch = std::env::consts::ARCH;
        if !matches!(arch, "x86_64" | "aarch64") {
            return Err(format!("there are no releases for {arch}"));
        }
        let own = std::env::current_exe().map_err(|err| err.to_string())?;
        let dir = own.parent().ok_or("the ansage binary has no directory")?;
        let lock = File::open(dir).map_err(|err| denied(dir, &err))?;
        lock.try_lock()
            .map_err(|_| format!("another upgrade is running in {}", dir.display()))?;
        let stage = Stage(dir.join(".ansage-upgrade"));
        // Left over from an upgrade that was killed; the lock is ours.
        match fs::remove_dir_all(&stage.0) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(denied(dir, &err)),
            _ => {}
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&stage.0)
            .map_err(|err| denied(dir, &err))?;

        let pid = client::daemon_pid(socket).map_err(|err| err.to_string())?;
        let exe = PathBuf::from(format!("/proc/{pid}/exe"));
        let running = fs::read_link(&exe).map_err(|err| denied(&exe, &err))?;
        let installed = without_deleted(&running);
        if installed != own {
            return Err(format!(
                "the running ansage was started from {0}: use {0} upgrade --github",
                installed.display()
            ));
        }
        let release = Self {
            installed,
            stage,
            _lock: lock,
        };
        // What runs now, even if the file was replaced since.
        fs::copy(&exe, release.previous()).map_err(|err| denied(&exe, &err))?;
        set_executable(&release.previous())?;

        let base = std::env::var("ANSAGE_BASE_URL").ok();
        let name = format!("ansage-{arch}-linux-musl");
        let sums = release.stage.0.join("SHA256SUMS");
        fetch(base.as_deref(), "SHA256SUMS", &sums)?;
        fetch(base.as_deref(), &name, &release.binary())?;
        verify(
            &name,
            &fs::read(release.binary()).map_err(|err| err.to_string())?,
            &fs::read_to_string(sums).map_err(|err| err.to_string())?,
        )?;
        set_executable(&release.binary())?;
        Ok(release)
    }

    /// The downloaded binary.
    pub fn binary(&self) -> PathBuf {
        self.stage.0.join("new")
    }

    fn previous(&self) -> PathBuf {
        self.stage.0.join("previous")
    }

    pub fn install(&self) -> Result<(), String> {
        self.put(&self.binary())
    }

    /// Puts back the binary that ran before the upgrade.
    pub fn restore(&self) -> Result<(), String> {
        self.put(&self.previous())
    }

    /// Atomic: a start of ansage finds either the old or the new binary.
    fn put(&self, binary: &Path) -> Result<(), String> {
        let next = self.stage.0.join("next");
        fs::copy(binary, &next)
            .and_then(|_| File::open(&next)?.sync_all())
            .and_then(|()| fs::rename(&next, &self.installed))
            .map_err(|err| format!("installing {}: {err}", self.installed.display()))
    }
}

/// Whether `release` (the output of `--version`) is newer than the running
/// version. An older one is an error.
pub fn is_newer(release: &str, running: &str) -> Result<bool, String> {
    let parse = |text: &str| {
        Version::parse(text.strip_prefix("ansage ").unwrap_or(text))
            .map_err(|err| format!("version {text:?}: {err}"))
    };
    let (new, old) = (parse(release)?, parse(running)?);
    match new.cmp_precedence(&old) {
        std::cmp::Ordering::Greater => Ok(true),
        std::cmp::Ordering::Equal => Ok(false),
        std::cmp::Ordering::Less => Err(format!(
            "the latest release {new} is older than the running {old}; install it by hand and use --binary to go back"
        )),
    }
}

/// The kernel marks the path of a running file that was replaced.
fn without_deleted(exe: &Path) -> PathBuf {
    exe.to_str()
        .and_then(|path| path.strip_suffix(" (deleted)"))
        .map_or_else(|| exe.to_owned(), PathBuf::from)
}

fn denied(path: &Path, err: &io::Error) -> String {
    let hint = if err.kind() == io::ErrorKind::PermissionDenied {
        " (run as root)"
    } else {
        ""
    };
    format!("{}: {err}{hint}", path.display())
}

fn set_executable(path: &Path) -> Result<(), String> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).map_err(|err| denied(path, &err))
}

fn fetch(base: Option<&str>, name: &str, to: &Path) -> Result<(), String> {
    let url = format!("{}/{name}", base.unwrap_or(LATEST).trim_end_matches('/'));
    let protocols = if base.is_some() {
        "=https,file"
    } else {
        "=https"
    };
    let status = Command::new("curl")
        .args(["-q", "-fsSL", "--tlsv1.2", "--proto", protocols])
        .args(["--max-time", "180", "--max-filesize", "134217728", "-o"])
        .arg(to)
        .arg(&url)
        .status()
        .map_err(|err| format!("cannot run curl: {err}"))?;
    if !status.success() {
        return Err(format!("download failed: {url} (curl: {status})"));
    }
    Ok(())
}

fn verify(name: &str, bytes: &[u8], sums: &str) -> Result<(), String> {
    let hash: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let mut entries = sums.lines().filter_map(|line| line.split_once("  "));
    match entries.find(|(_, file)| *file == name) {
        Some((want, _)) if want == hash => Ok(()),
        Some(_) => Err(format!("checksum mismatch for {name}")),
        None => Err(format!("{name} is not in SHA256SUMS")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_newer_release_is_installed() {
        assert_eq!(is_newer("ansage 0.10.0", "0.9.0"), Ok(true));
        assert_eq!(is_newer("ansage 0.8.0", "0.8.0-rc.1"), Ok(true));
        assert_eq!(is_newer("ansage 0.8.0", "0.8.0"), Ok(false));
        assert!(is_newer("ansage 0.7.0", "0.8.0-rc.1").is_err());
        assert!(is_newer("something else", "0.8.0").is_err());
    }

    #[test]
    fn the_checksum_must_be_the_one_of_this_file() {
        let sums = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  ansage\n";
        assert_eq!(verify("ansage", b"abc", sums), Ok(()));
        assert!(verify("ansage", b"abcd", sums).is_err());
        assert!(verify("install.sh", b"abc", sums).is_err());
        assert!(verify("ansage", b"abc", "").is_err());
    }

    #[test]
    fn a_replaced_binary_keeps_its_path() {
        let path = Path::new("/usr/local/bin/ansage");
        assert_eq!(without_deleted(path), path);
        let replaced = Path::new("/usr/local/bin/ansage (deleted)");
        assert_eq!(without_deleted(replaced), path);
    }
}
