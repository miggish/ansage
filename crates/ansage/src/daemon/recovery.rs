//! A timed reload must leave a bootable configuration before touching peers.
//! Only the daemon writes here. The operator's TOML file stays read-only.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::config::Config;

#[derive(Serialize, Deserialize)]
struct Saved {
    path: PathBuf,
    toml: String,
}

pub(super) struct Store {
    dir: File,
    file: PathBuf,
    config: PathBuf,
    saved: bool,
}

impl Store {
    pub fn open(root: PathBuf, config: &Path) -> Result<Self, String> {
        Self::open_dir(&root, config)
            .map_err(|err| format!("recovery directory {}: {err}", root.display()))
    }

    fn open_dir(root: &Path, config: &Path) -> io::Result<Self> {
        match fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => (),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => (),
            Err(err) => return Err(err),
        }
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)?;
        let meta = dir.metadata()?;
        // SAFETY: geteuid has no arguments or preconditions.
        if meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err(io::Error::other(
                "expected a private directory owned by the daemon (0700)",
            ));
        }
        dir.try_lock()?;
        let file = root.join("rollback.json");
        let saved = match fs::symlink_metadata(&file) {
            Ok(meta) if meta.is_file() && meta.mode() & 0o077 == 0 => true,
            Ok(_) => return Err(io::Error::other("expected a private regular rollback.json")),
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(err),
        };
        Ok(Self {
            dir,
            file,
            config: std::path::absolute(config)?,
            saved,
        })
    }

    pub fn saved(&self) -> bool {
        self.saved
    }

    pub fn load(&self) -> Result<Config, String> {
        let data = fs::read(&self.file).map_err(|err| format!("reading rollback.json: {err}"))?;
        let saved: Saved = serde_json::from_slice(&data).map_err(|_| "invalid rollback.json")?;
        if saved.path != self.config {
            return Err("rollback.json belongs to another configuration path".into());
        }
        Config::from_source(&self.config, saved.toml).map_err(|_| {
            "cannot validate saved configuration; check rollback.json and any password files".into()
        })
    }

    pub fn save(&mut self, running: &Config) -> io::Result<()> {
        let tmp = self.file.with_extension("tmp");
        // A crash before rename can leave a private, incomplete temp file.
        match fs::remove_file(&tmp) {
            Ok(()) => (),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let data = Saved {
            path: self.config.clone(),
            toml: running.source().to_owned(),
        };
        file.write_all(&serde_json::to_vec(&data)?)?;
        file.sync_all()?;
        fs::rename(tmp, &self.file)?;
        self.saved = true;
        self.dir.sync_all()
    }

    pub fn clear(&mut self) -> io::Result<()> {
        if self.saved {
            fs::remove_file(&self.file)?;
            self.saved = false;
            self.dir.sync_all()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn scratch(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("ansage-{name}-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }

    #[test]
    fn recovery_is_private_exclusive_and_bound_to_the_config_path() {
        let root = scratch("private");
        let path = root.join("router.toml");
        let state = root.join("state");
        let mut store = Store::open(state.clone(), &path).unwrap();
        assert!(!store.saved());
        assert!(Store::open(state.clone(), &path).is_err());
        let source = "asn = 64500\nrouter_id = '192.0.2.1'\n# private-source-marker\n";
        let cfg = Config::from_source(&path, source.into()).unwrap();
        assert!(!format!("{cfg:?}").contains("private-source-marker"));
        store.save(&cfg).unwrap();
        assert_eq!(fs::metadata(&store.file).unwrap().mode() & 0o777, 0o600);
        drop(store);
        let other = Store::open(state.clone(), &root.join("other.toml")).unwrap();
        assert!(other.load().is_err());
        drop(other);
        let mut recovered = Store::open(state.clone(), &path).unwrap();
        assert!(recovered.saved());
        assert_eq!(recovered.load().unwrap().source(), source);
        recovered.clear().unwrap();
        assert!(!recovered.file.exists());
        drop(recovered);
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Store::open(state, &path).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn recovery_reloads_relative_password_files_and_rejects_corruption() {
        let root = scratch("password");
        let path = root.join("router.toml");
        let key = root.join("peer.key");
        let mut store = Store::open(root.join("state"), &path).unwrap();
        fs::write(&key, "test-file-key").unwrap();
        let source = "asn = 64500\nrouter_id = '192.0.2.1'\n[[neighbor]]\naddress='10.1.1.1'\nasn=64501\npassword_file='peer.key'";
        let cfg = Config::from_source(&path, source.into()).unwrap();
        store.save(&cfg).unwrap();
        assert!(
            !fs::read_to_string(&store.file)
                .unwrap()
                .contains("test-file-key")
        );
        assert!(store.load().is_ok());
        fs::remove_file(key).unwrap();
        assert!(store.load().is_err());
        fs::write(&store.file, "broken-private-fixture").unwrap();
        assert!(!store.load().unwrap_err().contains("private-fixture"));
        fs::remove_dir_all(root).unwrap();
    }
}
