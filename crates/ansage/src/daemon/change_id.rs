//! The ID of a planned reload: the same for the same running and new config,
//! and different when either changes.
//!
//! It is keyed with a secret of this process. A config can hold passwords,
//! and a plain hash of it would let anyone with the ID test guesses.

use crate::{
    config::Config,
    mac::{hmac, random_key},
};

#[derive(Default)]
pub(super) struct ChangeIds {
    secret: Option<[u8; 32]>,
}

impl ChangeIds {
    /// 16 hex digits (64 bits).
    pub fn id(&mut self, running: &Config, new: &Config) -> Result<String, String> {
        let secret = match self.secret {
            Some(secret) => secret,
            None => *self.secret.insert(random_key()?),
        };
        let mut message = Vec::new();
        let mut field = |bytes: &[u8]| {
            message.extend((bytes.len() as u64).to_be_bytes());
            message.extend(bytes);
        };
        for config in [running, new] {
            field(config.source().as_bytes());
            // The text only names the files of keys from `password_file`.
            for neighbor in &config.neighbors {
                field(neighbor.password.as_ref().map_or(&[], |key| key.as_bytes()));
            }
        }
        let mac = hmac(&secret, &message);
        Ok(mac[..8].iter().map(|b| format!("{b:02x}")).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_both_configs_and_the_key_files() {
        let dir = std::env::temp_dir().join(format!("ansage-change-id-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("router.toml");
        let load = |hold: u16, key: &str| {
            std::fs::write(dir.join("r1.key"), key).unwrap();
            let text = format!(
                "asn = 64500\nrouter_id = '192.0.2.1'\nhold_time = {hold}\n\
                 [[neighbor]]\naddress = '192.0.2.2'\nasn = 64501\npassword_file = 'r1.key'\n"
            );
            Config::from_source(&path, text).unwrap()
        };
        let (a, b, rekeyed) = (load(90, "one"), load(30, "one"), load(90, "two"));
        std::fs::remove_dir_all(&dir).unwrap();

        let mut ids = ChangeIds::default();
        let id = ids.id(&a, &b).unwrap();
        assert_eq!(id.len(), 16);
        assert_eq!(id, ids.id(&a, &b).unwrap());
        assert_ne!(id, ids.id(&b, &a).unwrap());
        assert_ne!(id, ids.id(&a, &a).unwrap());
        assert_ne!(ids.id(&a, &a).unwrap(), ids.id(&a, &rekeyed).unwrap());
        // Another process has another secret.
        assert_ne!(id, ChangeIds::default().id(&a, &b).unwrap());
    }
}
