//! The ID of a planned reload: the same for the same running and new config,
//! and different when either changes.
//!
//! It is keyed with a secret of this process. A config can hold passwords,
//! and a plain hash of it would let anyone with the ID test guesses.

use std::io::Read;

use sha2::{Digest, Sha256};

use crate::config::Config;

const BLOCK: usize = 64;

#[derive(Default)]
pub(super) struct ChangeIds {
    secret: Option<[u8; 32]>,
}

impl ChangeIds {
    /// 16 hex digits (64 bits).
    pub fn id(&mut self, running: &Config, new: &Config) -> Result<String, String> {
        let secret = match self.secret {
            Some(secret) => secret,
            None => *self.secret.insert(random()?),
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

fn random() -> Result<[u8; 32], String> {
    let mut secret = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut secret))
        .map_err(|err| format!("cannot read random bytes for the ID: {err}"))?;
    Ok(secret)
}

/// HMAC-SHA-256 (RFC 2104) with a key of at most one block.
fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
    debug_assert!(key.len() <= BLOCK);
    let pad = |byte: u8| {
        let mut block = [byte; BLOCK];
        for (b, k) in block.iter_mut().zip(key) {
            *b ^= k;
        }
        block
    };
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231 test cases 1 and 2.
    #[test]
    fn hmac_vectors() {
        let hex = |mac: [u8; 32]| mac.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(hmac(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(hmac(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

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
