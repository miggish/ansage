//! Text from the daemon that may go into a report: only what can be checked
//! or written again from numbers.

use std::{fmt::Display, io, marker::PhantomData, str::FromStr};

use ansage_bgp::wire::Notification;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::REMOVED;

/// Text that `T` can read, written again from the result. Anything else
/// becomes `<removed>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked<T>(String, PhantomData<T>);

impl<T: FromStr + Display> Checked<T> {
    pub fn new(text: &str) -> Self {
        let text = text
            .parse::<T>()
            .map_or_else(|_| REMOVED.into(), |value| value.to_string());
        Self(text, PhantomData)
    }
}

impl<T> Checked<T> {
    pub fn removed() -> Self {
        Self(REMOVED.into(), PhantomData)
    }
}

impl<T> Serialize for Checked<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de, T: FromStr + Display> Deserialize<'de> for Checked<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::new(&String::deserialize(deserializer)?))
    }
}

/// For fields the daemon fills from fixed words only, such as a session
/// state. The check is a second line of defense, not a filter for free text.
pub struct Word(String);

impl FromStr for Word {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let allowed = |c: char| c.is_ascii_alphanumeric() || " -_/()".contains(c);
        (text.len() <= 64 && text.chars().all(allowed))
            .then(|| Self(text.into()))
            .ok_or(())
    }
}

impl Display for Word {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Why a session is down. Ends of the text can come from the neighbor or
/// the system.
pub struct DownText(String);

/// `ansage_bgp::session::DownReason`, as text.
const DOWN: [&str; 6] = [
    "notification received",
    "notification sent",
    "connection closed",
    "administrative",
    "graceful restart",
    "stopped",
];

const SOCKET: [&str; 2] = ["connect", "read"];

impl FromStr for DownText {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let after = |head: &&str| {
            let rest = text.strip_prefix(*head)?;
            Some((head.to_string(), rest.strip_prefix(": ").unwrap_or(rest)))
        };
        let (head, detail) = if let Some((head, rest)) = SOCKET.iter().find_map(after) {
            (head, socket_error(rest))
        } else if let Some((head, rest)) = DOWN.iter().find_map(after) {
            (head, notification(rest))
        } else {
            return Err(());
        };
        Ok(Self(match detail {
            Some(detail) => format!("{head}: {detail}"),
            None => head,
        }))
    }
}

impl Display for DownText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn socket_error(text: &str) -> Option<String> {
    let (step, error) = ["setting the TCP-MD5 key: ", "setting up GTSM: "]
        .iter()
        .find_map(|step| Some((*step, text.strip_prefix(step)?)))
        .unwrap_or(("", text));
    let error = match error {
        "" => return None,
        "timed out" | "connect timed out" | "write zero" => error.into(),
        _ => error
            .strip_suffix(')')
            .and_then(|e| e.rsplit_once("(os error ")?.1.parse().ok())
            .map_or_else(
                || REMOVED.into(),
                |code| io::Error::from_raw_os_error(code).to_string(),
            ),
    };
    Some(format!("{step}{error}"))
}

/// `cease (6/2) "text"`, from the two numbers.
fn notification(text: &str) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let numbers = |text: &str| {
        let (inside, rest) = text.split_once('(')?.1.split_once(')')?;
        let (code, subcode) = inside.split_once('/')?;
        let n = Notification::new(
            code.parse().ok()?,
            subcode.parse().ok()?,
            Default::default(),
        );
        Some((n.to_string(), rest.is_empty()))
    };
    Some(match numbers(text) {
        Some((text, true)) => text,
        Some((text, false)) => format!("{text} {REMOVED}"),
        None => REMOVED.into(),
    })
}

/// A line of `issues` in the reply to `doctor`.
pub struct Issue(String);

impl FromStr for Issue {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let kernel = || {
            let (failed, unresolved) = text
                .strip_prefix("Kernel routes failed ")?
                .split_once(", unresolved ")?;
            let (failed, unresolved): (u64, u64) = (failed.parse().ok()?, unresolved.parse().ok()?);
            Some(format!(
                "Kernel routes failed {failed}, unresolved {unresolved}"
            ))
        };
        let neighbor = || {
            let (address, problem) = text.split_once(' ')?;
            let address: std::net::SocketAddr = address.parse().ok()?;
            let known = [
                "is missing from the RIB",
                "exceeded its prefix limit",
                "is still synchronizing",
                "is Idle",
                "is Active",
                "is Connect",
                "is OpenSent",
                "is OpenConfirm",
            ];
            let problem = known.iter().find(|k| **k == problem)?;
            Some(format!("{address} {problem}"))
        };
        kernel().or_else(neighbor).map(Self).ok_or(())
    }
}

impl Display for Issue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checked<T: FromStr + Display>(text: &str) -> String {
        Checked::<T>::new(text).0
    }

    #[test]
    fn down_texts_keep_only_what_is_known() {
        for (text, want) in [
            ("stopped", "stopped"),
            ("connect: connect timed out", "connect: connect timed out"),
            (
                "connect: Connection refused (os error 111)",
                "connect: Connection refused (os error 111)",
            ),
            (
                "connect: setting the TCP-MD5 key: secret (os error 22)",
                "connect: setting the TCP-MD5 key: Invalid argument (os error 22)",
            ),
            ("read: secret", "read: <removed>"),
            (
                "notification received: cease (6/2)",
                "notification received: cease (6/2)",
            ),
            (
                "notification received: cease (6/2) \"secret (6/2)\"",
                "notification received: cease (6/2) <removed>",
            ),
            ("notification sent: secret", "notification sent: <removed>"),
            ("secret", "<removed>"),
        ] {
            assert_eq!(checked::<DownText>(text), want, "{text}");
        }
    }

    #[test]
    fn issues_and_words() {
        for text in [
            "192.0.2.1:179 is Idle",
            "[2001:db8::1]:179 is still synchronizing",
            "Kernel routes failed 1, unresolved 2",
        ] {
            assert_eq!(checked::<Issue>(text), text);
        }
        for text in ["192.0.2.1:179 is secret", "secret is Idle", "secret"] {
            assert_eq!(checked::<Issue>(text), REMOVED);
        }
        assert_eq!(
            checked::<Word>("keep (no NOTIFICATION)"),
            "keep (no NOTIFICATION)"
        );
        assert_eq!(checked::<Word>("\"text\""), REMOVED);
    }
}
