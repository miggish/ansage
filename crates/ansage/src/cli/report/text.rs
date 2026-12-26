//! Text from the daemon that may go into a report: only what can be checked
//! or written again from numbers.

use std::{fmt::Display, io, marker::PhantomData, net::SocketAddr, str::FromStr};

use ansage_bgp::wire::Notification;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    anonymize::{Anonymize, Anonymizer},
    config::REMOVED,
};

/// Text that `T` can read, written again from the result. Anything else
/// becomes `<removed>`.
#[derive(Debug)]
pub struct Checked<T>(String, PhantomData<T>);

impl<T: FromStr + Display> Checked<T> {
    pub fn new(text: &str) -> Self {
        let text = text
            .parse::<T>()
            .map_or_else(|_| REMOVED.into(), |value| value.to_string());
        Self(text, PhantomData)
    }
}

impl<T: FromStr + Display + Anonymize> Anonymize for Checked<T> {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        // Else it is `<removed>`.
        if let Ok(mut value) = self.0.parse::<T>() {
            value.anonymize(with);
            self.0 = value.to_string();
        }
    }
}

impl<T> Clone for Checked<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), PhantomData)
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

/// A version as this project numbers them. Semver alone allows any words.
pub struct Release(semver::Version);

impl FromStr for Release {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let version: semver::Version = text.parse().map_err(|_| ())?;
        let candidate = |pre: &str| {
            pre.strip_prefix("rc.")
                .is_some_and(|n| n.parse::<u32>().is_ok())
        };
        let known = version.build.is_empty() && (version.pre.is_empty() || candidate(&version.pre));
        known.then_some(Self(version)).ok_or(())
    }
}

impl Display for Release {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// A network interface: what the kernel allows, in printable ASCII.
pub struct Interface(String);

impl FromStr for Interface {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let valid = text.len() < libc::IFNAMSIZ && text.chars().all(|c| c.is_ascii_graphic());
        valid.then(|| Self(text.into())).ok_or(())
    }
}

impl Display for Interface {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Anonymize for Interface {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        // `<removed>` could be a name, too.
        if self.0 != REMOVED {
            self.0 = with.interface(&self.0);
        }
    }
}

/// Why the kernel refused a route: `EINVAL`, `errno 5` or `io`.
pub fn is_kernel_error(text: &str) -> bool {
    let name = |text: &str| {
        text.len() <= 16 && text.starts_with('E') && text.chars().all(|c| c.is_ascii_uppercase())
    };
    let number = text
        .strip_prefix("errno ")
        .is_some_and(|n| n.parse::<i32>().is_ok());
    text == "io" || number || name(text)
}

/// What the daemon answers when it cannot answer; `N` stands for a number.
const DAEMON_ERRORS: [&str; 10] = [
    "ansage is shutting down",
    "reload is not available",
    "no reload result within N s",
    "the RIB is not running",
    "the RIB did not answer within N s",
    "the FIB is not running",
    "the FIB did not answer within N s",
    crate::control::TOO_MANY,
    crate::control::BUSY,
    crate::control::NO_KERNEL,
];

pub fn is_daemon_error(text: &str) -> bool {
    let mut words = text.split(' ').map(|word| match word.parse::<u32>() {
        Ok(_) => "N",
        Err(_) => word,
    });
    DAEMON_ERRORS
        .iter()
        .any(|known| words.clone().eq(known.split(' ')))
        && words.all(|word| !word.is_empty())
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
            // "connection closed" is no "connect".
            let rest = text.strip_prefix(*head)?;
            let detail = if rest.is_empty() {
                ""
            } else {
                rest.strip_prefix(": ")?
            };
            Some((head.to_string(), detail))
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
pub enum Issue {
    Rpki(&'static str),
    Kernel { failed: u64, unresolved: u64 },
    Neighbor(SocketAddr, &'static str),
}

const NEIGHBOR_ISSUES: [&str; 8] = [
    "is missing from the RIB",
    "exceeded its prefix limit",
    "is still synchronizing",
    "is Idle",
    "is Active",
    "is Connect",
    "is OpenSent",
    "is OpenConfirm",
];

impl FromStr for Issue {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        for issue in [
            "RPKI has no data. Origins are not-found and reject-invalid allows them",
            "RPKI cache disconnected. Using retained data until expiry",
            "RPKI invalid own prefixes remain announced",
        ] {
            if issue == text {
                return Ok(Self::Rpki(issue));
            }
        }
        let kernel = || {
            let (failed, unresolved) = text
                .strip_prefix("Kernel routes failed ")?
                .split_once(", unresolved ")?;
            Some(Self::Kernel {
                failed: failed.parse().ok()?,
                unresolved: unresolved.parse().ok()?,
            })
        };
        let neighbor = || {
            let (address, problem) = text.split_once(' ')?;
            let problem = NEIGHBOR_ISSUES.iter().find(|known| **known == problem)?;
            Some(Self::Neighbor(address.parse().ok()?, problem))
        };
        kernel().or_else(neighbor).ok_or(())
    }
}

impl Display for Issue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rpki(issue) => f.write_str(issue),
            Self::Kernel { failed, unresolved } => {
                write!(f, "Kernel routes failed {failed}, unresolved {unresolved}")
            }
            Self::Neighbor(address, problem) => write!(f, "{address} {problem}"),
        }
    }
}

impl Anonymize for Issue {
    fn anonymize(&mut self, with: &mut Anonymizer) {
        match self {
            Self::Rpki(_) | Self::Kernel { .. } => {}
            Self::Neighbor(address, _) => address.anonymize(with),
        }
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
            ("connection closed", "connection closed"),
            ("graceful restart", "graceful restart"),
            ("administrative: cease (6/4)", "administrative: cease (6/4)"),
            (
                "notification sent: cease (6/3)",
                "notification sent: cease (6/3)",
            ),
            ("connected to SECRET", "<removed>"),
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
    fn versions_interfaces_and_errors() {
        for (text, ok) in [
            ("0.9.0", true),
            ("0.9.0-rc.1", true),
            ("1.0.0-SECRET", false),
            ("1.0.0+SECRET", false),
        ] {
            assert_eq!(checked::<Release>(text) == text, ok, "{text}");
        }
        for (text, ok) in [
            ("eth0.100", true),
            ("wg-site_b", true),
            ("has space", false),
            ("longer-than-allowed", false),
        ] {
            assert_eq!(checked::<Interface>(text) == text, ok, "{text}");
        }
        for (text, ok) in [
            ("EINVAL", true),
            ("errno 95", true),
            ("io", true),
            ("SECRET", false),
            ("errno SECRET", false),
        ] {
            assert_eq!(is_kernel_error(text), ok, "{text}");
        }
        for (text, ok) in [
            ("the RIB did not answer within 5 s", true),
            ("the RIB did not answer within SECRET s", false),
            ("SECRET", false),
        ] {
            assert_eq!(is_daemon_error(text), ok, "{text}");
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
