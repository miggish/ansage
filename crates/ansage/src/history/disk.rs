//! Saves events to files, so that `ansage history` still has them after a
//! restart (`persist` in `[history]`).
//!
//! A thread reads the log like `ansage watch` does and appends what is new.
//! Routing never waits for the disk. While a write fails the thread stays
//! where it is in the log; what the log drops meanwhile is a gap like any
//! other.
//!
//! Files are `history-<creation time>.jsonl`, with one event or gap per line
//! as `ansage watch --json` prints them. Every run of the daemon starts with
//! a [`Header`] line, and so does every file.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        mpsc::{self, RecvTimeoutError},
    },
    time::{Duration, Instant, SystemTime},
};

use serde::Serialize;
use tracing::{error, info, warn};

use super::{Cursor, Filter, Item, ItemJson, Log};
use crate::{config::History, peer::status::Timestamp};

/// How long an event stays in memory only; a crash loses these.
const INTERVAL: Duration = Duration::from_millis(100);
/// How often files are checked for their age when nothing happens.
const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);
/// A query reads whole files, and the oldest is deleted as a whole.
const MAX_FILE: u64 = 16 << 20;
const DAY_MS: u64 = 86_400_000;

#[derive(Debug, Serialize)]
struct Header {
    /// Start of the daemon.
    started: Timestamp,
    /// Not the start of the run, but another file of it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    continued: bool,
    /// The first file ever: where the oldest file does not say so, older
    /// ones were deleted.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    first: bool,
}

enum Command {
    Settings(History),
    /// Save everything recorded so far. Replies how far the files go, or
    /// None when saving is off.
    Flush(mpsc::Sender<Option<Cursor>>),
    Stop(mpsc::Sender<()>),
}

/// How saving goes, for the metrics. Pairs have learned routes last.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskStats {
    /// Events that are in the files or were lost.
    pub saved: [u64; 2],
    /// Events that left memory before they were saved.
    pub lost: [u64; 2],
    /// Attempts to write that failed.
    pub errors: u64,
    /// Size of all files.
    pub bytes: u64,
    /// Learned routes are saved too.
    pub routes: bool,
}

/// The thread that saves events.
#[derive(Debug, Clone)]
pub struct Disk {
    dir: Arc<Path>,
    commands: mpsc::Sender<Command>,
    stats: Arc<Mutex<Option<DiskStats>>>,
}

impl Disk {
    /// `dir` is private to the daemon. `started` tells the runs apart.
    pub fn start(dir: &Path, log: Log, settings: History, started: Timestamp) -> io::Result<Self> {
        let dir: Arc<Path> = dir.into();
        let (commands, rx) = mpsc::channel();
        let stats = Arc::default();
        let writer = Writer {
            shown: Arc::clone(&stats),
            stats: DiskStats::default(),
            dir: dir.clone(),
            log,
            settings,
            started,
            saved: Cursor::default(),
            file: None,
            announced: false,
            failing: false,
            pruned: None,
        };
        std::thread::Builder::new()
            .name("history".into())
            .spawn(move || writer.run(&rx))?;
        Ok(Self {
            dir,
            commands,
            stats,
        })
    }

    /// None while saving is off.
    pub fn stats(&self) -> Option<DiskStats> {
        *self.stats.lock().expect("never poisoned")
    }

    pub fn set(&self, settings: History) {
        let _ = self.commands.send(Command::Settings(settings));
    }

    /// Blocks until everything recorded so far is saved. None: not saving.
    pub(super) fn flush(&self) -> Option<Cursor> {
        let (reply, rx) = mpsc::channel();
        self.commands.send(Command::Flush(reply)).ok()?;
        rx.recv().ok()?
    }

    /// Blocks until the last events are saved.
    pub fn stop(&self) {
        let (reply, rx) = mpsc::channel();
        if self.commands.send(Command::Stop(reply)).is_ok() {
            let _ = rx.recv();
        }
    }

    pub(super) fn dir(&self) -> &Path {
        &self.dir
    }
}

struct Writer {
    dir: Arc<Path>,
    log: Log,
    settings: History,
    started: Timestamp,
    /// Everything before it is in the files, or a gap there.
    saved: Cursor,
    file: Option<Open>,
    /// The start of this run is in a file.
    announced: bool,
    failing: bool,
    pruned: Option<Instant>,
    stats: DiskStats,
    /// `stats` for others to read.
    shown: Arc<Mutex<Option<DiskStats>>>,
}

struct Open {
    file: File,
    path: PathBuf,
    created: u64,
    size: u64,
}

impl Writer {
    fn run(mut self, commands: &mpsc::Receiver<Command>) {
        let mut more = false;
        loop {
            self.show();
            let command = if self.settings.persist {
                let wait = if more { Duration::ZERO } else { INTERVAL };
                commands.recv_timeout(wait)
            } else {
                commands.recv().map_err(|_| RecvTimeoutError::Disconnected)
            };
            match command {
                Err(RecvTimeoutError::Timeout) => more = self.save(),
                Err(RecvTimeoutError::Disconnected) => return,
                Ok(Command::Settings(settings)) => {
                    self.settings = settings;
                    self.pruned = None;
                }
                Ok(Command::Flush(reply)) => {
                    let saved = self.settings.persist.then(|| {
                        self.save_all();
                        self.saved
                    });
                    self.show();
                    let _ = reply.send(saved);
                }
                Ok(Command::Stop(reply)) => {
                    if self.settings.persist {
                        self.save_all();
                    }
                    let _ = reply.send(());
                    return;
                }
            }
        }
    }

    fn show(&self) {
        let stats = self.settings.persist.then_some(DiskStats {
            saved: [self.saved.events, self.saved.routes],
            routes: self.settings.persist_routes,
            ..self.stats
        });
        *self.shown.lock().expect("never poisoned") = stats;
    }

    /// Everything recorded up to now, not what comes in meanwhile.
    fn save_all(&mut self) {
        let end = self.log.end();
        while self.save() {
            let routes = !self.settings.persist_routes || self.saved.routes >= end.routes;
            if self.saved.events >= end.events && routes {
                break;
            }
        }
    }

    /// Saves the next events; true: there are more.
    fn save(&mut self) -> bool {
        let filter = Filter {
            no_routes: !self.settings.persist_routes,
            ..Filter::default()
        };
        let mut next = self.saved;
        let batch = self.log.read(&mut next, &filter);
        if !self.settings.persist_routes {
            // Not saved: once they are, the ones before are a gap.
            next.routes = self.saved.routes;
        }
        let result = if batch.items.is_empty() && self.announced {
            Ok(())
        } else {
            self.append(&batch.items)
        };
        if let Err(err) = result {
            if !self.failing {
                error!(%err, dir = %self.dir.display(), "cannot save the history, trying again");
            }
            self.stats.errors += 1;
            self.failing = true;
            self.file = None;
            return false;
        }
        if self.failing {
            info!("saving the history works again");
            self.failing = false;
        }
        self.saved = next;
        for item in &batch.items {
            if let Item::Gap(gap) = item {
                self.stats.lost[usize::from(gap.routes)] += gap.missing;
            }
        }
        if !batch.items.is_empty() || self.pruned.is_none_or(|t| t.elapsed() > PRUNE_INTERVAL) {
            self.prune();
        }
        batch.more
    }

    fn append(&mut self, items: &[Item]) -> io::Result<()> {
        let now = Timestamp::now().0;
        let limit = (max_size(&self.settings) / 10).min(MAX_FILE);
        let full = |size: u64, created: u64| size >= limit || now.saturating_sub(created) >= DAY_MS;
        // Someone may have deleted the file.
        let usable = |open: &Open| {
            !full(open.size, open.created) && open.file.metadata().is_ok_and(|m| m.nlink() > 0)
        };
        let mut first = false;
        let mut open = match self.file.take().filter(usable) {
            Some(open) => open,
            None => {
                let last = files(&self.dir)?.pop();
                first = last.is_none() && !self.announced;
                match last {
                    Some(last) if !full(last.size, last.created) => {
                        Open::new(&self.dir, last.created)?
                    }
                    last => Open::new(&self.dir, last.map_or(now, |l| now.max(l.created + 1)))?,
                }
            }
        };

        let mut lines = Vec::new();
        if open.size > 0 && !open.ends_with_newline()? {
            // A crash or a full disk cut the last line short.
            lines.push(b'\n');
        }
        if open.size == 0 || !self.announced {
            let header = Header {
                started: self.started,
                continued: self.announced,
                first,
            };
            line(&mut lines, &header)?;
        }
        let names = self.log.neighbors();
        for item in items {
            line(&mut lines, &ItemJson::new(item, &names, true))?;
        }
        if let Err(err) = open.file.write_all(&lines) {
            // The whole batch is written again later.
            let _ = open.file.set_len(open.size);
            return Err(err);
        }
        open.size += lines.len() as u64;
        self.announced = true;
        self.file = Some(open);
        Ok(())
    }

    /// Deletes the oldest files, at either limit.
    fn prune(&mut self) {
        self.pruned = Some(Instant::now());
        let files = match files(&self.dir) {
            Ok(files) => files,
            Err(err) => {
                warn!(%err, "cannot list the history files");
                return;
            }
        };
        let max_age = Duration::from_secs(u64::from(self.settings.max_days) * 86_400);
        let mut total: u64 = files.iter().map(|f| f.size).sum();
        for file in files {
            let in_use = self
                .file
                .as_ref()
                .is_some_and(|open| open.path == file.path);
            let age = SystemTime::now().duration_since(file.modified);
            let too_old = age.is_ok_and(|age| age > max_age);
            if !too_old && (in_use || total <= max_size(&self.settings)) {
                continue;
            }
            if let Err(err) = fs::remove_file(&file.path) {
                warn!(%err, path = %file.path.display(), "cannot delete old history");
                continue;
            }
            total -= file.size;
            if in_use {
                self.file = None;
            }
        }
        self.stats.bytes = total;
    }
}

impl Open {
    fn new(dir: &Path, created: u64) -> io::Result<Self> {
        let path = dir.join(format!("history-{created}.jsonl"));
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            file,
            path,
            created,
            size,
        })
    }

    fn ends_with_newline(&mut self) -> io::Result<bool> {
        let mut last = [0];
        self.file.seek(SeekFrom::End(-1))?;
        self.file.read_exact(&mut last)?;
        Ok(last == *b"\n")
    }
}

fn max_size(settings: &History) -> u64 {
    u64::from(settings.max_size_mb) << 20
}

fn line(lines: &mut Vec<u8>, value: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *lines, value)?;
    lines.push(b'\n');
    Ok(())
}

pub(super) struct Saved {
    pub path: PathBuf,
    pub created: u64,
    size: u64,
    pub modified: SystemTime,
}

/// The history files, oldest first.
pub(super) fn files(dir: &Path) -> io::Result<Vec<Saved>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let created = name.to_str().and_then(|name| {
            let digits = name.strip_prefix("history-")?.strip_suffix(".jsonl")?;
            digits
                .parse::<u64>()
                .ok()
                .filter(|n| n.to_string() == digits)
        });
        let Some(created) = created else { continue };
        let meta = match entry.metadata() {
            Ok(meta) if meta.is_file() => meta,
            Ok(_) => continue,
            // Deleted since.
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        files.push(Saved {
            path: entry.path(),
            created,
            size: meta.len(),
            modified: meta.modified()?,
        });
    }
    files.sort_by_key(|f| f.created);
    Ok(files)
}
