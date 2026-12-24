//! What the commands print.
//!
//! `println!` panics when it cannot write, and a panic ends the process at
//! once: `ansage upgrade --github | head` would not put the previous binary
//! back. Here a reader that went away (`| head`) is no error, and the command
//! goes on without output.

use std::{
    fmt::Arguments,
    io::{self, ErrorKind, Write},
    process::ExitCode,
    sync::atomic::{AtomicBool, Ordering},
};

/// Some output is missing although somebody may want it, e.g. on a full disk.
static INCOMPLETE: AtomicBool = AtomicBool::new(false);

/// Prints to stdout. False: nobody reads it, or it cannot be written.
pub fn stdout(text: Arguments) -> bool {
    match write(&mut io::stdout().lock(), text) {
        Ok(read) => read,
        Err(err) => {
            if !INCOMPLETE.swap(true, Ordering::Relaxed) {
                stderr(format_args!("ansage: cannot write the output: {err}\n"));
            }
            false
        }
    }
}

/// Prints to stderr. There is nowhere to report an error.
pub fn stderr(text: Arguments) {
    let _ = write(&mut io::stderr().lock(), text);
}

/// False: the reader went away.
fn write(to: &mut impl Write, text: Arguments) -> io::Result<bool> {
    match to.write_fmt(text).and_then(|()| to.flush()) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err),
    }
}

/// A command whose output is incomplete did not succeed.
pub fn checked(code: ExitCode) -> ExitCode {
    if code == ExitCode::SUCCESS && INCOMPLETE.load(Ordering::Relaxed) {
        ExitCode::FAILURE
    } else {
        code
    }
}

/// Like `print!`, but never panics.
macro_rules! out {
    ($($arg:tt)*) => {{ $crate::output::stdout(format_args!($($arg)*)); }};
}

/// Like `println!`, but never panics.
macro_rules! outln {
    ($($arg:tt)*) => {{ $crate::output::stdout(format_args!("{}\n", format_args!($($arg)*))); }};
}

/// Like `eprintln!`, but never panics.
macro_rules! errln {
    ($($arg:tt)*) => {{ $crate::output::stderr(format_args!("{}\n", format_args!($($arg)*))); }};
}

pub(crate) use errln;
pub(crate) use out;
pub(crate) use outln;

#[cfg(test)]
mod tests {
    use std::{fs::File, os::unix::net::UnixStream};

    use super::*;

    #[test]
    fn a_reader_that_went_away_is_no_error_but_a_full_disk_is() {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        assert!(write(&mut ours, format_args!("one\n")).unwrap());
        drop(theirs);
        assert!(!write(&mut ours, format_args!("two\n")).unwrap());

        let mut full = File::options().write(true).open("/dev/full").unwrap();
        let err = write(&mut full, format_args!("three\n")).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::StorageFull);
    }
}
