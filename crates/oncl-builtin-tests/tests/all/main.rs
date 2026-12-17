//! The integration tests of `oncl-builtin-tests` as one test binary: one link of the crate,
//! its dependencies and the embedded guests instead of one per file. A test is
//! `<file>::<test>`.
//!
//! Binaries of their own: `call_heap` installs its own `#[global_allocator]`, and a binary
//! has one; `applet_process` and `commonutils_process` test state that belongs to the
//! process; `limits` and `bench` are run alone by CI (`--test limits` on 32-bit,
//! `--test bench` in the scheduled benchmarks).

mod accessory;
mod applet;
mod applet_tokens;
mod basics_ades;
mod basics_essentials;
mod basics_sign;
mod basics_tokens;
mod basics_validation;
mod commonutils;
mod commonutils_tokens;
mod large_data;
mod markers;
mod panics;

use std::cell::RefCell;
use std::io;
use std::sync::Once;

thread_local! {
    /// Formatted log lines of events on this thread.
    static THREAD_LOG: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Writes into [`THREAD_LOG`] of the writing thread.
struct ThreadLog;

impl io::Write for ThreadLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        THREAD_LOG.with(|log| log.borrow_mut().extend_from_slice(buf));
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Every event of this test binary, at every level, goes to the emitting thread's
/// [`THREAD_LOG`]. A process-wide subscriber: a scoped one (`with_default`) misses events
/// while other tests register the same callsites in parallel.
pub(crate) fn capture_logs() {
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(|| ThreadLog)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
    });
    THREAD_LOG.with(|log| log.borrow_mut().clear());
}

/// Everything captured on the calling thread since [`capture_logs`].
pub(crate) fn thread_log() -> String {
    THREAD_LOG.with(|log| String::from_utf8(log.borrow().clone()).unwrap())
}
