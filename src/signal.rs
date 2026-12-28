use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use super::{Fail, Reason};

static CANCELLED: AtomicBool = AtomicBool::new(false);

/// A parent that ignores one of these, as `nohup` and a shell's `&` do, wants its child to live on.
#[cfg(unix)]
fn ignored() -> Vec<libc::c_int> {
    [libc::SIGINT, libc::SIGTERM, libc::SIGHUP]
        .into_iter()
        .filter(|&signal| {
            // SAFETY: a null new action only reads the present one into `now`.
            unsafe {
                let mut now: libc::sigaction = std::mem::zeroed();
                libc::sigaction(signal, std::ptr::null(), &mut now) == 0
                    && now.sa_sigaction == libc::SIG_IGN
            }
        })
        .collect()
}

pub fn install() {
    #[cfg(unix)]
    let ignored = ignored();
    // A failure to install leaves the default: Ctrl-C ends the process. So does a second Ctrl-C,
    // for work that never looks at the first, such as a --jq filter without an end.
    let _ = ctrlc::set_handler(|| {
        if CANCELLED.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
    });
    #[cfg(unix)]
    for signal in ignored {
        // SAFETY: SIG_IGN runs no code of this process.
        unsafe { libc::signal(signal, libc::SIG_IGN) };
    }
}

pub fn cancelled() -> bool {
    CANCELLED.load(Ordering::SeqCst)
}

pub fn sleep(d: Duration) -> bool {
    let end = Instant::now() + d;
    loop {
        if cancelled() {
            return false;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
}

/// On its own thread so Ctrl-C ends the wait at once; the thread is left to end with the process.
pub fn wait<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, Fail> {
    wait_after_cancel(Duration::ZERO, work)
}

/// Ctrl-C leaves the work up to `grace` to end, for a request whose lost answer costs more than
/// the wait.
pub fn wait_after_cancel<T: Send + 'static>(
    grace: Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Fail> {
    if cancelled() && grace.is_zero() {
        return Err(Fail::new(Reason::Interrupted, "cancelled"));
    }
    let mut end = None;
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(answer) => return Ok(answer),
            Err(RecvTimeoutError::Timeout) => {
                if cancelled()
                    && Instant::now() >= *end.get_or_insert_with(|| Instant::now() + grace)
                {
                    return Err(Fail::new(Reason::Interrupted, "cancelled"));
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                let lost = "the request thread ended without an answer";
                return Err(Fail::new(Reason::Internal, lost));
            }
        }
    }
}
