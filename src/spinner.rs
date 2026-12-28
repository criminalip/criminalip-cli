use std::fmt::Write;
use std::time::Duration;

use indicatif::{ProgressBar, ProgressDrawTarget, ProgressState, ProgressStyle};

/// The last one is what indicatif draws for a finished bar, which is cleared at once.
const FRAMES: &str = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏ ";
const TICK: Duration = Duration::from_millis(80);

pub struct Spinner {
    bar: ProgressBar,
    stopwatch_after: Duration,
}

fn style(template: &str, stopwatch_after: Duration) -> ProgressStyle {
    ProgressStyle::with_template(template)
        .expect("the templates are written in this file")
        .tick_chars(FRAMES)
        .progress_chars("█░")
        .with_key("clock", move |state: &ProgressState, w: &mut dyn Write| {
            let elapsed = state.elapsed();
            if !stopwatch_after.is_zero() && elapsed >= stopwatch_after {
                let _ = write!(w, " ({}s)", elapsed.as_secs());
            }
        })
}

impl Spinner {
    pub fn start(enabled: bool, message: &str, stopwatch_after: Duration) -> Spinner {
        if !enabled {
            return Spinner {
                bar: ProgressBar::hidden(),
                stopwatch_after,
            };
        }
        let spinner = Spinner::on(ProgressDrawTarget::stderr(), message, stopwatch_after);
        spinner.bar.enable_steady_tick(TICK);
        spinner
    }

    fn on(target: ProgressDrawTarget, message: &str, stopwatch_after: Duration) -> Spinner {
        let bar = ProgressBar::with_draw_target(None, target)
            .with_style(style("{spinner} {msg}{clock}", stopwatch_after))
            .with_message(message.to_string());
        Spinner {
            bar,
            stopwatch_after,
        }
    }

    pub fn set_message(&self, message: &str) {
        self.bar.set_message(message.to_string());
    }

    /// Shows a download from another thread, while this one keeps the spinner and can stop it.
    /// Without a size, or with one smaller than what came (a proxy may unpack the file on the
    /// way), only the bytes that came are shown.
    pub fn downloader(&self) -> impl Fn(u64, Option<u64>) + Send + use<> {
        let bar = self.bar.clone();
        let sized = style(
            "{spinner} Downloading {bar:20} {decimal_bytes} / {decimal_total_bytes}{clock}",
            self.stopwatch_after,
        );
        let unsized_ = style(
            "{spinner} Downloading {decimal_bytes}{clock}",
            self.stopwatch_after,
        );
        bar.set_style(unsized_.clone());
        move |got, size| {
            let size = size.filter(|size| *size >= got);
            if bar.length() != size {
                match size {
                    Some(size) => {
                        bar.set_length(size);
                        bar.set_style(sized.clone());
                    }
                    None => {
                        bar.unset_length();
                        bar.set_style(unsized_.clone());
                    }
                }
            }
            bar.set_position(got);
        }
    }

    pub fn stop(&mut self) {
        self.bar.finish_and_clear();
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use indicatif::InMemoryTerm;

    use super::*;

    fn drawn(stopwatch_after: Duration) -> (Spinner, InMemoryTerm) {
        let term = InMemoryTerm::new(4, 80);
        let target = ProgressDrawTarget::term_like_with_hz(Box::new(term.clone()), 255);
        (Spinner::on(target, "Looking up...", stopwatch_after), term)
    }

    #[test]
    fn shows_the_message_and_clears_the_line_when_it_stops() {
        let (mut sp, term) = drawn(Duration::ZERO);
        sp.bar.tick();
        assert!(term.contents().ends_with(" Looking up..."));
        sp.set_message("Searching page 2...");
        sp.bar.tick();
        assert!(term.contents().ends_with(" Searching page 2..."));
        sp.stop();
        assert_eq!(term.contents(), "");
    }

    #[test]
    fn counts_the_seconds_after_the_wait_it_was_given() {
        let (sp, term) = drawn(Duration::from_millis(1));
        std::thread::sleep(Duration::from_millis(20));
        sp.bar.tick();
        assert!(term.contents().ends_with(" Looking up... (0s)"));
        sp.downloader()(5, Some(10));
        sp.bar.tick();
        assert!(
            term.contents().ends_with(" 5 B / 10 B (0s)"),
            "{}",
            term.contents()
        );
    }

    #[test]
    fn the_bar_fills_with_the_download() {
        let (sp, term) = drawn(Duration::ZERO);
        let show = sp.downloader();
        show(0, Some(4_300_000));
        sp.bar.tick();
        let empty = "░".repeat(20);
        assert!(
            term.contents()
                .ends_with(&format!(" Downloading {empty} 0 B / 4.30 MB")),
            "{}",
            term.contents()
        );
        show(2_150_000, Some(4_300_000));
        sp.bar.tick();
        let half = format!("{}{}", "█".repeat(10), "░".repeat(10));
        assert!(
            term.contents()
                .ends_with(&format!(" Downloading {half} 2.15 MB / 4.30 MB")),
            "{}",
            term.contents()
        );
        // No size, or one smaller than what came.
        for size in [None, Some(1_000_000)] {
            show(2_600_000, size);
            sp.bar.tick();
            assert!(
                term.contents().ends_with(" Downloading 2.60 MB"),
                "{}",
                term.contents()
            );
        }
    }
}
