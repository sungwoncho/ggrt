// Copyright 2026 ggrt Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Stdout for metrics and logs. Writes never block: a thread does the
//! printing, and lines are dropped when stdout can't keep up.

use std::io;
use std::io::Write;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, LazyLock};
use std::thread;
use std::time::Duration;

use tracing::warn;

/// Bytes that may wait for stdout.
const MAX_QUEUED_BYTES: usize = 16 * 1024 * 1024;

static STDOUT: LazyLock<LineQueue> =
    LazyLock::new(|| LineQueue::spawn(io::stdout(), MAX_QUEUED_BYTES));

/// Stdout that never blocks. Each `write` is printed whole or dropped.
#[derive(Debug, Clone, Copy, Default)]
pub struct NonBlockingStdout;

impl NonBlockingStdout {
    /// Wait until everything written so far is printed. False on timeout.
    pub fn drain(timeout: Duration) -> bool {
        STDOUT.drain(timeout)
    }
}

impl Write for NonBlockingStdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        STDOUT.push(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Item {
    Line(Vec<u8>),
    /// Reply once everything before this is written.
    Drain(Sender<()>),
}

#[derive(Default)]
struct Usage {
    queued_bytes: AtomicUsize,
    dropped_lines: AtomicU64,
}

/// Lines waiting for a thread that writes them.
struct LineQueue {
    items: Sender<Item>,
    usage: Arc<Usage>,
    max_bytes: usize,
}

impl LineQueue {
    fn spawn(out: impl Write + Send + 'static, max_bytes: usize) -> Self {
        let (items, queued) = channel();
        let usage = Arc::new(Usage::default());
        let thread_usage = usage.clone();
        // Without the thread, lines are dropped.
        let _ = thread::Builder::new()
            .name("stdout".to_string())
            .spawn(move || write_lines(out, &queued, &thread_usage));
        Self {
            items,
            usage,
            max_bytes,
        }
    }

    fn push(&self, line: &[u8]) {
        let queued = self
            .usage
            .queued_bytes
            .fetch_add(line.len(), Ordering::Relaxed);
        if queued + line.len() > self.max_bytes {
            self.usage
                .queued_bytes
                .fetch_sub(line.len(), Ordering::Relaxed);
            self.usage.dropped_lines.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let _ = self.items.send(Item::Line(line.to_vec()));
    }

    fn drain(&self, timeout: Duration) -> bool {
        let (done, drained) = channel();
        self.items.send(Item::Drain(done)).is_ok() && drained.recv_timeout(timeout).is_ok()
    }
}

/// Write queued lines until the queue is gone. Write errors are ignored.
fn write_lines(mut out: impl Write, queued: &Receiver<Item>, usage: &Usage) {
    while let Ok(item) = queued.recv() {
        match item {
            Item::Line(line) => {
                let _ = out.write_all(&line);
                let before = usage.queued_bytes.fetch_sub(line.len(), Ordering::Relaxed);
                // Caught up, so there is room for the warning.
                if before == line.len() {
                    let lines = usage.dropped_lines.swap(0, Ordering::Relaxed);
                    if lines > 0 {
                        warn!(lines, "stdout was blocked; dropped log and metric lines");
                    }
                }
            }
            Item::Drain(done) => {
                let _ = done.send(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::io::Read;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use super::LineQueue;

    #[test]
    fn test_blocked_output_drops_lines() {
        const LINE_LEN: usize = 1024;
        const MAX_LINES: usize = 1024;
        const LINES: usize = 4 * MAX_LINES;

        let line = |number: usize| format!("{number:0width$}\n", width = LINE_LEN - 1);
        let (mut reader, writer) = io::pipe().unwrap();
        let queue = LineQueue::spawn(writer, MAX_LINES * LINE_LEN);

        // Nobody reads: pushing returns, and what doesn't fit is dropped.
        for number in 0..LINES {
            queue.push(line(number).as_bytes());
        }
        let dropped = queue.usage.dropped_lines.load(Ordering::Relaxed) as usize;
        assert!(dropped > 0);
        assert!(!queue.drain(Duration::from_millis(100)));

        // The reader is back: the rest comes out whole and in order.
        let mut output = vec![0; (LINES - dropped) * LINE_LEN];
        reader.read_exact(&mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        let numbers: Vec<usize> = output.lines().map(|line| line.parse().unwrap()).collect();
        assert!(numbers.is_sorted_by(|left, right| left < right));
        assert_eq!(numbers[..MAX_LINES], (0..MAX_LINES).collect::<Vec<_>>());

        assert!(queue.drain(Duration::from_secs(10)));
        queue.push(line(LINES).as_bytes());
        let mut output = vec![0; LINE_LEN];
        reader.read_exact(&mut output).unwrap();
        assert_eq!(output, line(LINES).as_bytes());
    }
}
