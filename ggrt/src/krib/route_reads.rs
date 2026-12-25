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

//! When we read the kernel's routes, and counts of the reads.

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::time::Instant;

/// Least time between two reads when events get lost: a big table takes seconds
/// to read, and more can get lost meanwhile.
const LOST_EVENTS_READ_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadResult {
    Complete,
    /// Routes that are in the kernel may be missing from the read.
    Incomplete,
    Failed,
}

impl ReadResult {
    /// The result as a metric dimension value.
    pub fn name(self) -> &'static str {
        match self {
            ReadResult::Complete => "Complete",
            ReadResult::Incomplete => "Incomplete",
            ReadResult::Failed => "Failed",
        }
    }
}

pub struct RouteReads {
    last: Instant,
    /// Events were lost, and no read has made up for them.
    events_lost: bool,
    /// Reads since start, per result.
    counts: BTreeMap<&'static str, u64>,
    /// Prefixes where a read showed that we were wrong, since start.
    repairs: u64,
}

impl RouteReads {
    pub fn new() -> Self {
        RouteReads {
            last: Instant::now(),
            events_lost: false,
            counts: BTreeMap::new(),
            repairs: 0,
        }
    }

    pub fn record(&mut self, result: ReadResult) {
        self.last = Instant::now();
        // An incomplete read can't tell which routes are gone.
        if result != ReadResult::Incomplete {
            self.events_lost = false;
        }
        *self.counts.entry(result.name()).or_default() += 1;
    }

    /// Makes the next read come early.
    pub fn events_lost(&mut self) {
        self.events_lost = true;
    }

    pub fn add_repairs(&mut self, repairs: usize) {
        self.repairs += repairs as u64;
    }

    /// When to read again: `interval` after the last read, or earlier if events
    /// were lost. None if never.
    pub fn next_read_at(&self, interval: Option<Duration>) -> Option<Instant> {
        let interval = if self.events_lost {
            Some(LOST_EVENTS_READ_INTERVAL)
        } else {
            interval
        };
        interval.map(|interval| self.last + interval)
    }

    /// Reads since start, per result, sorted by result.
    pub fn counts(&self) -> Vec<(&'static str, u64)> {
        let counts = self.counts.iter();
        counts.map(|(result, count)| (*result, *count)).collect()
    }

    pub fn repairs(&self) -> u64 {
        self.repairs
    }
}
