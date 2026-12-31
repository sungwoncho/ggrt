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

//! krib's event metrics and counters. The metric names are a public contract,
//! like those in `bgp::metrics`.

use std::collections::BTreeMap;
use std::fmt::Display;

use crate::telemetry::{Telemetry, Unit};

/// Routes the kernel refused. One emission per batch of writes and error.
pub const KRIB_INSTALL_FAILURE_COUNT: &str = "KribInstallFailureCount";
pub const KRIB_ROUTE_READ_COUNT: &str = "KribRouteReadCount";
/// Prefixes that a read corrected. One emission per read that corrected any.
pub const KRIB_ROUTE_REPAIR_COUNT: &str = "KribRouteRepairCount";

/// How a read of the kernel's routes ended.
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

/// Counts since start, each also emitted as an event metric.
pub struct KribMetrics {
    telemetry: Telemetry,
    /// Whether to emit event metrics. Off without installs.
    emits: bool,
    /// Failed installs, per error reason.
    install_failures: BTreeMap<&'static str, u64>,
    /// Reads of the kernel's routes, per result.
    route_reads: BTreeMap<&'static str, u64>,
    /// Prefixes where a read showed that we were wrong.
    route_repairs: u64,
}

impl KribMetrics {
    pub fn new(telemetry: Telemetry, emits: bool) -> Self {
        KribMetrics {
            telemetry,
            emits,
            install_failures: BTreeMap::new(),
            route_reads: BTreeMap::new(),
            route_repairs: 0,
        }
    }

    pub fn add_install_failures(&mut self, reason: &'static str, count: usize) {
        *self.install_failures.entry(reason).or_default() += count as u64;
        self.emit_count(
            KRIB_INSTALL_FAILURE_COUNT,
            count,
            &[("Reason", &reason)],
            &[&["Reason"]],
        );
    }

    pub fn add_route_read(&mut self, result: ReadResult) {
        *self.route_reads.entry(result.name()).or_default() += 1;
        self.emit_count(
            KRIB_ROUTE_READ_COUNT,
            1,
            &[("Result", &result.name())],
            &[&["Result"]],
        );
    }

    pub fn add_route_repairs(&mut self, count: usize) {
        self.route_repairs += count as u64;
        self.emit_count(KRIB_ROUTE_REPAIR_COUNT, count, &[], &[]);
    }

    /// Failed installs per error reason, sorted by reason.
    pub fn install_failures(&self) -> Vec<(&'static str, u64)> {
        sorted_counts(&self.install_failures)
    }

    /// Reads per result, sorted by result.
    pub fn route_reads(&self) -> Vec<(&'static str, u64)> {
        sorted_counts(&self.route_reads)
    }

    pub fn route_repairs(&self) -> u64 {
        self.route_repairs
    }

    fn emit_count(
        &self,
        name: &str,
        count: usize,
        dimensions: &[(&str, &dyn Display)],
        dimension_sets: &[&[&str]],
    ) {
        if self.emits {
            self.telemetry
                .metric(name, count, Unit::Count, dimensions, dimension_sets, &[]);
        }
    }
}

fn sorted_counts(counts: &BTreeMap<&'static str, u64>) -> Vec<(&'static str, u64)> {
    counts.iter().map(|(name, count)| (*name, *count)).collect()
}
