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

//! Names of krib's event metrics. Public contract, like those in
//! `bgp::metrics`.

/// Routes the kernel refused. One emission per batch of writes and error.
pub const KRIB_INSTALL_FAILURE_COUNT: &str = "KribInstallFailureCount";
pub const KRIB_ROUTE_READ_COUNT: &str = "KribRouteReadCount";
/// Prefixes that a read corrected. One emission per read that corrected any.
pub const KRIB_ROUTE_REPAIR_COUNT: &str = "KribRouteRepairCount";
