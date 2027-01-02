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

//! The next hops in use, and what each one resolves to.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem;
use std::net::IpAddr;
use std::sync::Arc;

use tracing::debug;

use super::kernel::Gateway;
use super::mgr_route::unlink;
use super::resolve::ResolvedNh;
use super::tbl_route::NhGroup;
use super::{IfaceIndex, Nh, NhInfo, NhUpdate};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net, PrefixTrie};

/// A next hop in use.
#[derive(Default)]
struct NhEntry {
    /// What it resolves to. None until it is resolved.
    resolved: Option<ResolvedNh>,
    /// Groups that have it.
    groups: HashSet<Arc<NhGroup>>,
}

/// The next hops of every group in use, and those a protocol tracks.
#[derive(Default)]
pub struct NhTable {
    nhs: HashMap<Nh, NhEntry>,
    /// Next hops whose state a protocol wants to know.
    tracked: HashSet<Nh>,
    /// Addresses of direct and recursive next hops, to find those inside a
    /// prefix.
    ipv4: PrefixTrie<Ipv4Net, ()>,
    ipv6: PrefixTrie<Ipv6Net, ()>,
    /// By interface index, link-local next hops on it.
    link_local: HashMap<IfaceIndex, HashSet<Nh>>,
    /// Tracked next hops that are new or whose state changed, to tell the
    /// protocol.
    changed: HashSet<Nh>,
}

impl NhTable {
    /// Adds a next hop of `group`. Returns whether it is new.
    pub fn add(&mut self, nh: Nh, group: &Arc<NhGroup>) -> bool {
        let is_new = !self.nhs.contains_key(&nh);
        let entry = self.get_or_insert(nh);
        entry.groups.insert(Arc::clone(group));
        is_new
    }

    /// Tracks a next hop, and tells the protocol its state. Returns whether it
    /// is new.
    pub fn track(&mut self, nh: Nh) -> bool {
        let is_new = !self.nhs.contains_key(&nh);
        self.get_or_insert(nh);
        self.tracked.insert(nh);
        self.changed.insert(nh);
        is_new
    }

    /// No protocol tracks `nh` anymore. Removes it if no group has it.
    pub fn untrack(&mut self, nh: &Nh) {
        self.tracked.remove(nh);
        self.changed.remove(nh);
        self.remove_if_unused(nh);
    }

    fn get_or_insert(&mut self, nh: Nh) -> &mut NhEntry {
        if !self.nhs.contains_key(&nh) {
            match nh {
                Nh::Direct(addr) | Nh::Recursive(addr) => {
                    match IpNetwork::host(addr) {
                        IpNetwork::V4(host) => self.ipv4.insert(host, ()),
                        IpNetwork::V6(host) => self.ipv6.insert(host, ()),
                    };
                }
                Nh::LinkLocal(_, ifindex) => {
                    self.link_local.entry(ifindex).or_default().insert(nh);
                }
            }
        }
        self.nhs.entry(nh).or_default()
    }

    /// `group` no longer has `nh`. Removes it if nothing else uses it.
    pub fn remove(&mut self, nh: &Nh, group: &Arc<NhGroup>) {
        if let Some(resolved) = self.nhs.get_mut(nh) {
            resolved.groups.remove(group);
            self.remove_if_unused(nh);
        }
    }

    fn remove_if_unused(&mut self, nh: &Nh) {
        let unused = self
            .nhs
            .get(nh)
            .is_some_and(|entry| entry.groups.is_empty() && !self.tracked.contains(nh));
        if !unused {
            return;
        }
        self.nhs.remove(nh);
        match nh {
            Nh::Direct(addr) | Nh::Recursive(addr) => {
                let in_use = [Nh::Direct(*addr), Nh::Recursive(*addr)]
                    .iter()
                    .any(|same_addr| self.nhs.contains_key(same_addr));
                if in_use {
                    return;
                }
                match IpNetwork::host(*addr) {
                    IpNetwork::V4(host) => self.ipv4.remove(&host),
                    IpNetwork::V6(host) => self.ipv6.remove(&host),
                };
            }
            Nh::LinkLocal(_, ifindex) => unlink(&mut self.link_local, ifindex, nh),
        }
    }

    /// Direct and recursive next hops with an address inside `prefix`.
    pub fn inside(&self, prefix: &IpNetwork) -> Vec<Nh> {
        let addrs: Vec<IpAddr> = match prefix {
            IpNetwork::V4(net) => {
                let hosts = self.ipv4.subtree(net).into_iter();
                hosts.map(|(host, _)| IpAddr::V4(host.addr)).collect()
            }
            IpNetwork::V6(net) => {
                let hosts = self.ipv6.subtree(net).into_iter();
                hosts.map(|(host, _)| IpAddr::V6(host.addr)).collect()
            }
        };
        addrs
            .into_iter()
            .flat_map(|addr| [Nh::Direct(addr), Nh::Recursive(addr)])
            .filter(|nh| self.nhs.contains_key(nh))
            .collect()
    }

    /// Link-local next hops on an interface.
    pub fn link_local_on(&self, ifindex: &IfaceIndex) -> impl Iterator<Item = &Nh> {
        self.link_local.get(ifindex).into_iter().flatten()
    }

    /// What `nh` resolves to. None until it is resolved.
    pub fn resolved(&self, nh: &Nh) -> Option<&ResolvedNh> {
        self.nhs.get(nh)?.resolved.as_ref()
    }

    /// The gateways that next hops resolve to.
    pub fn gateways(&self) -> impl Iterator<Item = &Gateway> {
        let resolved = self
            .nhs
            .values()
            .filter_map(|entry| entry.resolved.as_ref());
        resolved
            .filter_map(ResolvedNh::gateways)
            .flat_map(BTreeMap::keys)
    }

    /// The groups that have `nh`.
    pub fn groups(&self, nh: &Nh) -> impl Iterator<Item = &Arc<NhGroup>> {
        self.nhs.get(nh).into_iter().flat_map(|entry| &entry.groups)
    }

    /// Saves what `nh` resolves to. Returns the old one if it was
    /// different.
    pub fn set_resolved(&mut self, nh: &Nh, resolved: &ResolvedNh) -> Option<ResolvedNh> {
        let entry = self.nhs.get_mut(nh)?;
        if entry.resolved.as_ref() == Some(resolved) {
            return None;
        }
        let before = entry.resolved.replace(resolved.clone())?;
        debug!(?nh, ?before, after = ?resolved, "next hop resolves differently");
        if self.tracked.contains(nh) && before.state() != resolved.state() {
            self.changed.insert(*nh);
        }
        Some(before)
    }

    /// Takes the tracked next hops that are new or changed, with their states.
    pub fn take_changed(&mut self) -> Vec<NhUpdate> {
        mem::take(&mut self.changed)
            .into_iter()
            .filter_map(|nh| {
                let state = self.resolved(&nh)?.state();
                Some(NhUpdate { nh, state })
            })
            .collect()
    }

    pub fn infos(&self) -> Vec<NhInfo> {
        let nhs = self.nhs.iter();
        nhs.map(|(nh, entry)| NhInfo {
            nh: *nh,
            resolved: entry.resolved.clone(),
        })
        .collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Nh> {
        self.nhs.keys()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.nhs.len()
    }

    /// Asserts that it has exactly the next hops of `groups` and the tracked
    /// ones.
    #[cfg(test)]
    pub fn assert_consistent<'a>(
        &self,
        groups: impl Iterator<Item = &'a Arc<NhGroup>>,
        context: &str,
    ) {
        let mut expected: HashMap<Nh, HashSet<Arc<NhGroup>>> = HashMap::new();
        let mut link_local: HashMap<IfaceIndex, HashSet<Nh>> = HashMap::new();
        let mut hosts = HashSet::new();
        for nh in &self.tracked {
            expected.entry(*nh).or_default();
        }
        for group in groups {
            for nh in group.nhs.keys() {
                expected.entry(*nh).or_default().insert(Arc::clone(group));
            }
        }
        for nh in expected.keys() {
            match nh {
                Nh::Direct(addr) | Nh::Recursive(addr) => {
                    hosts.insert(IpNetwork::host(*addr));
                }
                Nh::LinkLocal(_, ifindex) => {
                    link_local.entry(*ifindex).or_default().insert(*nh);
                }
            }
        }
        assert_eq!(self.link_local, link_local, "{}", context);
        let ipv4 = self.ipv4.iter().map(|(host, _)| IpNetwork::V4(*host));
        let ipv6 = self.ipv6.iter().map(|(host, _)| IpNetwork::V6(*host));
        let indexed: HashSet<IpNetwork> = ipv4.chain(ipv6).collect();
        assert_eq!(indexed, hosts, "{}", context);
        assert_eq!(self.nhs.len(), expected.len(), "{}", context);
        for (nh, resolved) in &self.nhs {
            assert_eq!(resolved.groups, expected[nh], "{}", context);
        }
    }
}
