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

use std::collections::{HashMap, HashSet};
use std::mem;
use std::net::IpAddr;
use std::sync::Arc;

use tracing::debug;

use super::resolve::ResolvedNextHop;
use super::rib::unlink;
use super::tbl_route::NextHopGroup;
use super::{InterfaceIndex, NextHop, NextHopInfo, NextHopUpdate};
use crate::net::{IpNetwork, Ipv4Net, Ipv6Net, PrefixTrie};

/// A next hop in use.
#[derive(Default)]
struct NextHopEntry {
    /// What it resolves to. None until it is resolved.
    resolved: Option<ResolvedNextHop>,
    /// Groups that have it.
    groups: HashSet<Arc<NextHopGroup>>,
}

/// The next hops of every group in use, and those a protocol tracks.
#[derive(Default)]
pub struct NextHopTable {
    nhs: HashMap<NextHop, NextHopEntry>,
    /// Next hops whose state a protocol wants to know.
    tracked: HashSet<NextHop>,
    /// Addresses of direct and recursive next hops, to find those inside a
    /// prefix.
    ipv4: PrefixTrie<Ipv4Net, ()>,
    ipv6: PrefixTrie<Ipv6Net, ()>,
    /// By interface index, link-local next hops on it.
    link_local: HashMap<InterfaceIndex, HashSet<NextHop>>,
    /// Next hops to resolve that are new, or whose interface went up or
    /// down.
    to_resolve: HashSet<NextHop>,
    /// Tracked next hops that are new or whose state changed, to tell the
    /// protocol.
    changed: HashSet<NextHop>,
}

impl NextHopTable {
    /// Adds a next hop of `group`. A new one has to be resolved.
    pub fn add(&mut self, nh: NextHop, group: &Arc<NextHopGroup>) {
        let resolved = self.get_or_insert(nh);
        resolved.groups.insert(Arc::clone(group));
    }

    /// Tracks a next hop, and tells the protocol its state. A new one has to
    /// be resolved.
    pub fn track(&mut self, nh: NextHop) {
        self.get_or_insert(nh);
        self.tracked.insert(nh);
        self.changed.insert(nh);
    }

    /// No protocol tracks `nh` anymore. Removes it if no group has it.
    pub fn untrack(&mut self, nh: &NextHop) {
        self.tracked.remove(nh);
        self.changed.remove(nh);
        self.remove_if_unused(nh);
    }

    fn get_or_insert(&mut self, nh: NextHop) -> &mut NextHopEntry {
        if !self.nhs.contains_key(&nh) {
            self.to_resolve.insert(nh);
            match nh {
                NextHop::Direct(addr) | NextHop::Recursive(addr) => {
                    match IpNetwork::host(addr) {
                        IpNetwork::V4(host) => self.ipv4.insert(host, ()),
                        IpNetwork::V6(host) => self.ipv6.insert(host, ()),
                    };
                }
                NextHop::LinkLocal(_, ifindex) => {
                    self.link_local.entry(ifindex).or_default().insert(nh);
                }
            }
        }
        self.nhs.entry(nh).or_default()
    }

    /// `group` no longer has `nh`. Removes it if nothing else uses it.
    pub fn remove(&mut self, nh: &NextHop, group: &Arc<NextHopGroup>) {
        if let Some(resolved) = self.nhs.get_mut(nh) {
            resolved.groups.remove(group);
            self.remove_if_unused(nh);
        }
    }

    fn remove_if_unused(&mut self, nh: &NextHop) {
        let unused = self
            .nhs
            .get(nh)
            .is_some_and(|entry| entry.groups.is_empty() && !self.tracked.contains(nh));
        if !unused {
            return;
        }
        self.nhs.remove(nh);
        self.to_resolve.remove(nh);
        match nh {
            NextHop::Direct(addr) | NextHop::Recursive(addr) => {
                let in_use = [NextHop::Direct(*addr), NextHop::Recursive(*addr)]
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
            NextHop::LinkLocal(_, ifindex) => unlink(&mut self.link_local, ifindex, nh),
        }
    }

    /// Direct and recursive next hops with an address inside `prefix`.
    pub fn inside(&self, prefix: &IpNetwork) -> Vec<NextHop> {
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
            .flat_map(|addr| [NextHop::Direct(addr), NextHop::Recursive(addr)])
            .filter(|nh| self.nhs.contains_key(nh))
            .collect()
    }

    /// An interface went up or down: link-local next hops on it have to be
    /// resolved again.
    pub fn iface_changed(&mut self, ifindex: &InterfaceIndex) {
        if let Some(nhs) = self.link_local.get(ifindex) {
            self.to_resolve.extend(nhs);
        }
    }

    /// Whether there are link-local next hops on an interface.
    pub fn has_link_local_on(&self, ifindex: &InterfaceIndex) -> bool {
        self.link_local.contains_key(ifindex)
    }

    pub fn needs_resolving(&self) -> bool {
        !self.to_resolve.is_empty()
    }

    pub fn take_to_resolve(&mut self) -> HashSet<NextHop> {
        mem::take(&mut self.to_resolve)
    }

    /// What `nh` resolves to. None until it is resolved.
    pub fn resolved(&self, nh: &NextHop) -> Option<&ResolvedNextHop> {
        self.nhs.get(nh)?.resolved.as_ref()
    }

    /// The groups that have `nh`.
    pub fn groups(&self, nh: &NextHop) -> impl Iterator<Item = &Arc<NextHopGroup>> {
        self.nhs.get(nh).into_iter().flat_map(|entry| &entry.groups)
    }

    /// Saves what `nh` resolves to. Returns the old one if it was
    /// different.
    pub fn set_resolved(
        &mut self,
        nh: &NextHop,
        resolved: &ResolvedNextHop,
    ) -> Option<ResolvedNextHop> {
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
    pub fn take_changed(&mut self) -> Vec<NextHopUpdate> {
        mem::take(&mut self.changed)
            .into_iter()
            .filter_map(|nh| {
                let state = self.resolved(&nh)?.state();
                Some(NextHopUpdate { nh, state })
            })
            .collect()
    }

    pub fn infos(&self) -> Vec<NextHopInfo> {
        let nhs = self.nhs.iter();
        nhs.map(|(nh, entry)| NextHopInfo {
            nh: *nh,
            resolved: entry.resolved.clone(),
        })
        .collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = &NextHop> {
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
        groups: impl Iterator<Item = &'a Arc<NextHopGroup>>,
        context: &str,
    ) {
        let mut expected: HashMap<NextHop, HashSet<Arc<NextHopGroup>>> = HashMap::new();
        let mut link_local: HashMap<InterfaceIndex, HashSet<NextHop>> = HashMap::new();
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
                NextHop::Direct(addr) | NextHop::Recursive(addr) => {
                    hosts.insert(IpNetwork::host(*addr));
                }
                NextHop::LinkLocal(_, ifindex) => {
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
