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

//! Our next hops and groups in the kernel. The kernel only creates, replaces and
//! deletes them. Here we pick their ids, share a next hop between groups, and
//! delete those that nothing uses.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::num::NonZeroU32;

use tracing::{info, warn};

use super::kernel::{Gateway, Kernel, KernelError, NextHopGroupId, NextHopId, NextHopObject};
use super::tbl_group::{GroupWrite, NextHopMode, ResolvedGroup};
use super::Weight;

/// Ids of our next hops and groups. All programs on the host share the ids, so
/// ours are far from the low ones others use.
const FIRST_ID: NonZeroU32 = match NonZeroU32::new(210_000_000) {
    Some(id) => id,
    None => NonZeroU32::MIN,
};
const LAST_ID: u32 = 219_999_999;

/// Most ids to try for a new next hop or group, if other programs have them.
const MAX_ID_ATTEMPTS: usize = 1000;

/// Our next hops and groups in the kernel: picks their ids, writes them, and
/// deletes those that nothing uses.
pub struct NextHopManager {
    ids: NextHopIds,
    installed: InstalledNextHops,
}

impl NextHopManager {
    pub fn new() -> Self {
        NextHopManager {
            ids: NextHopIds::new(),
            installed: InstalledNextHops::default(),
        }
    }

    /// Loads the groups left in the kernel from the last run. Returns how to
    /// write routes to this kernel, and the groups.
    pub async fn init(
        &mut self,
        kernel: &mut impl Kernel,
    ) -> (NextHopMode, HashMap<NextHopGroupId, ResolvedGroup>) {
        match self.load_groups(kernel).await {
            Ok(groups) => {
                if let Some(id) = self.installed.highest_id() {
                    self.ids.start_after(id);
                }
                (NextHopMode::Group, groups)
            }
            Err(err) => {
                info!(%err, "no next hop groups in this kernel, writing plain routes");
                (NextHopMode::Inline, HashMap::new())
            }
        }
    }

    /// Deletes every next hop and group of ours.
    pub async fn delete_all(&mut self, kernel: &mut impl Kernel) -> Result<(), KernelError> {
        let objects = kernel.nh_objects().await?;
        self.delete_objects(kernel, objects).await
    }

    /// Writes a group, and its missing next hops before it. Then deletes next
    /// hops that no group has anymore. Returns the group's id.
    pub async fn write_group(
        &mut self,
        kernel: &mut impl Kernel,
        write: &GroupWrite,
    ) -> Result<NextHopGroupId, KernelError> {
        let result = self.try_write_group(kernel, write).await;
        let (GroupWrite::Create { resolved, .. } | GroupWrite::Replace { resolved, .. }) = write;
        let gateways: Vec<Gateway> = resolved.gateways.keys().copied().collect();
        let unused = match &result {
            Ok(id) => self.installed.set_group(*id, gateways),
            // Some may be new, created for this group.
            Err(_) => self.installed.take_unused(&gateways),
        };
        delete_nhs(kernel, unused).await;
        result
    }

    /// Deletes a group that no route uses, and its next hops that no other
    /// group has.
    pub async fn delete_group(
        &mut self,
        kernel: &mut impl Kernel,
        id: NextHopGroupId,
    ) -> Result<(), KernelError> {
        ignore_not_found(kernel.delete_nh_group(id).await)?;
        let unused = self.installed.remove_group(id);
        delete_nhs(kernel, unused).await;
        Ok(())
    }

    /// Loads our groups and their next hops from the kernel, in place of those
    /// loaded before. Deletes next hops that no group uses. Returns the groups.
    pub async fn load_groups(
        &mut self,
        kernel: &mut impl Kernel,
    ) -> Result<HashMap<NextHopGroupId, ResolvedGroup>, KernelError> {
        let (gateways, groups) = split_nhs(kernel.nh_objects().await?);
        self.installed = InstalledNextHops::new(&gateways, &groups);
        // Another program may have deleted a group but left its next hops.
        let gateways: Vec<Gateway> = gateways.into_values().collect();
        let unused = self.installed.take_unused(&gateways);
        delete_nhs(kernel, unused).await;
        Ok(groups)
    }

    async fn try_write_group(
        &mut self,
        kernel: &mut impl Kernel,
        write: &GroupWrite,
    ) -> Result<NextHopGroupId, KernelError> {
        let (GroupWrite::Create { resolved, .. } | GroupWrite::Replace { resolved, .. }) = write;
        let mut members = Vec::with_capacity(resolved.gateways.len());
        for (gateway, weight) in &resolved.gateways {
            let nh_id = match self.installed.nh_id(gateway) {
                Some(nh_id) => nh_id,
                None => self.create_nh(kernel, gateway).await?,
            };
            members.push((nh_id, *weight));
        }
        match write {
            GroupWrite::Create { .. } => self.create_group(kernel, &members).await,
            GroupWrite::Replace { id, .. } => {
                kernel.replace_nh_group(*id, &members).await?;
                Ok(*id)
            }
        }
    }

    /// The next id that none of our next hops and groups has. Another program
    /// can have it already.
    fn next_free_id(&mut self) -> Result<NonZeroU32, KernelError> {
        (FIRST_ID.get()..=LAST_ID)
            .map(|_| self.ids.next_id())
            .find(|id| !self.installed.has_id(*id))
            .ok_or(KernelError::Exists)
    }

    async fn create_nh(
        &mut self,
        kernel: &mut impl Kernel,
        gateway: &Gateway,
    ) -> Result<NextHopId, KernelError> {
        for _ in 0..MAX_ID_ATTEMPTS {
            let id = NextHopId::from(self.next_free_id()?);
            match kernel.create_nh(id, gateway).await {
                Ok(()) => {
                    self.installed.add_nh(*gateway, id);
                    return Ok(id);
                }
                Err(KernelError::Exists) => {}
                Err(err) => return Err(err),
            }
        }
        Err(KernelError::Exists)
    }

    async fn create_group(
        &mut self,
        kernel: &mut impl Kernel,
        members: &[(NextHopId, Weight)],
    ) -> Result<NextHopGroupId, KernelError> {
        for _ in 0..MAX_ID_ATTEMPTS {
            let id = NextHopGroupId::from(self.next_free_id()?);
            match kernel.create_nh_group(id, members).await {
                Ok(()) => return Ok(id),
                Err(KernelError::Exists) => {}
                Err(err) => return Err(err),
            }
        }
        Err(KernelError::Exists)
    }

    /// Fails only without permission. Logs other errors.
    async fn delete_objects(
        &mut self,
        kernel: &mut impl Kernel,
        objects: Vec<NextHopObject>,
    ) -> Result<(), KernelError> {
        self.installed = InstalledNextHops::default();
        // Groups first: deleting a next hop changes each group that has it.
        let (groups, nhs): (Vec<_>, Vec<_>) = objects
            .into_iter()
            .partition(|object| matches!(object, NextHopObject::Group(..)));
        for object in groups.into_iter().chain(nhs) {
            let result = match &object {
                NextHopObject::Group(id, _) => kernel.delete_nh_group(*id).await,
                NextHopObject::NextHop(id, _) => kernel.delete_nh(*id).await,
            };
            match ignore_not_found(result) {
                Ok(()) => {}
                Err(KernelError::Permission) => return Err(KernelError::Permission),
                Err(err) => warn!(?object, %err, "failed to delete next hop or group"),
            }
        }
        Ok(())
    }
}

async fn delete_nhs(kernel: &mut impl Kernel, ids: Vec<NextHopId>) {
    for id in ids {
        if let Err(err) = ignore_not_found(kernel.delete_nh(id).await) {
            warn!(id = %NonZeroU32::from(id), %err, "failed to delete next hop");
        }
    }
}

/// The result of a delete: what is gone already counts as deleted.
fn ignore_not_found(result: Result<(), KernelError>) -> Result<(), KernelError> {
    match result {
        Err(KernelError::NotFound) => Ok(()),
        result => result,
    }
}

struct InstalledNextHop {
    id: NextHopId,
    /// How many groups have it. At 0 we delete it from the kernel.
    groups: usize,
}

/// Hands out ids for new next hops and groups.
struct NextHopIds {
    next: NonZeroU32,
}

impl NextHopIds {
    fn new() -> Self {
        NextHopIds { next: FIRST_ID }
    }

    /// The next id in our range, the first one again after the last.
    fn next_id(&mut self) -> NonZeroU32 {
        let id = self.next;
        let next = id.checked_add(1).filter(|next| next.get() <= LAST_ID);
        self.next = next.unwrap_or(FIRST_ID);
        id
    }

    /// Continues after this id if it is in our range.
    fn start_after(&mut self, id: NonZeroU32) {
        if (FIRST_ID.get()..=LAST_ID).contains(&id.get()) {
            self.next = id;
            self.next_id();
        }
    }
}

/// The next hops and groups we have in the kernel.
#[derive(Default)]
struct InstalledNextHops {
    /// The next hop we created in the kernel for each gateway.
    nh_by_gateway: HashMap<Gateway, InstalledNextHop>,
    /// The ids of these next hops.
    nh_ids: HashSet<NextHopId>,
    /// Each group's gateways.
    gateways_by_group: HashMap<NextHopGroupId, Vec<Gateway>>,
}

impl InstalledNextHops {
    /// What the kernel has, from a fresh read of it.
    fn new(
        gateways: &HashMap<NextHopId, Gateway>,
        groups: &HashMap<NextHopGroupId, ResolvedGroup>,
    ) -> Self {
        let mut installed = Self::default();
        for (id, gateway) in gateways {
            installed.add_nh(*gateway, *id);
        }
        for (id, resolved) in groups {
            installed.set_group(*id, resolved.gateways.keys().copied().collect());
        }
        installed
    }

    /// The highest id of our next hops and groups.
    fn highest_id(&self) -> Option<NonZeroU32> {
        let nh_id: Option<NonZeroU32> = self.nh_by_gateway.values().map(|nh| nh.id.into()).max();
        let group_id = self.gateways_by_group.keys().map(|id| (*id).into()).max();
        nh_id.max(group_id)
    }

    /// The id of the gateway's next hop. None if we haven't created one.
    fn nh_id(&self, gateway: &Gateway) -> Option<NextHopId> {
        self.nh_by_gateway
            .get(gateway)
            .map(|installed| installed.id)
    }

    /// Whether one of our next hops or groups has this id.
    fn has_id(&self, id: NonZeroU32) -> bool {
        self.nh_ids.contains(&id.into()) || self.gateways_by_group.contains_key(&id.into())
    }

    fn add_nh(&mut self, gateway: Gateway, id: NextHopId) {
        self.nh_ids.insert(id);
        self.nh_by_gateway
            .insert(gateway, InstalledNextHop { id, groups: 0 });
    }

    /// Records a group we wrote to the kernel. Returns the next hops to delete
    /// from the kernel: those that no group has anymore.
    fn set_group(&mut self, id: NextHopGroupId, gateways: Vec<Gateway>) -> Vec<NextHopId> {
        for gateway in &gateways {
            if let Some(installed) = self.nh_by_gateway.get_mut(gateway) {
                installed.groups += 1;
            }
        }
        let replaced = self
            .gateways_by_group
            .insert(id, gateways)
            .unwrap_or_default();
        self.unlink_gateways(&replaced)
    }

    /// Forgets a group we deleted from the kernel. Returns the next hops to
    /// delete too: those that no group has anymore.
    fn remove_group(&mut self, id: NextHopGroupId) -> Vec<NextHopId> {
        let removed = self.gateways_by_group.remove(&id).unwrap_or_default();
        self.unlink_gateways(&removed)
    }

    fn unlink_gateways(&mut self, gateways: &[Gateway]) -> Vec<NextHopId> {
        for gateway in gateways {
            if let Some(installed) = self.nh_by_gateway.get_mut(gateway) {
                installed.groups = installed.groups.saturating_sub(1);
            }
        }
        self.take_unused(gateways)
    }

    /// Forgets the next hops of these gateways that no group has. Returns their
    /// ids, to delete from the kernel.
    fn take_unused(&mut self, gateways: &[Gateway]) -> Vec<NextHopId> {
        let mut unused = Vec::new();
        for gateway in gateways {
            if let Entry::Occupied(entry) = self.nh_by_gateway.entry(*gateway) {
                if entry.get().groups == 0 {
                    let id = entry.remove().id;
                    self.nh_ids.remove(&id);
                    unused.push(id);
                }
            }
        }
        unused
    }
}

/// Each next hop's gateway, and the groups with gateways in place of ids.
fn split_nhs(
    nhs: Vec<NextHopObject>,
) -> (
    HashMap<NextHopId, Gateway>,
    HashMap<NextHopGroupId, ResolvedGroup>,
) {
    let mut gateways = HashMap::new();
    let mut members_by_group = Vec::new();
    for nh in nhs {
        match nh {
            NextHopObject::NextHop(id, gateway) => {
                gateways.insert(id, gateway);
            }
            NextHopObject::Group(id, members) => members_by_group.push((id, members)),
        }
    }
    let groups = members_by_group
        .into_iter()
        .map(|(id, members)| {
            let gateways = members
                .into_iter()
                .filter_map(|(member, weight)| Some((*gateways.get(&member)?, weight)))
                .collect();
            (id, ResolvedGroup { gateways })
        })
        .collect();
    (gateways, groups)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use super::*;
    use crate::krib::iface::iface_index;
    use crate::krib::{KernelNextHop, MemoryKernel};

    fn gateway(addr: &str, ifindex: u32, onlink: bool) -> Gateway {
        Gateway {
            addr: addr.parse().unwrap(),
            ifindex: iface_index(ifindex),
            onlink,
        }
    }

    fn nh_id(id: u32) -> NextHopId {
        NonZeroU32::new(id).unwrap().into()
    }

    fn group_id(id: u32) -> NextHopGroupId {
        NextHopGroupId::new(id).unwrap()
    }

    /// Gateways on interface 2, all with weight 1.
    fn resolved(addrs: &[&str]) -> ResolvedGroup {
        let gateways = addrs.iter().map(|addr| gateway(addr, 2, false));
        ResolvedGroup {
            gateways: gateways.map(|gateway| (gateway, Weight::ONE)).collect(),
        }
    }

    fn nhs(addrs: &[&str]) -> Vec<KernelNextHop> {
        resolved(addrs).into_nhs()
    }

    fn create(addrs: &[&str]) -> GroupWrite {
        GroupWrite::Create {
            resolved: resolved(addrs),
            groups: Vec::new(),
        }
    }

    fn replace(id: NextHopGroupId, addrs: &[&str]) -> GroupWrite {
        GroupWrite::Replace {
            id,
            resolved: resolved(addrs),
        }
    }

    /// The kernel must have these groups, and only the next hops they use.
    fn assert_kernel(kernel: &MemoryKernel, groups: &[(NextHopGroupId, &[&str])], name: &str) {
        let expected: HashMap<_, _> = groups.iter().map(|(id, addrs)| (*id, nhs(addrs))).collect();
        assert_eq!(kernel.nh_groups(), expected, "{}", name);
        let used: HashSet<Gateway> = expected.values().flatten().map(|nh| nh.gateway).collect();
        let mut gateways = kernel.nh_gateways();
        assert_eq!(gateways.len(), used.len(), "{}", name);
        gateways.retain(|gateway| !used.contains(gateway));
        assert_eq!(gateways, vec![], "{}", name);
    }

    #[tokio::test]
    async fn test_write_and_delete_groups() {
        let (first, second, third) = ("192.0.2.1", "192.0.2.2", "192.0.2.3");
        let mut kernel = MemoryKernel::with_nh_groups();
        let mut nh_mgr = NextHopManager::new();

        // Another program has the first two ids.
        kernel.take_nh_id(FIRST_ID);
        kernel.take_nh_id(FIRST_ID.checked_add(1).unwrap());
        let both = nh_mgr
            .write_group(&mut kernel, &create(&[first, second]))
            .await
            .unwrap();
        assert_eq!(both.get(), FIRST_ID.get() + 4);
        assert_kernel(&kernel, &[(both, &[first, second])], "ids taken");

        let one = nh_mgr
            .write_group(&mut kernel, &create(&[first]))
            .await
            .unwrap();
        let groups: [(_, &[&str]); 2] = [(both, &[first, second]), (one, &[first])];
        assert_kernel(&kernel, &groups, "a next hop is shared");

        let refused = Some(KernelError::Unreachable);
        kernel.set_gateway_error(third.parse().unwrap(), refused.clone());
        let addrs = ["192.0.2.4", third];
        for write in [create(&addrs), replace(both, &addrs)] {
            let result = nh_mgr.write_group(&mut kernel, &write).await;
            assert_eq!(result.err(), refused);
            assert_kernel(&kernel, &groups, "next hop refused");
        }
        kernel.set_gateway_error(third.parse().unwrap(), None);

        let replaced = nh_mgr
            .write_group(&mut kernel, &replace(both, &[first, third]))
            .await;
        assert_eq!(replaced, Ok(both));
        let groups: [(_, &[&str]); 2] = [(both, &[first, third]), (one, &[first])];
        assert_kernel(&kernel, &groups, "replaced");

        // As when a link goes down: `one` is left empty, so it goes too.
        kernel.remove_gateway(first.parse().unwrap());
        let loaded = nh_mgr.load_groups(&mut kernel).await.unwrap();
        assert_eq!(loaded, HashMap::from([(both, resolved(&[third]))]));
        let result = nh_mgr
            .write_group(&mut kernel, &replace(both, &[first, third]))
            .await;
        assert_eq!(result, Ok(both));
        assert_kernel(&kernel, &[(both, &[first, third])], "written again");

        nh_mgr.delete_group(&mut kernel, both).await.unwrap();
        assert_kernel(&kernel, &[], "deleted");
        assert_eq!(nh_mgr.delete_group(&mut kernel, both).await, Ok(()));
    }

    #[tokio::test]
    async fn test_ids_start_over() {
        let mut kernel = MemoryKernel::with_nh_groups();
        let mut nh_mgr = NextHopManager::new();
        // A next hop and a group each, so more ids than we try.
        let group_num = MAX_ID_ATTEMPTS as u32 / 2 + 1;
        for idx in 0..group_num {
            let addr = Ipv4Addr::from_bits(0x0a00_0000 + idx).to_string();
            let write = create(&[addr.as_str()]);
            nh_mgr.write_group(&mut kernel, &write).await.unwrap();
        }
        let first_free = FIRST_ID.get() + 2 * group_num;
        // Another program has the first id after ours.
        kernel.take_nh_id(NonZeroU32::new(first_free).unwrap());

        // (next id, new gateway, id of its next hop, id of its group)
        let cases = [
            (LAST_ID, "192.0.2.1", LAST_ID, first_free + 1),
            (FIRST_ID.get(), "192.0.2.2", first_free + 2, first_free + 3),
        ];
        for (next, addr, expected_nh, expected_group) in cases {
            nh_mgr.ids.next = NonZeroU32::new(next).unwrap();
            let group = nh_mgr.write_group(&mut kernel, &create(&[addr])).await;
            assert_eq!(group, Ok(group_id(expected_group)), "{}", next);
            let nh = nh_mgr.installed.nh_id(&gateway(addr, 2, false));
            assert_eq!(nh, Some(nh_id(expected_nh)), "{}", next);
        }
    }

    #[tokio::test]
    async fn test_init() {
        let mut kernel = MemoryKernel::new();
        let loaded = NextHopManager::new().init(&mut kernel).await;
        assert_eq!(loaded, (NextHopMode::Inline, HashMap::new()));

        let (first, second, third) = ("192.0.2.1", "192.0.2.2", "192.0.2.3");
        let mut kernel = MemoryKernel::with_nh_groups();
        let both = NextHopManager::new()
            .write_group(&mut kernel, &create(&[first, second]))
            .await
            .unwrap();
        // We crashed before we wrote its group.
        let unused = NextHopId::from(FIRST_ID.checked_add(5).unwrap());
        let nh = gateway(third, 2, false);
        kernel.create_nh(unused, &nh).await.unwrap();

        let mut nh_mgr = NextHopManager::new();
        let loaded = nh_mgr.init(&mut kernel).await;
        let groups = HashMap::from([(both, resolved(&[first, second]))]);
        assert_eq!(loaded, (NextHopMode::Group, groups));
        assert_kernel(&kernel, &[(both, &[first, second])], "loaded");

        let one = nh_mgr
            .write_group(&mut kernel, &create(&[first]))
            .await
            .unwrap();
        assert_eq!(one.get(), both.get() + 1);
        let groups: [(_, &[&str]); 2] = [(both, &[first, second]), (one, &[first])];
        assert_kernel(&kernel, &groups, "the next hop is shared");
    }

    #[test]
    fn test_unused_nhs() {
        let first = gateway("192.0.2.1", 2, false);
        let second = gateway("192.0.2.2", 2, false);
        let both = vec![first, second];
        let mut installed = InstalledNextHops::default();
        installed.add_nh(first, nh_id(1));
        installed.add_nh(second, nh_id(2));
        assert!(installed.set_group(group_id(10), both.clone()).is_empty());
        assert!(installed.set_group(group_id(11), vec![first]).is_empty());
        assert!(installed.take_unused(&both).is_empty());

        let unused = installed.set_group(group_id(10), vec![first]);
        assert_eq!(unused, vec![nh_id(2)]);
        assert_eq!(installed.nh_id(&second), None);
        let used = [1, 2, 10, 11, 12].map(|id| installed.has_id(NonZeroU32::new(id).unwrap()));
        assert_eq!(used, [true, false, true, true, false]);

        // The kernel refused a group with a new next hop.
        installed.add_nh(second, nh_id(3));
        assert_eq!(installed.take_unused(&both), vec![nh_id(3)]);

        assert!(installed.remove_group(group_id(10)).is_empty());
        assert_eq!(installed.remove_group(group_id(11)), vec![nh_id(1)]);
    }

    #[test]
    fn test_fresh_read() {
        let first = gateway("192.0.2.1", 2, false);
        let second = gateway("192.0.2.2", 2, false);
        // The second next hop is left: another program deleted its group.
        let (gateways, groups) = split_nhs(vec![
            NextHopObject::Group(group_id(10), vec![(nh_id(1), Weight::MAX)]),
            NextHopObject::NextHop(nh_id(1), first),
            NextHopObject::NextHop(nh_id(2), second),
        ]);
        let resolved = ResolvedGroup {
            gateways: BTreeMap::from([(first, Weight::MAX)]),
        };
        assert_eq!(groups, HashMap::from([(group_id(10), resolved)]));

        let mut installed = InstalledNextHops::new(&gateways, &groups);
        assert_eq!(installed.nh_id(&first), Some(nh_id(1)));
        assert_eq!(installed.nh_id(&second), Some(nh_id(2)));
        assert_eq!(
            installed.gateways_by_group,
            HashMap::from([(group_id(10), vec![first])])
        );
        assert_eq!(installed.take_unused(&[first, second]), vec![nh_id(2)]);
    }

    #[test]
    fn test_highest_id() {
        let first = gateway("192.0.2.1", 2, false);
        let mut installed = InstalledNextHops::default();
        assert_eq!(installed.highest_id(), None);
        installed.add_nh(first, nh_id(1));
        installed.set_group(group_id(10), vec![first]);
        assert_eq!(installed.highest_id(), NonZeroU32::new(10));
        installed.add_nh(gateway("192.0.2.2", 2, false), nh_id(11));
        assert_eq!(installed.highest_id(), NonZeroU32::new(11));
    }

    #[test]
    fn test_ids_stay_in_range() {
        let mut ids = NextHopIds::new();
        assert_eq!(ids.next_id(), FIRST_ID);
        assert_eq!(ids.next_id().get(), FIRST_ID.get() + 1);
        ids.next = NonZeroU32::new(LAST_ID).unwrap();
        assert_eq!(ids.next_id().get(), LAST_ID);
        assert_eq!(ids.next_id(), FIRST_ID);

        // (last id in use, next id)
        let first = FIRST_ID.get();
        let cases = [
            (7, first),
            (first + 9, first + 10),
            (LAST_ID, first),
            (LAST_ID + 1, first),
        ];
        for (last, expected) in cases {
            let mut ids = NextHopIds::new();
            ids.start_after(NonZeroU32::new(last).unwrap());
            assert_eq!(ids.next_id().get(), expected, "{}", last);
        }
    }
}
