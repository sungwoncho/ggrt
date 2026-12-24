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

//! In-memory kernel, for tests and dry runs.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::mpsc::UnboundedSender;

use super::interface::InterfaceInfo;
use super::kernel::{fib_route, FibRoute, Kernel, KernelError, KernelEvent};
use super::KernelRoute;
use crate::net::IpNetwork;

#[derive(Default)]
struct MemoryState {
    /// Our routes and their metrics.
    routes: HashMap<IpNetwork, (KernelRoute, u32)>,
    /// Others' routes, by prefix and metric.
    others: HashMap<(IpNetwork, u32), FibRoute>,
    errors: HashMap<IpNetwork, KernelError>,
    interfaces: Vec<InterfaceInfo>,
    /// Fails reads of the interfaces.
    interfaces_error: Option<KernelError>,
    /// Fails reads of the routes.
    routes_error: Option<KernelError>,
    subscribers: Vec<UnboundedSender<KernelEvent>>,
}

/// Kernel routes kept in memory. Clones share the same state.
#[derive(Clone, Default)]
pub struct MemoryKernel {
    state: Arc<Mutex<MemoryState>>,
}

impl MemoryKernel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Installed routes.
    pub fn routes(&self) -> HashMap<IpNetwork, KernelRoute> {
        self.lock()
            .routes
            .iter()
            .map(|(prefix, (route, _))| (*prefix, route.clone()))
            .collect()
    }

    /// The metric of the installed route for `prefix`.
    pub fn metric(&self, prefix: &IpNetwork) -> Option<u32> {
        self.lock().routes.get(prefix).map(|(_, metric)| *metric)
    }

    /// Removes our route, as the kernel does when a link goes down: with no
    /// event.
    pub fn remove_route(&self, prefix: &IpNetwork) {
        self.lock().routes.remove(prefix);
    }

    /// Deletes our route as another program does, with an event.
    pub fn delete_route_by_other(&self, prefix: &IpNetwork) {
        let mut state = self.lock();
        if let Some((route, metric)) = state.routes.remove(prefix) {
            let deleted = fib_route(&route, metric);
            state.notify(KernelEvent::RouteDeleted(deleted));
        }
    }

    /// Adds or replaces another program's route, with an event if `notify`.
    pub fn add_other_route(&self, route: FibRoute, notify: bool) {
        let mut state = self.lock();
        state
            .others
            .insert((route.prefix, route.metric), route.clone());
        if notify {
            state.notify(KernelEvent::RouteAdded(route));
        }
    }

    /// Deletes another program's route, with an event if `notify`.
    pub fn delete_other_route(&self, prefix: IpNetwork, metric: u32, notify: bool) {
        let mut state = self.lock();
        if let Some(route) = state.others.remove(&(prefix, metric)) {
            if notify {
                state.notify(KernelEvent::RouteDeleted(route));
            }
        }
    }

    /// Tells subscribers that route events were lost, as on `ENOBUFS`.
    pub fn lose_route_events(&self) {
        self.lock().notify(KernelEvent::RoutesLost);
    }

    /// Fails every add of `prefix` with `error`, or stops failing with `None`.
    /// `Permission` also fails the startup delete.
    pub fn set_error(&self, prefix: IpNetwork, error: Option<KernelError>) {
        let mut state = self.lock();
        match error {
            Some(error) => state.errors.insert(prefix, error),
            None => state.errors.remove(&prefix),
        };
    }

    /// Fails every read of the interfaces with `error`, or stops failing with
    /// `None`.
    pub fn set_interfaces_error(&self, error: Option<KernelError>) {
        self.lock().interfaces_error = error;
    }

    /// Fails every read of the routes with `error`, or stops failing with
    /// `None`.
    pub fn set_routes_error(&self, error: Option<KernelError>) {
        self.lock().routes_error = error;
    }

    /// Replaces the interfaces and tells subscribers.
    pub fn set_interfaces(&self, interfaces: Vec<InterfaceInfo>) {
        let mut state = self.lock();
        state.interfaces = interfaces;
        state.notify(KernelEvent::InterfacesChanged);
    }

    fn lock(&self) -> MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl MemoryState {
    fn notify(&mut self, event: KernelEvent) {
        self.subscribers
            .retain(|events_tx| events_tx.send(event.clone()).is_ok());
    }
}

impl Kernel for MemoryKernel {
    async fn add_routes(
        &mut self,
        metric: u32,
        routes: &[KernelRoute],
    ) -> Vec<Result<(), KernelError>> {
        let mut state = self.lock();
        routes
            .iter()
            .map(|route| {
                if let Some(error) = state.errors.get(&route.prefix) {
                    return Err(error.clone());
                }
                state.routes.insert(route.prefix, (route.clone(), metric));
                Ok(())
            })
            .collect()
    }

    /// A route with another metric is not ours to delete: `NotFound`.
    async fn delete_routes(
        &mut self,
        metric: u32,
        prefixes: &[IpNetwork],
    ) -> Vec<Result<(), KernelError>> {
        let mut state = self.lock();
        prefixes
            .iter()
            .map(|prefix| match state.routes.get(prefix) {
                Some((_, installed)) if *installed == metric => {
                    state.routes.remove(prefix);
                    Ok(())
                }
                _ => Err(KernelError::NotFound),
            })
            .collect()
    }

    async fn delete_all_routes(&mut self) -> Result<(), KernelError> {
        let mut state = self.lock();
        let prefixes: Vec<IpNetwork> = state.routes.keys().copied().collect();
        for prefix in prefixes {
            match state.errors.get(&prefix) {
                Some(KernelError::Permission) => return Err(KernelError::Permission),
                Some(_) => {}
                None => {
                    state.routes.remove(&prefix);
                }
            }
        }
        Ok(())
    }

    async fn routes(&mut self) -> Result<Vec<FibRoute>, KernelError> {
        let state = self.lock();
        if let Some(error) = &state.routes_error {
            return Err(error.clone());
        }
        let ours = state
            .routes
            .values()
            .map(|(route, metric)| fib_route(route, *metric));
        Ok(ours.chain(state.others.values().cloned()).collect())
    }

    async fn interfaces(&mut self) -> Result<Vec<InterfaceInfo>, KernelError> {
        let state = self.lock();
        match &state.interfaces_error {
            Some(error) => Err(error.clone()),
            None => Ok(state.interfaces.clone()),
        }
    }

    fn subscribe(&mut self, events_tx: UnboundedSender<KernelEvent>) -> Result<(), KernelError> {
        self.lock().subscribers.push(events_tx);
        Ok(())
    }
}
