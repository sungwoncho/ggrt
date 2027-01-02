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

//! Channels, and requests sent over them.

use std::future::{pending, Future};
use std::mem;

use tokio::sync::{mpsc, oneshot};

/// Both ends of a bounded channel.
pub(crate) struct BoundedChannel<T> {
    pub(crate) tx: mpsc::Sender<T>,
    pub(crate) rx: mpsc::Receiver<T>,
}

impl<T> BoundedChannel<T> {
    pub(crate) fn new(capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity);
        Self { tx, rx }
    }
}

/// Both ends of an unbounded channel.
pub(crate) struct UnboundedChannel<T> {
    pub(crate) tx: mpsc::UnboundedSender<T>,
    pub(crate) rx: mpsc::UnboundedReceiver<T>,
}

impl<T> UnboundedChannel<T> {
    pub(crate) fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self { tx, rx }
    }
}

/// A receiver that can wait for messages without taking them.
pub(crate) struct Inbox<T> {
    rx: mpsc::UnboundedReceiver<T>,
    /// Received, but not taken yet.
    waiting: Vec<T>,
}

impl<T> Inbox<T> {
    pub(crate) fn new(rx: mpsc::UnboundedReceiver<T>) -> Self {
        Self {
            rx,
            waiting: Vec::new(),
        }
    }

    /// Waits until there is a message to take. Forever if the sender is gone. No
    /// message is lost if this is cancelled.
    pub(crate) async fn wait(&mut self) {
        if !self.waiting.is_empty() {
            return;
        }
        match self.rx.recv().await {
            Some(message) => self.waiting.push(message),
            None => pending().await,
        }
    }

    /// Takes the messages that are there.
    pub(crate) fn take(&mut self) -> Vec<T> {
        let mut messages = mem::take(&mut self.waiting);
        take_waiting(&mut self.rx, &mut messages);
        messages
    }
}

/// Sends an op and waits for the reply. None if the receiver of the ops is gone.
pub(crate) async fn request<Op, T>(
    op_tx: &mpsc::UnboundedSender<Op>,
    op: impl FnOnce(oneshot::Sender<T>) -> Op,
) -> Option<T> {
    let (reply_tx, reply_rx) = oneshot::channel();
    op_tx.send(op(reply_tx)).ok()?;
    wait_reply(reply_rx, op_tx.closed()).await
}

/// Waits for the reply to an op. None once the receiver of the ops is gone: an op
/// sent at that moment can stay in the channel, neither handled nor dropped.
pub(crate) async fn wait_reply<T>(
    mut reply_rx: oneshot::Receiver<T>,
    receiver_gone: impl Future<Output = ()>,
) -> Option<T> {
    tokio::select! {
        reply = &mut reply_rx => reply.ok(),
        // The reply can have come just before.
        () = receiver_gone => reply_rx.try_recv().ok(),
    }
}

/// Moves the messages that wait in a channel to `messages`.
pub(crate) fn take_waiting<T>(rx: &mut mpsc::UnboundedReceiver<T>, messages: &mut Vec<T>) {
    // Not those sent meanwhile, or a busy sender could keep us here.
    for _ in 0..rx.len() {
        messages.extend(rx.try_recv().ok());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_request_receiver_gone() {
        // Whether the receiver replied before it went away.
        for replied in [true, false] {
            let (op_tx, op_rx) = mpsc::unbounded_channel();
            let mut kept = None;
            let reply = request(&op_tx, |reply_tx: oneshot::Sender<()>| {
                if replied {
                    reply_tx.send(()).unwrap();
                } else {
                    kept = Some(reply_tx);
                }
            });
            let (reply, _) = tokio::join!(reply, async { drop(op_rx) });
            assert_eq!(reply.is_some(), replied);
        }
    }
}
