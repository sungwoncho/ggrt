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

//! The GetConfig and ApplyConfig messages, the same for every service.

use std::{mem, vec};

use tokio_stream::{Iter, Stream, StreamExt};
use tonic::Status;

use self::proto::{ApplyConfigRequest, ConfigChunk};
use super::fs::{ConfigChange, ConfigSnapshot};

// Include generated protobuf code
pub mod proto {
    tonic::include_proto!("ggrt.config");
}

/// Largest chunk of text in a message, well under gRPC's 4 MiB default message
/// limit.
const CHUNK_BYTES: usize = 64 * 1024;

/// Reply of GetConfig.
pub type ConfigStream = Iter<vec::IntoIter<Result<ConfigChunk, Status>>>;

pub fn config_to_stream(config: ConfigSnapshot) -> ConfigStream {
    let mut hash = Some(config.hash);
    let chunks: Vec<_> = text_chunks(&config.text, CHUNK_BYTES)
        .into_iter()
        .map(|text| ConfigChunk {
            hash: hash.take().unwrap_or_default(),
            text: text.to_string(),
        })
        .map(Ok)
        .collect();
    tokio_stream::iter(chunks)
}

pub async fn config_from_stream<E>(
    mut stream: impl Stream<Item = Result<ConfigChunk, E>> + Unpin,
) -> Result<ConfigSnapshot, E> {
    let mut config = ConfigSnapshot::default();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if config.hash.is_empty() {
            config.hash = chunk.hash;
        }
        config.text.push_str(&chunk.text);
    }
    Ok(config)
}

/// Messages to send to ApplyConfig.
pub fn change_to_stream(change: ConfigChange) -> Iter<vec::IntoIter<ApplyConfigRequest>> {
    let mut expected_hash = change.expected_hash;
    let mut check_only = change.check_only;
    let requests: Vec<_> = text_chunks(&change.text, CHUNK_BYTES)
        .into_iter()
        .map(|text| ApplyConfigRequest {
            expected_hash: expected_hash.take(),
            text: text.to_string(),
            check_only: mem::take(&mut check_only),
        })
        .collect();
    tokio_stream::iter(requests)
}

pub async fn change_from_stream<E>(
    mut stream: impl Stream<Item = Result<ApplyConfigRequest, E>> + Unpin,
) -> Result<ConfigChange, E> {
    let mut change = ConfigChange::default();
    while let Some(request) = stream.next().await {
        let request = request?;
        if change.expected_hash.is_none() {
            change.expected_hash = request.expected_hash;
        }
        change.check_only |= request.check_only;
        change.text.push_str(&request.text);
    }
    Ok(change)
}

/// Splits `text` into chunks of at most `max` bytes, on char boundaries. Empty
/// text is one empty chunk, so the first one can carry the other fields.
fn text_chunks(text: &str, max: usize) -> Vec<&str> {
    let mut chunks = Vec::new();
    let mut rest = text;
    while rest.len() > max {
        let mut end = max;
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let (chunk, tail) = rest.split_at(end);
        chunks.push(chunk);
        rest = tail;
    }
    chunks.push(rest);
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_text_chunks() {
        // (text, max, expected)
        let cases: [(&str, usize, Vec<&str>); 4] = [
            ("", 4, vec![""]),
            ("abcd", 4, vec!["abcd"]),
            ("abcdefghij", 4, vec!["abcd", "efgh", "ij"]),
            // 'e' with an acute accent is 2 bytes: never split inside it.
            ("ab\u{e9}cd", 3, vec!["ab", "\u{e9}c", "d"]),
        ];
        for (text, max, expected) in cases {
            assert_eq!(text_chunks(text, max), expected, "{:?}", text);
        }
    }

    #[tokio::test]
    async fn test_streams() {
        // (text, messages)
        let cases = [
            (String::new(), 1),
            ("service krib {\n}\n".to_string(), 1),
            ("x".repeat(CHUNK_BYTES * 2 + 1), 3),
        ];
        for (text, messages) in cases {
            let config = ConfigSnapshot::new(text.clone());
            let stream = config_to_stream(config.clone());
            assert_eq!(stream.size_hint().0, messages);
            assert_eq!(config_from_stream(stream).await.unwrap(), config);

            for (expected_hash, check_only) in [(None, false), (Some(config.hash), true)] {
                let change = ConfigChange {
                    text: text.clone(),
                    expected_hash,
                    check_only,
                };
                let stream = change_to_stream(change.clone());
                assert_eq!(stream.size_hint().0, messages);
                let received = change_from_stream(stream.map(Ok::<_, Status>)).await;
                assert_eq!(received.unwrap(), change);
            }
        }
    }
}
