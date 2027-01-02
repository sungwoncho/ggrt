// Copyright 2025 bgpgg Authors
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

//! AS_PATH and AGGREGATOR attributes, and their 4-byte AS forms (RFC 6793).

use super::msg_notification::{BgpError, UpdateMessageError};
use super::msg_update_types::{Aggregator, AsPath, AsPathSegment, AsPathSegmentType};
use super::reader::{exact, ByteReader};
use super::utils::ParserError;
use crate::bgp::log::warn;
use crate::conf::bgp::Asn;
use std::net::Ipv4Addr;

pub(super) fn read_attr_as_path(bytes: &[u8], use_4byte_asn: bool) -> Result<AsPath, ParserError> {
    // Empty AS_PATH is valid (iBGP or locally originated routes)
    if bytes.is_empty() {
        return Ok(AsPath { segments: vec![] });
    }

    // RFC 6793: Use encoding based on negotiated four-octet AS capability
    let asn_size = if use_4byte_asn { 4 } else { 2 };
    try_read_as_path(bytes, asn_size)
}

fn malformed_as_path() -> ParserError {
    ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::MalformedASPath),
        data: Vec::new(),
    }
}

/// AS 0 is malformed in AS_PATH and AS4_PATH (RFC 7607 Section 2).
fn read_asn(asn: u32) -> Result<Asn, ParserError> {
    Asn::new(asn).ok_or_else(malformed_as_path)
}

fn try_read_as_path(bytes: &[u8], asn_size: usize) -> Result<AsPath, ParserError> {
    let mut reader = ByteReader::new(bytes);
    let mut segments = vec![];

    while !reader.is_empty() {
        let (Ok(segment_type), Ok(segment_len)) = (reader.u8(), reader.u8()) else {
            return Err(malformed_as_path());
        };
        let segment_type = AsPathSegmentType::try_from(segment_type)?;

        // Path segment length cannot be zero
        if segment_len == 0 {
            return Err(malformed_as_path());
        }

        let mut segment = reader
            .take(usize::from(segment_len) * asn_size)
            .map_err(|_| malformed_as_path())?;
        let mut asn_list = Vec::with_capacity(segment_len.into());
        while !segment.is_empty() {
            let asn = match asn_size {
                4 => segment.u32(),
                _ => segment.u16().map(u32::from),
            };
            let asn = asn.map_err(|_| malformed_as_path())?;
            asn_list.push(read_asn(asn)?);
        }

        segments.push(AsPathSegment {
            segment_type,
            asn_list,
        });
    }

    Ok(AsPath { segments })
}

pub(super) fn read_attr_as4_path(bytes: &[u8]) -> Result<AsPath, ParserError> {
    // RFC 6793 §10: AS4_PATH validation
    // - Attribute length must be at least 6 bytes to carry one AS number
    // - Attribute length must be multiple of 2
    if bytes.len() < 6 || !bytes.len().is_multiple_of(2) {
        return Err(ParserError::BgpError {
            error: BgpError::UpdateMessageError(UpdateMessageError::MalformedASPath),
            data: Vec::new(),
        });
    }

    // Parse using the common AS_PATH parser with 4-byte ASNs
    let mut path = try_read_as_path(bytes, 4)?;

    // RFC 6793: AS_CONFED_SEQUENCE and AS_CONFED_SET MUST NOT be carried in AS4_PATH
    // If received, discard these segments
    let original_len = path.segments.len();
    path.segments.retain(|seg| {
        !matches!(
            seg.segment_type,
            AsPathSegmentType::AsConfedSequence | AsPathSegmentType::AsConfedSet
        )
    });

    // Log if we discarded confederation segments
    if path.segments.len() < original_len {
        warn!("discarded AS_CONFED segments from AS4_PATH per RFC 6793");
    }

    Ok(path)
}

/// AGGREGATOR is exactly 8 bytes with 4-byte ASNs, 6 without (RFC 6793). None
/// for a wrong length or AS 0 (RFC 7607 Section 2).
pub(super) fn read_attr_aggregator(bytes: &[u8]) -> Option<Aggregator> {
    let (asn, ip_addr) = match bytes.len() {
        8 => {
            let [a0, a1, a2, a3, ip @ ..] = exact::<8>(bytes).ok()?;
            (u32::from_be_bytes([a0, a1, a2, a3]), ip)
        }
        _ => {
            let [a0, a1, ip @ ..] = exact::<6>(bytes).ok()?;
            (u16::from_be_bytes([a0, a1]).into(), ip)
        }
    };
    Some(Aggregator {
        asn: Asn::new(asn)?,
        ip_addr: Ipv4Addr::from(ip_addr),
    })
}

pub(super) fn read_attr_as4_aggregator(bytes: &[u8]) -> Result<Aggregator, ParserError> {
    let optional_attribute_error = || ParserError::BgpError {
        error: BgpError::UpdateMessageError(UpdateMessageError::OptionalAttributeError),
        data: Vec::new(),
    };
    if bytes.len() != 8 {
        return Err(optional_attribute_error());
    }

    read_attr_aggregator(bytes).ok_or_else(optional_attribute_error)
}

/// Check if a segment type is a confederation segment
pub(crate) fn is_confed_segment(segment_type: AsPathSegmentType) -> bool {
    matches!(
        segment_type,
        AsPathSegmentType::AsConfedSequence | AsPathSegmentType::AsConfedSet
    )
}

/// Path length of a segment per RFC 4271 Section 9.1.2.2: an AS_SET counts as one
fn segment_length(segment: &AsPathSegment) -> usize {
    match segment.segment_type {
        AsPathSegmentType::AsSet => 1,
        _ => segment.asn_list.len(),
    }
}

/// Count non-confederation ASNs in an AS path, an AS_SET counting as one
fn count_non_confed_asns(path: &AsPath) -> usize {
    path.segments
        .iter()
        .filter(|seg| !is_confed_segment(seg.segment_type))
        .map(segment_length)
        .sum()
}

/// Merge AS_PATH and AS4_PATH per RFC 6793 Section 4.2.3
/// This is used when receiving routes from a 2-byte-only speaker that added AS4_PATH
pub fn merge_as_paths(as_path: &AsPath, as4_path: &AsPath) -> AsPath {
    // Count non-confederation ASNs in each path
    let as_path_count = count_non_confed_asns(as_path);
    let as4_path_count = count_non_confed_asns(as4_path);

    // RFC 6793: If AS4_PATH is longer than AS_PATH, discard it (malformed)
    if as4_path_count > as_path_count {
        return as_path.clone();
    }

    // Calculate how many ASNs to prepend from AS_PATH
    let prepend_count = as_path_count - as4_path_count;

    let mut result_segments = Vec::new();
    let mut prepended = 0;

    // RFC 6793: Copy prepend_count ASNs from AS_PATH
    // Include confederation segments only if they are leading or adjacent to prepended segments
    for segment in &as_path.segments {
        if is_confed_segment(segment.segment_type) {
            // Only include confederation segments if we're still prepending
            if prepended < prepend_count {
                result_segments.push(segment.clone());
            } else {
                // Done prepending - stop processing AS_PATH
                break;
            }
        } else if prepended < prepend_count {
            if segment.segment_type == AsPathSegmentType::AsSet {
                result_segments.push(segment.clone());
                prepended += 1;
                continue;
            }
            let take_count = (prepend_count - prepended).min(segment.asn_list.len());
            if take_count > 0 {
                result_segments.push(AsPathSegment {
                    segment_type: segment.segment_type,
                    asn_list: segment.asn_list[..take_count].to_vec(),
                });
                prepended += take_count;
            }
        } else {
            // Done prepending - stop processing AS_PATH
            break;
        }
    }

    // Then, append all non-confederation segments from AS4_PATH
    for segment in &as4_path.segments {
        if !is_confed_segment(segment.segment_type) {
            result_segments.push(segment.clone());
        }
    }

    AsPath {
        segments: result_segments,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::msg_update_codec::{read_path_attribute, PathAttrResult};
    use crate::bgp::wire::msg_update_types::{
        AttrType, PathAttrError, PathAttrFlag, PathAttrValue,
    };
    use crate::bgp::wire::DEFAULT_FORMAT;

    #[test]
    fn test_malformed_as_path() {
        // Segment claims 2 ASNs but data is truncated
        let input: &[u8] = &[
            PathAttrFlag::TRANSITIVE,
            AttrType::AsPath as u8,
            0x06, // Length: 6 bytes (segment header=2, 1 ASN=4)
            AsPathSegmentType::AsSequence as u8,
            0x02, // Segment length claims: 2 ASNs (but only 1 ASN worth of data follows)
            0x00,
            0x00,
            0x00,
            0x0a, // First ASN: 10 (second ASN missing - truncated)
        ];

        // RFC 7606: malformed AS_PATH -> treat-as-withdraw
        let (result, offset) = read_path_attribute(input, DEFAULT_FORMAT, &[]).unwrap();
        assert!(matches!(
            result,
            PathAttrResult::Malformed(PathAttrError::TreatAsWithdraw)
        ));
        assert_eq!(offset, 9);
    }

    #[test]
    fn test_as4_path_confed_segment_filtering() {
        struct TestCase {
            name: &'static str,
            input: &'static [u8],
            expected_segments: usize,
            expected_asns: Vec<u32>,
        }

        let tests = vec![
            TestCase {
                name: "only confederation segments - result is empty",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x0a, // Length: 10 bytes
                    AsPathSegmentType::AsConfedSequence as u8,
                    0x02, // Segment length: 2 ASNs
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // ASN: 10
                    0x00,
                    0x00,
                    0x00,
                    0x14, // ASN: 20
                ],
                expected_segments: 0,
                expected_asns: vec![],
            },
            TestCase {
                name: "mixed regular and confederation segments",
                input: &[
                    PathAttrFlag::OPTIONAL | PathAttrFlag::TRANSITIVE,
                    AttrType::As4Path as u8,
                    0x12, // Length: 18 bytes (3 segments: 6+6+6)
                    // First segment: regular AS_SEQUENCE
                    AsPathSegmentType::AsSequence as u8,
                    0x01, // Segment length: 1 ASN
                    0x00,
                    0x00,
                    0x00,
                    0x0a, // ASN: 10
                    // Second segment: AS_CONFED_SEQUENCE (filtered)
                    AsPathSegmentType::AsConfedSequence as u8,
                    0x01, // Segment length: 1 ASN
                    0x00,
                    0x00,
                    0x00,
                    0x14, // ASN: 20
                    // Third segment: AS_CONFED_SET (filtered)
                    AsPathSegmentType::AsConfedSet as u8,
                    0x01, // Segment length: 1 ASN
                    0x00,
                    0x00,
                    0x00,
                    0x1e, // ASN: 30
                ],
                expected_segments: 1,
                expected_asns: vec![10],
            },
        ];

        for test in tests {
            let result = read_path_attribute(test.input, DEFAULT_FORMAT, &[]);
            assert!(result.is_ok(), "{}: should return Ok", test.name);
            let (result, _) = result.unwrap();
            let attr = result.unwrap();
            if let PathAttrValue::As4Path(as_path) = attr.value {
                assert_eq!(
                    as_path.segments.len(),
                    test.expected_segments,
                    "{}: segment count mismatch",
                    test.name
                );
                if test.expected_segments > 0 {
                    assert_eq!(
                        as_path.segments[0].segment_type,
                        AsPathSegmentType::AsSequence,
                        "{}: segment type mismatch",
                        test.name
                    );
                    let asns: Vec<u32> = as_path.segments[0]
                        .asn_list
                        .iter()
                        .map(|asn| asn.get())
                        .collect();
                    assert_eq!(asns, test.expected_asns, "{}: ASN list mismatch", test.name);
                }
            } else {
                panic!("{}: Expected As4Path attribute", test.name);
            }
        }
    }

    // Helper function to create AS path segments
    fn make_as_path(segments: Vec<(AsPathSegmentType, Vec<u32>)>) -> AsPath {
        AsPath {
            segments: segments
                .into_iter()
                .map(|(segment_type, asn_list)| AsPathSegment {
                    segment_type,
                    asn_list: asn_list
                        .into_iter()
                        .map(|asn| Asn::new(asn).unwrap())
                        .collect(),
                })
                .collect(),
        }
    }

    #[test]
    fn test_merge_as_paths() {
        use AsPathSegmentType::{AsConfedSequence, AsSequence, AsSet};

        struct TestCase {
            name: &'static str,
            as_path: Vec<(AsPathSegmentType, Vec<u32>)>,
            as4_path: Vec<(AsPathSegmentType, Vec<u32>)>,
            expected: Vec<(AsPathSegmentType, Vec<u32>)>,
        }

        let tests = vec![
            TestCase {
                name: "normal merge",
                as_path: vec![(AsSequence, vec![100, 200, 300])],
                as4_path: vec![(AsSequence, vec![300])],
                expected: vec![(AsSequence, vec![100, 200]), (AsSequence, vec![300])],
            },
            TestCase {
                name: "malformed as4_path longer than as_path",
                as_path: vec![(AsSequence, vec![100, 200])],
                as4_path: vec![(AsSequence, vec![100, 200, 300])],
                expected: vec![(AsSequence, vec![100, 200])],
            },
            TestCase {
                name: "same length paths",
                as_path: vec![(AsSequence, vec![100, 200])],
                as4_path: vec![(AsSequence, vec![100, 200])],
                expected: vec![(AsSequence, vec![100, 200])],
            },
            TestCase {
                name: "leading confederation segments",
                as_path: vec![
                    (AsConfedSequence, vec![50, 60]),
                    (AsSequence, vec![100, 200, 300]),
                ],
                as4_path: vec![(AsSequence, vec![300])],
                expected: vec![
                    (AsConfedSequence, vec![50, 60]),
                    (AsSequence, vec![100, 200]),
                    (AsSequence, vec![300]),
                ],
            },
            TestCase {
                name: "trailing confederation segments discarded",
                as_path: vec![
                    (AsSequence, vec![100, 200, 300]),
                    (AsConfedSequence, vec![50, 60]),
                ],
                as4_path: vec![(AsSequence, vec![300])],
                expected: vec![(AsSequence, vec![100, 200]), (AsSequence, vec![300])],
            },
            TestCase {
                name: "multiple segments",
                as_path: vec![(AsSequence, vec![100, 200]), (AsSequence, vec![300, 400])],
                as4_path: vec![(AsSequence, vec![400])],
                expected: vec![
                    (AsSequence, vec![100, 200]),
                    (AsSequence, vec![300]),
                    (AsSequence, vec![400]),
                ],
            },
            TestCase {
                name: "partial segment prepend",
                as_path: vec![(AsSequence, vec![100, 200, 300])],
                as4_path: vec![(AsSequence, vec![200, 300])],
                expected: vec![(AsSequence, vec![100]), (AsSequence, vec![200, 300])],
            },
            TestCase {
                name: "as_set counts as one",
                as_path: vec![(AsSequence, vec![100, 23456]), (AsSet, vec![23456])],
                as4_path: vec![(AsSequence, vec![200]), (AsSet, vec![300, 400])],
                expected: vec![
                    (AsSequence, vec![100]),
                    (AsSequence, vec![200]),
                    (AsSet, vec![300, 400]),
                ],
            },
            TestCase {
                name: "as_set prepended whole",
                as_path: vec![(AsSet, vec![100, 23456]), (AsSequence, vec![23456])],
                as4_path: vec![(AsSequence, vec![200])],
                expected: vec![(AsSet, vec![100, 23456]), (AsSequence, vec![200])],
            },
            TestCase {
                name: "as4_path with confed segments filtered",
                as_path: vec![(AsSequence, vec![100, 200])],
                as4_path: vec![(AsConfedSequence, vec![50]), (AsSequence, vec![200])],
                expected: vec![(AsSequence, vec![100]), (AsSequence, vec![200])],
            },
        ];

        for test in tests {
            let as_path = make_as_path(test.as_path);
            let as4_path = make_as_path(test.as4_path);
            let expected = make_as_path(test.expected);

            let result = merge_as_paths(&as_path, &as4_path);

            assert_eq!(
                result.segments.len(),
                expected.segments.len(),
                "{}: segment count mismatch",
                test.name
            );

            for (i, (result_seg, expected_seg)) in result
                .segments
                .iter()
                .zip(expected.segments.iter())
                .enumerate()
            {
                assert_eq!(
                    result_seg.segment_type, expected_seg.segment_type,
                    "{}: segment {} type mismatch",
                    test.name, i
                );
                assert_eq!(
                    result_seg.asn_list, expected_seg.asn_list,
                    "{}: segment {} ASN list mismatch",
                    test.name, i
                );
            }
        }
    }

    #[test]
    fn test_count_non_confed_asns() {
        let path = make_as_path(vec![
            (AsPathSegmentType::AsConfedSequence, vec![50, 60]),
            (AsPathSegmentType::AsSequence, vec![100, 200]),
            (AsPathSegmentType::AsConfedSet, vec![70]),
            (AsPathSegmentType::AsSequence, vec![300]),
            (AsPathSegmentType::AsSet, vec![400, 500]),
        ]);

        assert_eq!(count_non_confed_asns(&path), 4); // 100, 200, 300, {400, 500}
    }

    #[test]
    fn test_is_confed_segment() {
        assert!(is_confed_segment(AsPathSegmentType::AsConfedSequence));
        assert!(is_confed_segment(AsPathSegmentType::AsConfedSet));
        assert!(!is_confed_segment(AsPathSegmentType::AsSequence));
        assert!(!is_confed_segment(AsPathSegmentType::AsSet));
    }

    #[test]
    fn test_read_attr_aggregator() {
        let ip_addr = Ipv4Addr::new(10, 0, 0, 1);
        let cases: Vec<(&[u8], Option<Aggregator>)> = vec![
            (
                &[0xfd, 0xe9, 10, 0, 0, 1],
                Some(Aggregator {
                    asn: Asn::new(65001).unwrap(),
                    ip_addr,
                }),
            ),
            (
                &[0x00, 0x01, 0x00, 0x00, 10, 0, 0, 1],
                Some(Aggregator {
                    asn: Asn::new(65536).unwrap(),
                    ip_addr,
                }),
            ),
            (&[0xfd, 0xe9, 10, 0, 0], None),
            (&[0xfd, 0xe9, 10, 0, 0, 1, 0], None),
            (&[0x00, 0x01, 0x00, 0x00, 10, 0, 0, 1, 0], None),
        ];
        for (bytes, expected) in cases {
            assert_eq!(read_attr_aggregator(bytes), expected, "{bytes:?}");
        }
    }
}
