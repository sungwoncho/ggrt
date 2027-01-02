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

use super::msg::{Message, MessageType};
use super::msg_notification::{BgpError, OpenMessageError};
use super::utils::ParserError;
use crate::conf::bgp::{Asn, HoldTime};

// Re-export public types
pub use super::msg_open_types::OptionalParam;

use super::msg_open_types::{
    BgpCapabiltyCode, Capability, OptParamType, OptParamVal, BGP_VERSION,
    EXTENDED_LENGTH_PARAM_TYPE,
};
use super::msg_update_types::AS_TRANS;

/// Parse the Optional Parameters area of a BGP OPEN message (RFC 5492).
/// With `extended`, parameter lengths are two octets (RFC 9072).
fn read_optional_parameters(
    bytes: Vec<u8>,
    extended: bool,
) -> Result<Vec<OptionalParam>, ParserError> {
    let mut cursor = 0;
    let mut params: Vec<OptionalParam> = Vec::new();

    while cursor < bytes.len() {
        let len_octets = if extended { 2 } else { 1 };
        if cursor + 1 + len_octets > bytes.len() {
            return Err(open_msg_error());
        }
        let param_type_val = bytes[cursor];
        let param_len = if extended {
            u16::from_be_bytes([bytes[cursor + 1], bytes[cursor + 2]]) as usize
        } else {
            bytes[cursor + 1] as usize
        };
        cursor += 1 + len_octets;

        if cursor + param_len > bytes.len() {
            return Err(open_msg_error());
        }

        let param_type = OptParamType::from(param_type_val);
        let param_value: OptParamVal = match param_type {
            OptParamType::Capabilities => {
                let caps = parse_capability_tlvs(&bytes[cursor..cursor + param_len])?;
                OptParamVal::Capabilities(caps)
            }
            // RFC 4271 Section 6.2: an unrecognized Optional Parameter is an
            // Unsupported Optional Parameter error.
            OptParamType::Unknown(_) => {
                return Err(ParserError::BgpError {
                    error: BgpError::OpenMessageError(
                        OpenMessageError::UnsupportedOptionalParameter,
                    ),
                    data: Vec::new(),
                });
            }
        };
        cursor += param_len;

        params.push(OptionalParam {
            param_type,
            param_len: param_len as u16,
            param_value,
        });
    }

    Ok(params)
}

/// Parse capability TLVs inside a single Capabilities Optional Parameter.
fn parse_capability_tlvs(bytes: &[u8]) -> Result<Vec<Capability>, ParserError> {
    let mut caps = Vec::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        if cursor + 2 > bytes.len() {
            return Err(open_msg_error());
        }
        let code = bytes[cursor];
        let len = bytes[cursor + 1] as usize;
        cursor += 2;

        if cursor + len > bytes.len() {
            return Err(open_msg_error());
        }
        let val = bytes[cursor..cursor + len].to_vec();
        cursor += len;

        caps.push(Capability {
            code: BgpCapabiltyCode::from(code),
            len: len as u8,
            val,
        });
    }
    Ok(caps)
}

fn open_msg_error() -> ParserError {
    ParserError::BgpError {
        error: BgpError::OpenMessageError(OpenMessageError::Unknown(0)),
        data: Vec::new(),
    }
}

/// Validate BGP version (RFC 4271 Section 6.2)
fn validate_version(version: u8) -> Result<(), ParserError> {
    if version != BGP_VERSION {
        // RFC 4271: Data field is a 2-octet unsigned integer indicating the largest
        // locally-supported version number (which is 4)
        return Err(ParserError::BgpError {
            error: BgpError::OpenMessageError(OpenMessageError::UnsupportedVersionNumber),
            data: (BGP_VERSION as u16).to_be_bytes().to_vec(),
        });
    }
    Ok(())
}

/// Validate Hold Time (RFC 4271 Section 6.2)
/// MUST reject Hold Time values of one or two seconds
fn validate_hold_time(secs: u16) -> Result<HoldTime, ParserError> {
    // RFC 4271: No specific data field requirement for UnacceptableHoldTime
    HoldTime::new(secs).ok_or(ParserError::BgpError {
        error: BgpError::OpenMessageError(OpenMessageError::UnacceptedHoldTime),
        data: Vec::new(),
    })
}

/// Validate BGP Identifier (RFC 6286 Section 2.1)
fn validate_bgp_identifier(bgp_identifier: u32) -> Result<(), ParserError> {
    if bgp_identifier == 0 {
        return Err(ParserError::BgpError {
            error: BgpError::OpenMessageError(OpenMessageError::BadBgpIdentifier),
            data: Vec::new(),
        });
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct OpenMessage {
    pub version: u8,
    pub asn: Asn,
    pub hold_time: HoldTime,
    pub bgp_identifier: u32,
    pub optional_params: Vec<OptionalParam>,
}

impl OpenMessage {
    /// Creates a new OpenMessage with the specified parameters
    ///
    /// # Arguments
    /// * `asn` - Autonomous System Number
    /// * `hold_time` - Hold time in seconds
    /// * `bgp_identifier` - BGP identifier (usually an IPv4 address as u32)
    ///
    /// # Returns
    /// A new OpenMessage with version 4 and no optional parameters
    pub fn new(asn: Asn, hold_time: HoldTime, bgp_identifier: u32) -> Self {
        OpenMessage {
            version: BGP_VERSION,
            asn,
            hold_time,
            bgp_identifier,
            optional_params: vec![],
        }
    }

    /// Creates a new OpenMessage with Four-Octet ASN capability (RFC 6793)
    ///
    /// # Arguments
    /// * `asn` - Autonomous System Number
    /// * `hold_time` - Hold time in seconds
    /// * `bgp_identifier` - BGP identifier (usually an IPv4 address as u32)
    ///
    /// # Returns
    /// A new OpenMessage with version 4 and Four-Octet ASN capability
    pub fn with_four_octet_asn_capability(
        asn: Asn,
        hold_time: HoldTime,
        bgp_identifier: u32,
    ) -> Self {
        let optional_params = vec![OptionalParam::from_capabilities(vec![
            Capability::new_four_octet_asn(asn),
        ])];

        OpenMessage {
            version: BGP_VERSION,
            asn,
            hold_time,
            bgp_identifier,
            optional_params,
        }
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ParserError> {
        if bytes.len() < 10 {
            // Malformed OPEN message - use Unspecific subcode (0)
            return Err(ParserError::BgpError {
                error: BgpError::OpenMessageError(OpenMessageError::Unknown(0)),
                data: Vec::new(),
            });
        }

        let version = bytes[0];
        let asn_2byte = u16::from_be_bytes([bytes[1], bytes[2]]);
        let hold_time_secs = u16::from_be_bytes([bytes[3], bytes[4]]);
        let bgp_identifier = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);

        // RFC 9072 Section 2: the first parameter type marks the extended format,
        // whatever the non-zero length before it.
        let extended = bytes[9] != 0 && bytes.get(10) == Some(&EXTENDED_LENGTH_PARAM_TYPE);
        let (optional_params_len, params_start) = if extended {
            if bytes.len() < 13 {
                return Err(open_msg_error());
            }
            (u16::from_be_bytes([bytes[11], bytes[12]]), 13)
        } else {
            (bytes[9] as u16, 10)
        };
        if optional_params_len as usize != bytes.len() - params_start {
            // Malformed optional parameters - use Unspecific subcode (0)
            return Err(open_msg_error());
        }

        // RFC 4271 Section 6.2: Validate OPEN message fields
        validate_version(version)?;
        let hold_time = validate_hold_time(hold_time_secs)?;
        validate_bgp_identifier(bgp_identifier)?;

        let optional_params = match optional_params_len {
            0 => vec![],
            _ => read_optional_parameters(bytes[params_start..].to_vec(), extended)?,
        };

        let bad_peer_as = |data| ParserError::BgpError {
            error: BgpError::OpenMessageError(OpenMessageError::BadPeerAs),
            data,
        };
        // RFC 7607 Section 2: AS 0 in either place
        if OptionalParam::has_zero_four_octet_asn(&optional_params) {
            return Err(bad_peer_as(Vec::new()));
        }
        // RFC 6793: AS_TRANS stands for the ASN in capability 65
        let asn = if asn_2byte == AS_TRANS {
            OptionalParam::find_four_octet_asn(&optional_params)
                .ok_or_else(|| bad_peer_as(AS_TRANS.to_be_bytes().to_vec()))?
        } else {
            Asn::new(asn_2byte.into()).ok_or_else(|| bad_peer_as(Vec::new()))?
        };

        Ok(OpenMessage {
            version,
            asn,
            hold_time,
            bgp_identifier,
            optional_params,
        })
    }
}

impl Message for OpenMessage {
    fn kind(&self) -> MessageType {
        MessageType::Open
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        // Version
        bytes.push(self.version);

        // RFC 6793: ASN field (2 bytes)
        // If ASN > 65535, write AS_TRANS (23456)
        bytes.extend_from_slice(&self.asn.to_2byte().to_be_bytes());

        // Hold time
        bytes.extend_from_slice(&self.hold_time.get().to_be_bytes());

        // BGP identifier
        bytes.extend_from_slice(&self.bgp_identifier.to_be_bytes());

        // Optional parameters length
        let standard_len: usize = self
            .optional_params
            .iter()
            .map(|param| 2 + param.param_len as usize)
            .sum();
        // Above 255 octets, RFC 9072 Section 2 requires the extended format.
        let extended = standard_len > u8::MAX as usize;
        if extended {
            let extended_len = standard_len + self.optional_params.len();
            bytes.extend_from_slice(&[u8::MAX, EXTENDED_LENGTH_PARAM_TYPE]);
            bytes.extend_from_slice(&(extended_len as u16).to_be_bytes());
        } else {
            bytes.push(standard_len as u8);
        }

        // Optional parameters (if any)
        for param in &self.optional_params {
            bytes.extend_from_slice(&param.to_bytes(extended));
        }

        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::wire::msg_open_types::{
        BgpCapabiltyCode, Capability, OptParamType, OptParamVal,
    };

    // RFC2858
    const CAPABILITY_MP_EXTENSION_PARAM: &[u8] = &[
        0x02, // OptionalParam type
        0x06, // OptionalParam length
        0x01, // Capability code
        0x04, // Capability length
        // Capability value
        0x00, 0x01, // AFI
        0x00, // Reserved
        0x01, // SAFI
    ];
    const CAPABILITY_UNASSIGNED_PARAM: &[u8] = &[
        0x02, // OptionalParam type
        0x07, // OptionalParam length (cap header 2 + cap value 5)
        10,   // Capability code (Unassigned)
        0x05, // Capability length
        0x01, 0x02, 0x03, 0x04, 0x05, // Capability value
    ];
    const UNKNOWN_TYPE_PARAM: &[u8] = &[
        200,  // OptionalParam type (Unassigned)
        0x07, // OptionalParam length
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, // Capability value
    ];

    #[test]
    fn test_from_bytes() {
        let message: &[u8] = &[
            0x04, // Version
            0x04, 0xd2, // ASN
            0x00, 0x0a, // Hold time
            0x0a, 0x0a, 0x0a, 0x0a, // BGP identififer
            0x00, // Optional parameters length
        ];

        let open_message = OpenMessage::from_bytes(message.to_vec()).unwrap();
        assert_eq!(open_message.version, BGP_VERSION);
        assert_eq!(open_message.asn, Asn::new(1234).unwrap());
        assert_eq!(open_message.hold_time.get(), 10);
        assert_eq!(open_message.bgp_identifier, 168430090);
        assert_eq!(open_message.optional_params, vec![]);
    }

    #[test]
    fn test_from_bytes_with_optional_param() {
        let message: Vec<u8> = [
            &[
                0x04, // Version
                0x04, 0xd2, // ASN
                0x00, 0x0a, // Hold time
                0x0a, 0x0a, 0x0a, 0x0a, // BGP identififer
                0x08, // Optional parameters length
            ],
            CAPABILITY_MP_EXTENSION_PARAM,
        ]
        .concat();

        let open_message = OpenMessage::from_bytes(message.to_vec()).unwrap();
        assert_eq!(open_message.version, BGP_VERSION);
        assert_eq!(open_message.asn, Asn::new(1234).unwrap());
        assert_eq!(open_message.hold_time.get(), 10);
        assert_eq!(open_message.bgp_identifier, 168430090);
        assert_eq!(
            open_message.optional_params,
            vec![OptionalParam {
                param_type: OptParamType::Capabilities,
                param_len: 6,
                param_value: OptParamVal::Capabilities(vec![Capability {
                    code: BgpCapabiltyCode::Multiprotocol,
                    len: 4,
                    val: vec![0x00, 0x01, 0x00, 0x01],
                }]),
            }]
        );
    }

    #[test]
    fn test_from_bytes_with_unknown_optional_param() {
        let message: Vec<u8> = [
            &[
                0x04, // Version
                0x04, 0xd2, // ASN
                0x00, 0x0a, // Hold time
                0x0a, 0x0a, 0x0a, 0x0a, // BGP identififer
                9,    // Optional parameters length
            ],
            UNKNOWN_TYPE_PARAM,
        ]
        .concat();

        assert!(matches!(
            OpenMessage::from_bytes(message),
            Err(ParserError::BgpError {
                error: BgpError::OpenMessageError(OpenMessageError::UnsupportedOptionalParameter),
                ..
            })
        ));
    }

    #[test]
    fn test_from_bytes_with_optional_params() {
        let message: Vec<u8> = [
            &[
                0x04, // Version
                0x27, 0x0f, // ASN
                0x00, 0x10, // Hold time
                0x0a, 0x0a, 0x0a, 0x0a, // BGP identififer
                17,   // Optional parameters length (8 + 9)
            ],
            CAPABILITY_MP_EXTENSION_PARAM,
            CAPABILITY_UNASSIGNED_PARAM,
        ]
        .concat();

        let open_message = OpenMessage::from_bytes(message.to_vec()).unwrap();
        assert_eq!(open_message.version, BGP_VERSION);
        assert_eq!(open_message.asn, Asn::new(9999).unwrap());
        assert_eq!(open_message.hold_time.get(), 16);
        assert_eq!(open_message.bgp_identifier, 168430090);
        assert_eq!(
            open_message.optional_params,
            vec![
                OptionalParam {
                    param_type: OptParamType::Capabilities,
                    param_len: 6,
                    param_value: OptParamVal::Capabilities(vec![Capability {
                        code: BgpCapabiltyCode::Multiprotocol,
                        len: 4,
                        val: vec![0x00, 0x01, 0x00, 0x01],
                    }]),
                },
                OptionalParam {
                    param_type: OptParamType::Capabilities,
                    param_len: 7,
                    param_value: OptParamVal::Capabilities(vec![Capability {
                        code: BgpCapabiltyCode::Unknown,
                        len: 5,
                        val: vec![0x01, 0x02, 0x03, 0x04, 0x05],
                    }]),
                },
            ]
        );
    }

    #[test]
    fn test_from_bytes_invalid_length() {
        let message: &[u8] = &[
            0x04, 0x04, 0xd2, // ASN
            0x00, 0x0a, // Hold time
        ];

        match OpenMessage::from_bytes(message.to_vec()) {
            Err(ParserError::BgpError { error, data }) => {
                assert_eq!(
                    error,
                    BgpError::OpenMessageError(OpenMessageError::Unknown(0))
                );
                assert_eq!(data, Vec::<u8>::new());
            }
            _ => panic!("Expected OPEN message error"),
        }
    }

    #[test]
    fn test_from_bytes_invalid_optional_params_length() {
        let test_cases: Vec<Vec<u8>> = vec![
            vec![
                0x04, // Version
                0x04, 0xd2, // ASN
                0x00, 0x0a, // Hold time
                0x0a, 0x0a, 0x0a, 0x0a, // BGP identififer
                0x08, // Optional parameters length
            ],
            vec![
                0x04, // Version
                0x04, 0xd2, // ASN
                0x00, 0x0a, // Hold time
                0x0a, 0x0a, 0x0a, 0x0a, // BGP identififer
                0x02, // Optional parameters length
                // Optional parameter
                100, 0x02, 0x01, 0x02,
            ],
            vec![
                0x04, // Version
                0x04, 0xd2, // ASN
                0x00, 0x0a, // Hold time
                0x0a, 0x0a, 0x0a, 0x0a, // BGP identififer
                0x06, // Optional parameters length
                // Optional parameter
                100, 0x02, 0x01, 0x02,
            ],
            vec![
                0x04, // Version
                0x04, 0xd2, // ASN
                0x00, 0x0a, // Hold time
                0x0a, 0x0a, 0x0a, 0x0a, // BGP identififer
                6, 255, // Extended format
                0x00, 0x04, // Optional parameters length, one more than follows
                100, 0x00, 0x00, // Optional parameter
            ],
            vec![
                0x04, // Version
                0x04, 0xd2, // ASN
                0x00, 0x0a, // Hold time
                0x0a, 0x0a, 0x0a, 0x0a, // BGP identififer
                2, 255,  // Extended format
                0x00, // Truncated optional parameters length
            ],
        ];

        for test_case in test_cases.iter() {
            match OpenMessage::from_bytes(test_case.to_vec()) {
                Err(ParserError::BgpError { error, data }) => {
                    assert_eq!(
                        error,
                        BgpError::OpenMessageError(OpenMessageError::Unknown(0))
                    );
                    assert_eq!(data, Vec::<u8>::new());
                }
                _ => panic!("Expected OPEN message error"),
            }
        }
    }

    #[test]
    fn test_read_optional_parameters_single() {
        let data: Vec<u8> = CAPABILITY_MP_EXTENSION_PARAM.to_vec();

        let result = read_optional_parameters(data, false).unwrap();
        let expected = vec![OptionalParam {
            param_type: OptParamType::Capabilities,
            param_len: 6,
            param_value: OptParamVal::Capabilities(vec![Capability {
                code: BgpCapabiltyCode::Multiprotocol,
                len: 4,
                val: vec![0x00, 0x01, 0x00, 0x01],
            }]),
        }];

        assert_eq!(result, expected);
    }

    #[test]
    fn test_read_optional_parameters_multiple() {
        let data: Vec<u8> = [CAPABILITY_MP_EXTENSION_PARAM, CAPABILITY_UNASSIGNED_PARAM].concat();

        let result = read_optional_parameters(data, false).unwrap();
        let expected = vec![
            OptionalParam {
                param_type: OptParamType::Capabilities,
                param_len: 6,
                param_value: OptParamVal::Capabilities(vec![Capability {
                    code: BgpCapabiltyCode::Multiprotocol,
                    len: 4,
                    val: vec![0x00, 0x01, 0x00, 0x01],
                }]),
            },
            OptionalParam {
                param_type: OptParamType::Capabilities,
                param_len: 7,
                param_value: OptParamVal::Capabilities(vec![Capability {
                    code: BgpCapabiltyCode::Unknown,
                    len: 5,
                    val: vec![0x01, 0x02, 0x03, 0x04, 0x05],
                }]),
            },
        ];

        assert_eq!(result, expected);
    }

    /// RFC 5492: multiple capability TLVs packed in one Optional Parameter.
    #[test]
    fn test_read_optional_parameters_multiple_caps_in_one_param() {
        // One Capabilities Optional Parameter holding two TLVs:
        //   - Multiprotocol IPv4-Unicast (cap code 1, value len 4)
        //   - Four-Octet ASN 4242423914  (cap code 65, value len 4)
        // Inner cap1: 2 + 4 = 6 bytes; cap2: 2 + 4 = 6 bytes -> param_len = 12.
        let data: Vec<u8> = vec![
            0x02, // OptionalParam type = Capabilities
            12,   // OptionalParam length
            // Capability 1: Multiprotocol
            0x01, 0x04, 0x00, 0x01, 0x00, 0x01,
            // Capability 2: Four-Octet ASN = 4242423914 = 0xFCDE_406A
            0x41, 0x04, 0xfc, 0xde, 0x40, 0x6a,
        ];

        let result = read_optional_parameters(data, false).unwrap();
        assert_eq!(result.len(), 1, "expected exactly one Optional Parameter");
        let OptParamVal::Capabilities(caps) = &result[0].param_value;
        assert_eq!(caps.len(), 2, "expected both TLVs to be parsed");
        assert!(matches!(caps[0].code, BgpCapabiltyCode::Multiprotocol));
        assert!(matches!(caps[1].code, BgpCapabiltyCode::FourOctetAsn));

        assert_eq!(
            OptionalParam::find_four_octet_asn(&result).map(Asn::get),
            Some(4242423914)
        );
    }

    #[test]
    fn test_read_optional_parameters_truncated_cap() {
        // Capabilities param claims 6 bytes but holds a TLV whose inner length
        // (8) overruns the param.
        let data: Vec<u8> = vec![0x02, 6, 0x01, 0x08, 0x00, 0x01, 0x00, 0x01];
        assert!(read_optional_parameters(data, false).is_err());
    }

    #[test]
    fn test_extended_optional_params_roundtrip() {
        // RFC 9072: enough capabilities that the total exceeds 255 octets.
        let caps: Vec<Capability> = (0..100)
            .map(|i| Capability {
                code: BgpCapabiltyCode::from(128 + (i % 100) as u8),
                len: 1,
                val: vec![i as u8],
            })
            .collect();
        let params = vec![OptionalParam::from_capabilities(caps)];
        assert!(params[0].param_len > 255);
        let open_msg = OpenMessage {
            version: BGP_VERSION,
            asn: Asn::new(65001).unwrap(),
            hold_time: HoldTime::new(180).unwrap(),
            bgp_identifier: 0x01010101,
            optional_params: params.clone(),
        };

        let bytes = open_msg.to_bytes();
        assert_eq!(&bytes[9..11], &[255, 255]);
        assert_eq!(&bytes[11..13], &(3 + params[0].param_len).to_be_bytes());
        assert_eq!(&bytes[13..16], &[0x02, 0x01, 0x2c]);

        let parsed = OpenMessage::from_bytes(bytes).unwrap();
        assert_eq!(parsed.optional_params, params);
    }

    /// RFC 9072 Section 2: the length octet before type 255 is ignored.
    #[test]
    fn test_from_bytes_extended_optional_params() {
        let mp_ipv4_param: &[u8] = &[
            0x02, 0x00, 0x06, // Capabilities, 2-octet length
            0x01, 0x04, 0x00, 0x01, 0x00, 0x01, // MP IPv4 unicast
        ];
        let mp_ipv4 = OptionalParam::from_capabilities(vec![Capability {
            code: BgpCapabiltyCode::Multiprotocol,
            len: 4,
            val: vec![0x00, 0x01, 0x00, 0x01],
        }]);

        // (length octet, parameters, expected)
        let test_cases: Vec<(u8, &[u8], Vec<OptionalParam>)> = vec![
            (255, mp_ipv4_param, vec![mp_ipv4.clone()]),
            (1, mp_ipv4_param, vec![mp_ipv4.clone()]),
            (12, mp_ipv4_param, vec![mp_ipv4]),
            (255, &[], vec![]),
        ];

        for (len_octet, params, expected) in test_cases {
            let mut message = TEST_OPEN_MESSAGE_BODY[..9].to_vec();
            message.extend([len_octet, 255, 0x00, params.len() as u8]);
            message.extend(params);
            let parsed = OpenMessage::from_bytes(message).unwrap();
            assert_eq!(parsed.optional_params, expected, "length octet {len_octet}");
        }
    }

    const TEST_OPEN_MESSAGE_BODY: &[u8] = &[
        0x04, // Version
        0xfd, 0xe9, // ASN: 65001
        0x00, 0xb4, // Hold time: 180
        0x01, 0x01, 0x01, 0x01, // BGP ID: 0x01010101
        0x00, // Optional params len
    ];

    #[test]
    fn test_open_message_encode_decode() {
        // Create an OpenMessage using new()
        let open_msg = OpenMessage::new(Asn::new(65001).unwrap(), HoldTime::default(), 0x01010101);

        // Encode to bytes
        let bytes = open_msg.to_bytes();

        assert_eq!(bytes, TEST_OPEN_MESSAGE_BODY);

        // Decode: parse the bytes back
        let parsed = OpenMessage::from_bytes(bytes).unwrap();
        assert_eq!(parsed.version, BGP_VERSION);
        assert_eq!(parsed.asn, Asn::new(65001).unwrap());
        assert_eq!(parsed.hold_time, open_msg.hold_time);
        assert_eq!(parsed.bgp_identifier, 0x01010101);
        assert_eq!(parsed.optional_params, vec![]);
    }

    #[test]
    fn test_open_message_serialize() {
        // Create an OpenMessage using new()
        let open_msg = OpenMessage::new(Asn::new(65001).unwrap(), HoldTime::default(), 0x01010101);

        // Serialize to complete BGP message with header
        let message = open_msg.serialize();

        // Expected complete message: header + body
        let mut expected = Vec::new();
        // BGP header marker (16 bytes of 0xFF)
        expected.extend_from_slice(&[0xff; 16]);
        // Message length (19 byte header + body length)
        let total_length = 19u16 + TEST_OPEN_MESSAGE_BODY.len() as u16;
        expected.extend_from_slice(&total_length.to_be_bytes());
        // Message type (OPEN = 1)
        expected.push(0x01);
        // Message body
        expected.extend_from_slice(TEST_OPEN_MESSAGE_BODY);

        assert_eq!(message, expected);
        assert_eq!(message.len(), 19 + TEST_OPEN_MESSAGE_BODY.len());
    }

    #[test]
    fn test_from_bytes_unsupported_version() {
        let mut msg = TEST_OPEN_MESSAGE_BODY.to_vec();
        msg[0] = 0x03; // Version 3 (unsupported)

        match OpenMessage::from_bytes(msg) {
            Err(ParserError::BgpError { error, data }) => {
                assert_eq!(
                    error,
                    BgpError::OpenMessageError(OpenMessageError::UnsupportedVersionNumber)
                );
                assert_eq!(data, vec![0x00, 0x04]); // Largest supported version
            }
            _ => panic!("Expected UnsupportedVersionNumber error"),
        }
    }

    #[test]
    fn test_from_bytes_unacceptable_hold_time() {
        let test_cases = vec![1, 2];

        for hold_time in test_cases {
            let mut msg = TEST_OPEN_MESSAGE_BODY.to_vec();
            msg[3] = 0x00;
            msg[4] = hold_time;

            match OpenMessage::from_bytes(msg) {
                Err(ParserError::BgpError { error, data }) => {
                    assert_eq!(
                        error,
                        BgpError::OpenMessageError(OpenMessageError::UnacceptedHoldTime),
                        "Failed for hold_time={}",
                        hold_time
                    );
                    assert_eq!(data, Vec::<u8>::new(), "Failed for hold_time={}", hold_time);
                }
                _ => panic!(
                    "Expected UnacceptedHoldTime error for hold_time={}",
                    hold_time
                ),
            }
        }
    }

    #[test]
    fn test_from_bytes_bgp_identifier_validation() {
        // RFC 6286 2.1: any non-zero value is a legal identifier
        let test_cases = vec![
            ("zero", [0x00, 0x00, 0x00, 0x00], false),     // 0.0.0.0
            ("broadcast", [0xff, 0xff, 0xff, 0xff], true), // 255.255.255.255
            ("multicast", [0xe0, 0x00, 0x00, 0x01], true), // 224.0.0.1
            ("unicast", [0x01, 0x01, 0x01, 0x01], true),   // 1.1.1.1
        ];

        for (name, bgp_id, valid) in test_cases {
            let mut msg = TEST_OPEN_MESSAGE_BODY.to_vec();
            msg[5] = bgp_id[0];
            msg[6] = bgp_id[1];
            msg[7] = bgp_id[2];
            msg[8] = bgp_id[3];

            match OpenMessage::from_bytes(msg) {
                Ok(open) => {
                    assert!(valid, "Expected BadBgpIdentifier error for case: {}", name);
                    assert_eq!(
                        open.bgp_identifier,
                        u32::from_be_bytes(bgp_id),
                        "Failed for case: {}",
                        name
                    );
                }
                Err(ParserError::BgpError { error, data }) => {
                    assert!(!valid, "Expected valid identifier for case: {}", name);
                    assert_eq!(
                        error,
                        BgpError::OpenMessageError(OpenMessageError::BadBgpIdentifier),
                        "Failed for case: {}",
                        name
                    );
                    assert_eq!(data, Vec::<u8>::new(), "Failed for case: {}", name);
                }
                Err(other) => panic!("Unexpected error for case {}: {:?}", name, other),
            }
        }
    }
}
