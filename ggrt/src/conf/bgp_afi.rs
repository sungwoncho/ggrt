// Copyright 2026 bgpgg Authors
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

//! Address families.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Error returned when an AFI or SAFI numeric value is unrecognized.
#[derive(Debug, Clone)]
pub struct AfiSafiError {
    pub kind: &'static str,
    pub value: u32,
}

impl fmt::Display for AfiSafiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown {}: {}", self.kind, self.value)
    }
}

impl std::error::Error for AfiSafiError {}

/// Address Family Identifier per IANA registry
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum Afi {
    Ipv4 = 1,
    Ipv6 = 2,
    LinkState = 16388,
}

impl Serialize for Afi {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(*self as u16)
    }
}

impl<'de> Deserialize<'de> for Afi {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u16::deserialize(deserializer)?;
        Afi::try_from(value).map_err(|_| serde::de::Error::custom(format!("unknown AFI: {value}")))
    }
}

impl fmt::Display for Afi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Afi::Ipv4 => write!(f, "IPv4"),
            Afi::Ipv6 => write!(f, "IPv6"),
            Afi::LinkState => write!(f, "LinkState"),
        }
    }
}

impl TryFrom<u16> for Afi {
    type Error = AfiSafiError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Afi::Ipv4),
            2 => Ok(Afi::Ipv6),
            16388 => Ok(Afi::LinkState),
            _ => Err(AfiSafiError {
                kind: "AFI",
                value: value as u32,
            }),
        }
    }
}

impl FromStr for Afi {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ipv4" => Ok(Afi::Ipv4),
            "ipv6" => Ok(Afi::Ipv6),
            "ls" => Ok(Afi::LinkState),
            _ => Err(format!("expected ipv4|ipv6|ls, got '{}'", s)),
        }
    }
}

impl Afi {
    /// Lowercase token as accepted by the config parser (inverse of FromStr).
    pub fn as_config_str(&self) -> &'static str {
        match self {
            Afi::Ipv4 => "ipv4",
            Afi::Ipv6 => "ipv6",
            Afi::LinkState => "ls",
        }
    }
}

/// Subsequent Address Family Identifier per IANA registry
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Safi {
    Unicast = 1,
    Multicast = 2,
    MplsLabel = 4,
    LinkState = 71,
    LinkStateVpn = 72,
}

impl Serialize for Safi {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*self as u8)
    }
}

impl<'de> Deserialize<'de> for Safi {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        Safi::try_from(value)
            .map_err(|_| serde::de::Error::custom(format!("unknown SAFI: {value}")))
    }
}

impl fmt::Display for Safi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Safi::Unicast => write!(f, "Unicast"),
            Safi::Multicast => write!(f, "Multicast"),
            Safi::MplsLabel => write!(f, "MPLS-labeled"),
            Safi::LinkState => write!(f, "LinkState"),
            Safi::LinkStateVpn => write!(f, "LinkState-VPN"),
        }
    }
}

impl FromStr for Safi {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "unicast" => Ok(Safi::Unicast),
            "multicast" => Ok(Safi::Multicast),
            "mpls-label" => Ok(Safi::MplsLabel),
            "link-state" => Ok(Safi::LinkState),
            "link-state-vpn" => Ok(Safi::LinkStateVpn),
            _ => Err(format!(
                "expected unicast|multicast|mpls-label|link-state|link-state-vpn, got '{}'",
                s
            )),
        }
    }
}

impl Safi {
    /// Lowercase token as accepted by the config parser (inverse of FromStr).
    pub fn as_config_str(&self) -> &'static str {
        match self {
            Safi::Unicast => "unicast",
            Safi::Multicast => "multicast",
            Safi::MplsLabel => "mpls-label",
            Safi::LinkState => "link-state",
            Safi::LinkStateVpn => "link-state-vpn",
        }
    }
}

impl TryFrom<u8> for Safi {
    type Error = AfiSafiError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Safi::Unicast),
            2 => Ok(Safi::Multicast),
            4 => Ok(Safi::MplsLabel),
            71 => Ok(Safi::LinkState),
            72 => Ok(Safi::LinkStateVpn),
            _ => Err(AfiSafiError {
                kind: "SAFI",
                value: value as u32,
            }),
        }
    }
}

/// Combined AFI/SAFI for capability tracking
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AfiSafi {
    pub afi: Afi,
    pub safi: Safi,
}

impl AfiSafi {
    pub fn new(afi: Afi, safi: Safi) -> Self {
        AfiSafi { afi, safi }
    }

    /// Try to construct from optional raw numeric AFI/SAFI values.
    /// Returns None if either is absent or unrecognized.
    pub fn from_raw(afi: Option<u32>, safi: Option<u32>) -> Option<Self> {
        let afi = Afi::try_from(afi? as u16).ok()?;
        let safi_val = safi.unwrap_or(1);
        let safi = Safi::try_from(safi_val as u8).ok()?;
        Some(AfiSafi { afi, safi })
    }
}

impl fmt::Display for AfiSafi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.afi, self.safi)
    }
}

/// Default AFI/SAFIs: IPv4 Unicast + IPv6 Unicast
pub fn default_afi_safis() -> Vec<AfiSafi> {
    vec![
        AfiSafi::new(Afi::Ipv4, Safi::Unicast),
        AfiSafi::new(Afi::Ipv6, Safi::Unicast),
    ]
}

/// Families ggrt has a RIB for. Others are rejected in config, so they are
/// never offered in OPEN.
pub fn is_supported_family(afi: Afi, safi: Safi) -> bool {
    matches!(
        (afi, safi),
        (Afi::Ipv4 | Afi::Ipv6, Safi::Unicast)
            | (Afi::LinkState, Safi::LinkState | Safi::LinkStateVpn)
    )
}

/// An error naming the family if it isn't supported.
pub(super) fn check_supported_family(afi: Afi, safi: Safi) -> Result<(), String> {
    if is_supported_family(afi, safi) {
        return Ok(());
    }
    Err(format!(
        "unsupported family: {} {}",
        afi.as_config_str(),
        safi.as_config_str()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_afi_try_from() {
        assert_eq!(Afi::try_from(1).unwrap(), Afi::Ipv4);
        assert_eq!(Afi::try_from(2).unwrap(), Afi::Ipv6);
        assert_eq!(Afi::try_from(16388).unwrap(), Afi::LinkState);
        assert!(Afi::try_from(99).is_err());
    }

    #[test]
    fn test_safi_try_from() {
        assert_eq!(Safi::try_from(1).unwrap(), Safi::Unicast);
        assert_eq!(Safi::try_from(2).unwrap(), Safi::Multicast);
        assert_eq!(Safi::try_from(4).unwrap(), Safi::MplsLabel);
        assert_eq!(Safi::try_from(71).unwrap(), Safi::LinkState);
        assert_eq!(Safi::try_from(72).unwrap(), Safi::LinkStateVpn);
        assert!(Safi::try_from(99).is_err());
    }

    #[test]
    fn test_afi_safi_from_raw() {
        let result = AfiSafi::from_raw(Some(1), Some(1));
        assert_eq!(result, Some(AfiSafi::new(Afi::Ipv4, Safi::Unicast)));

        let result = AfiSafi::from_raw(Some(2), None);
        assert_eq!(result, Some(AfiSafi::new(Afi::Ipv6, Safi::Unicast)));

        assert!(AfiSafi::from_raw(None, Some(1)).is_none());
        assert!(AfiSafi::from_raw(Some(99), Some(1)).is_none());
    }

    #[test]
    fn test_afi_safi_display() {
        let afi_safi = AfiSafi::new(Afi::Ipv4, Safi::Unicast);
        assert_eq!(format!("{}", afi_safi), "IPv4/Unicast");
    }

    #[test]
    fn test_default_afi_safis() {
        let defaults = default_afi_safis();
        assert_eq!(defaults.len(), 2);
        assert_eq!(defaults[0], AfiSafi::new(Afi::Ipv4, Safi::Unicast));
        assert_eq!(defaults[1], AfiSafi::new(Afi::Ipv6, Safi::Unicast));
    }

    #[test]
    fn test_afi_safi_serde_roundtrip() {
        let cases = vec![
            AfiSafi::new(Afi::Ipv4, Safi::Unicast),
            AfiSafi::new(Afi::Ipv6, Safi::Unicast),
            AfiSafi::new(Afi::LinkState, Safi::LinkState),
        ];
        for afi_safi in cases {
            let json = serde_json::to_string(&afi_safi).unwrap();
            let parsed: AfiSafi = serde_json::from_str(&json).unwrap();
            assert_eq!(afi_safi, parsed);
        }
    }
}
