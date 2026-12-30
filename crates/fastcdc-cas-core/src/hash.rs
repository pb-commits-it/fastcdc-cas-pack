//! Content-addressed BLAKE3 identifiers (`ChunkId`, `SnapshotId`) and strict hex validation.

use crate::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// Encode a 32-byte digest into a 64-character lowercase hex string.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strictly decode a fixed-length 64-character lowercase/uppercase hex string to `[u8; 32]`.
pub fn hex_to_bytes32(s: &str) -> Result<[u8; 32]> {
    if s.len() != 64 || !s.is_ascii() {
        return Err(Error::InvalidConfig(format!(
            "expected 64-char hex digest, got length {}",
            s.len()
        )));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = decode_nibble(bytes[i * 2])?;
        let lo = decode_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Validate a 16-character lowercase ASCII hex nonce (used for collision-free filenames).
pub fn validate_hex_nonce(s: &str) -> Result<()> {
    if s.len() != 16 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Error::Corruption(format!("invalid 16-hex nonce: {s:?}")));
    }
    Ok(())
}

#[inline]
fn decode_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::InvalidConfig(format!("invalid hex byte 0x{b:02x}"))),
    }
}

macro_rules! define_blake3_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 32]);

        impl $name {
            #[inline]
            pub fn from_bytes(data: &[u8]) -> Self {
                Self(*blake3::hash(data).as_bytes())
            }

            #[inline]
            pub const fn from_raw(raw: [u8; 32]) -> Self {
                Self(raw)
            }

            #[inline]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            #[inline]
            pub fn to_hex(&self) -> String {
                bytes_to_hex(&self.0)
            }

            pub fn from_hex(s: &str) -> Result<Self> {
                Ok(Self(hex_to_bytes32(s)?))
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_hex())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), &self.to_hex()[..16])
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_hex())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                let s = String::deserialize(deserializer)?;
                Self::from_hex(&s).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_blake3_id!(
    ChunkId,
    "32-byte BLAKE3 content address of a plaintext chunk."
);
define_blake3_id!(
    SnapshotId,
    "32-byte BLAKE3 content address of an immutable snapshot recipe."
);
