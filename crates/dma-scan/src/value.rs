//! Value types, little-endian encoding/decoding, and masked AOB byte patterns.

use crate::ScanError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
}

impl ValueType {
    pub fn size(self) -> usize {
        match self {
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 | Self::F32 => 4,
            Self::I64 | Self::U64 | Self::F64 => 8,
        }
    }

    pub fn default_align(self) -> usize {
        self.size()
    }

    pub fn decode_f64(self, bytes: &[u8]) -> Option<f64> {
        if bytes.len() < self.size() {
            return None;
        }
        let val = match self {
            Self::I8 => f64::from(bytes[0] as i8),
            Self::U8 => f64::from(bytes[0]),
            Self::I16 => f64::from(i16::from_le_bytes(bytes[..2].try_into().ok()?)),
            Self::U16 => f64::from(u16::from_le_bytes(bytes[..2].try_into().ok()?)),
            Self::I32 => f64::from(i32::from_le_bytes(bytes[..4].try_into().ok()?)),
            Self::U32 => f64::from(u32::from_le_bytes(bytes[..4].try_into().ok()?)),
            Self::I64 => i64::from_le_bytes(bytes[..8].try_into().ok()?) as f64,
            Self::U64 => u64::from_le_bytes(bytes[..8].try_into().ok()?) as f64,
            Self::F32 => {
                let f = f32::from_le_bytes(bytes[..4].try_into().ok()?);
                if !f.is_finite() {
                    return None;
                }
                f64::from(f)
            }
            Self::F64 => {
                let f = f64::from_le_bytes(bytes[..8].try_into().ok()?);
                if !f.is_finite() {
                    return None;
                }
                f
            }
        };
        Some(val)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum TypedValue {
    I8(i8),
    U8(u8),
    I16(i16),
    U16(u16),
    I32(i32),
    U32(u32),
    I64(i64),
    U64(u64),
    F32(f32),
    F64(f64),
    Bytes(Vec<u8>),
}

impl TypedValue {
    pub fn to_le_bytes(&self) -> Vec<u8> {
        match self {
            Self::I8(v) => vec![*v as u8],
            Self::U8(v) => vec![*v],
            Self::I16(v) => v.to_le_bytes().to_vec(),
            Self::U16(v) => v.to_le_bytes().to_vec(),
            Self::I32(v) => v.to_le_bytes().to_vec(),
            Self::U32(v) => v.to_le_bytes().to_vec(),
            Self::I64(v) => v.to_le_bytes().to_vec(),
            Self::U64(v) => v.to_le_bytes().to_vec(),
            Self::F32(v) => v.to_le_bytes().to_vec(),
            Self::F64(v) => v.to_le_bytes().to_vec(),
            Self::Bytes(b) => b.clone(),
        }
    }

    pub fn default_align(&self) -> usize {
        match self {
            Self::I8(_) | Self::U8(_) | Self::Bytes(_) => 1,
            Self::I16(_) | Self::U16(_) => 2,
            Self::I32(_) | Self::U32(_) | Self::F32(_) => 4,
            Self::I64(_) | Self::U64(_) | Self::F64(_) => 8,
        }
    }
}

/// Array-of-bytes pattern supporting `??` wildcards, e.g. `"48 8B ?? 10 00"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BytePattern {
    pub bytes: Vec<Option<u8>>,
}

impl BytePattern {
    pub fn parse(spec: &str) -> Result<Self, ScanError> {
        let mut bytes = Vec::new();
        for tok in spec.split_ascii_whitespace() {
            if tok == "??" || tok == "?" {
                bytes.push(None);
            } else {
                // Accept both `A0` and Linux-tool style `A0h` / `a0h`.
                let hex = tok
                    .strip_suffix('h')
                    .or_else(|| tok.strip_suffix('H'))
                    .unwrap_or(tok);
                if hex.len() == 1 || hex.len() == 2 {
                    let b = u8::from_str_radix(hex, 16).map_err(|_| {
                        ScanError::InvalidPattern(format!("invalid hex byte token: {tok}"))
                    })?;
                    bytes.push(Some(b));
                } else {
                    return Err(ScanError::InvalidPattern(format!(
                        "expected 2-char hex byte or '??', got: {tok}"
                    )));
                }
            }
        }
        if bytes.is_empty() {
            return Err(ScanError::InvalidPattern("pattern cannot be empty".into()));
        }
        Ok(Self { bytes })
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Returns exact bytes if there are no wildcards.
    pub fn as_exact(&self) -> Option<Vec<u8>> {
        self.bytes.iter().copied().collect()
    }

    pub fn matches_at(&self, haystack: &[u8]) -> bool {
        if haystack.len() < self.bytes.len() {
            return false;
        }
        self.bytes
            .iter()
            .zip(haystack.iter())
            .all(|(pat, &b)| pat.is_none_or(|p| p == b))
    }
}
