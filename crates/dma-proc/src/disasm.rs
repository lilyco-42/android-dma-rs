//! Pure-Rust AArch64 disassembler backed by `yaxpeax-arm` (`no_std`-friendly, zero C deps).

use serde::{Deserialize, Serialize};
use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::InstDecoder;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisasmInsn {
    pub addr: u64,
    pub addr_hex: String,
    pub bytes_hex: String,
    pub text: String,
}

/// Disassemble raw AArch64 instructions starting at `base_va` (4-byte fixed width).
pub fn disassemble_aarch64(base_va: u64, bytes: &[u8], max_insns: usize) -> Vec<DisasmInsn> {
    let decoder = InstDecoder::default();
    let limit = max_insns.min(bytes.len() / 4);
    let mut out = Vec::with_capacity(limit);

    for i in 0..limit {
        let off = i * 4;
        let slice = &bytes[off..off + 4];
        let addr = base_va.wrapping_add(off as u64);
        let mut reader = U8Reader::new(slice);
        let text = match decoder.decode(&mut reader) {
            Ok(insn) => insn.to_string(),
            Err(_) => format!(
                ".word {:#010x}",
                u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
            ),
        };
        out.push(DisasmInsn {
            addr,
            addr_hex: format!("{addr:#x}"),
            bytes_hex: hex::encode(slice),
            text,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disassembles_aarch64_nop_br_ret() {
        // nop (D503201F), br x16 (D61F0200), ret (D65F03C0)
        let mut code = Vec::new();
        code.extend_from_slice(&0xD503_201Fu32.to_le_bytes());
        code.extend_from_slice(&0xD61F_0200u32.to_le_bytes());
        code.extend_from_slice(&0xD65F_03C0u32.to_le_bytes());

        let insns = disassemble_aarch64(0x7000_0000, &code, 8);
        assert_eq!(insns.len(), 3);
        assert!(insns[0].text.to_lowercase().contains("nop"));
        assert!(insns[1].text.to_lowercase().contains("br"));
        assert!(insns[2].text.to_lowercase().contains("ret"));
    }
}
