//! Lilyco Router adapter: one typed schema for CLI, MCP, TUI and Web frontends.

use crate::{list_heaps, probe_owned_buffer, HeapInfo, ProbeReport, DEFAULT_HEAP_ROOT};
use lilyco::prelude::{AppError, Router, SafetyTier};
use schemars::JsonSchema;
use serde::Deserialize;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListRequest {
    /// DMA-HEAP device directory. Defaults to /dev/dma_heap.
    pub root: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ProbeRequest {
    /// Exact heap device, for example /dev/dma_heap/system.
    pub heap: String,
    /// Owned test-buffer size in bytes (1..=67108864).
    #[schemars(range(min = 1, max = 67108864))]
    pub bytes: usize,
    /// Byte pattern written and verified. Defaults to 165.
    pub pattern: Option<u8>,
}

fn list(req: ListRequest) -> Result<Vec<HeapInfo>, AppError> {
    list_heaps(req.root.as_deref().unwrap_or(DEFAULT_HEAP_ROOT))
        .map_err(|e| AppError::Runtime(e.to_string()))
}

fn probe(req: ProbeRequest) -> Result<ProbeReport, AppError> {
    probe_owned_buffer(&req.heap, req.bytes, req.pattern.unwrap_or(165))
        .map_err(|e| AppError::Runtime(e.to_string()))
}

pub fn router() -> Router {
    Router::named("android-dma")
        .command("list", "枚举 Android/Linux DMA-BUF heaps", list)
        .command("probe", "分配自有 DMA-BUF 并执行 CPU SYNC 写读回环", probe)
        .safety("list", SafetyTier::ReadOnly)
        .safety("probe", SafetyTier::Confirm)
        .default_command("list")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schemas_and_safety_are_registered() {
        let registry = router().try_into_registry().unwrap();
        assert_eq!(
            registry.get("list").unwrap().schema.safety,
            SafetyTier::ReadOnly
        );
        assert_eq!(
            registry.get("probe").unwrap().schema.safety,
            SafetyTier::Confirm
        );
        let probe = registry.get("probe").unwrap();
        assert!(probe
            .schema
            .args
            .iter()
            .any(|a| a.name == "heap" && a.required));
        assert!(probe
            .schema
            .args
            .iter()
            .any(|a| a.name == "bytes" && a.required));
    }
}
