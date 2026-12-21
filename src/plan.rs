//! Declarative, bounded DMA diagnostics. Validate the entire plan before doing I/O on heaps.
use crate::{probe_owned_buffer, validate_heap, ProbeReport, MAX_PROBE_BYTES};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read},
    path::PathBuf,
    thread,
    time::Duration,
};

const MAX_CONFIG: u64 = 65536;
const MAX_RUNS: usize = 64;
const MAX_TOTAL: usize = 256 * 1024 * 1024;

#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    version: u8,
    repeat: u8,
    #[serde(default)]
    interval_ms: u64,
    probe: Vec<Probe>,
}
#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
struct Probe {
    heap: PathBuf,
    bytes: usize,
    pattern: u8,
}

impl Plan {
    pub fn load(path: &str) -> io::Result<Self> {
        let mut text = String::new();
        File::open(path)?
            .take(MAX_CONFIG + 1)
            .read_to_string(&mut text)?;
        if text.len() as u64 > MAX_CONFIG {
            return Err(io::Error::other("plan exceeds 64 KiB"));
        }
        let plan: Self =
            toml::from_str(&text).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        plan.validate()?;
        Ok(plan)
    }
    fn validate(&self) -> io::Result<()> {
        if self.version != 1
            || self.repeat == 0
            || self.probe.is_empty()
            || self.interval_ms > 1000
            || self.probe.len() > MAX_RUNS / usize::from(self.repeat)
        {
            return Err(io::Error::other(
                "require version 1, 1..64 total probes and interval_ms <= 1000",
            ));
        }
        let mut remaining = MAX_TOTAL / usize::from(self.repeat);
        for p in &self.probe {
            validate_heap(&p.heap).map_err(|e| io::Error::other(e.to_string()))?;
            if !(1..=MAX_PROBE_BYTES.min(remaining)).contains(&p.bytes) {
                return Err(io::Error::other(
                    "invalid size or cumulative allocation exceeds 256 MiB",
                ));
            }
            remaining -= p.bytes;
        }
        Ok(())
    }
    pub fn run(&self) -> io::Result<Vec<ProbeReport>> {
        self.validate()?;
        let mut results = Vec::new();
        for round in 0..self.repeat {
            if round > 0 {
                thread::sleep(Duration::from_millis(self.interval_ms));
            }
            for p in &self.probe {
                results.push(
                    probe_owned_buffer(&p.heap, p.bytes, p.pattern)
                        .map_err(|e| io::Error::other(e.to_string()))?,
                );
            }
        }
        Ok(results)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = include_str!("../examples/system.toml");
    #[test]
    fn limits_and_paths() {
        let mut p: Plan = toml::from_str(SAMPLE).unwrap();
        p.validate().unwrap();
        for name in [
            "/dev/dma_heap/qcom,Secure",
            "/dev/dma_heap/../system",
            "/dev/null",
        ] {
            p.probe[0].heap = name.into();
            assert!(p.validate().is_err());
        }
        p.probe[0].heap = "/dev/dma_heap/system".into();
        p.probe[0].bytes = MAX_PROBE_BYTES;
        p.repeat = 4;
        p.validate().unwrap();
        p.repeat = 5;
        assert!(p.validate().is_err());
    }
    #[test]
    fn no_extra_actions() {
        assert!(toml::from_str::<Plan>(&format!("{SAMPLE}\ncommand='extra'")).is_err());
    }
}
