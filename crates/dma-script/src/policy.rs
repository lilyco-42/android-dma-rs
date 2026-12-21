//! T0-T3 security tiers, Linux capability inspection (`caps` + `nix`), and target protection rules.

use crate::ScriptError;
use caps::{CapSet, Capability};
use nix::unistd::Uid;
use serde::{Deserialize, Serialize};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTier {
    /// T0: Read-only discovery (list heaps, parse maps, ELF layout, read memory).
    #[serde(alias = "t0", alias = "read_only")]
    T0,
    /// T1: Active probe / memory scanning / pointer scanning.
    #[serde(alias = "t1", alias = "confirm")]
    T1,
    /// T2: Process memory write / mutation.
    #[serde(alias = "t2", alias = "token")]
    T2,
    /// T3: Dynamic `.so` injection, ptrace control, syscall/time hooks.
    #[serde(alias = "t3", alias = "never_auto")]
    T3,
}

impl FromStr for SecurityTier {
    type Err = ScriptError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "t0" | "readonly" | "read_only" => Ok(Self::T0),
            "t1" | "confirm" => Ok(Self::T1),
            "t2" | "token" => Ok(Self::T2),
            "t3" | "never_auto" | "manual" => Ok(Self::T3),
            other => Err(ScriptError::Validation(format!(
                "unknown security tier `{other}` (expected T0|T1|T2|T3)"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityReport {
    pub pid: u32,
    pub uid: u32,
    pub is_root: bool,
    pub effective_caps: Vec<String>,
    pub cap_sys_ptrace: bool,
    pub cap_sys_admin: bool,
}

/// Inspect current process UID (`nix`) and effective Linux capabilities (`caps`).
pub fn inspect_capabilities() -> Result<CapabilityReport, ScriptError> {
    let uid = Uid::effective();
    let eff_set = caps::read(None, CapSet::Effective)
        .map_err(|e| ScriptError::Validation(format!("failed to read Linux capabilities: {e}")))?;
    let mut effective_caps: Vec<String> = eff_set.iter().map(|c| c.to_string()).collect();
    effective_caps.sort();

    let cap_sys_ptrace = eff_set.contains(&Capability::CAP_SYS_PTRACE);
    let cap_sys_admin = eff_set.contains(&Capability::CAP_SYS_ADMIN);

    Ok(CapabilityReport {
        pid: std::process::id(),
        uid: uid.as_raw(),
        is_root: uid.is_root(),
        effective_caps,
        cap_sys_ptrace,
        cap_sys_admin,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityPolicy {
    pub max_allowed_tier: SecurityTier,
    pub deny_init_pid: bool,
    pub max_write_bytes: usize,
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self {
            // Automated / default execution permits only T0 read-only actions.
            max_allowed_tier: SecurityTier::T0,
            deny_init_pid: true,
            max_write_bytes: 4096,
        }
    }
}

impl SecurityPolicy {
    pub fn with_max_tier(tier: SecurityTier) -> Self {
        Self {
            max_allowed_tier: tier,
            ..Self::default()
        }
    }

    pub fn check_tier(&self, action: &str, required: SecurityTier) -> Result<(), ScriptError> {
        if required > self.max_allowed_tier {
            return Err(ScriptError::PolicyDenied {
                action: action.to_string(),
                required,
                allowed: self.max_allowed_tier,
            });
        }
        Ok(())
    }

    pub fn check_pid(&self, pid: u32) -> Result<(), ScriptError> {
        if pid == 0 || (self.deny_init_pid && pid == 1) {
            return Err(ScriptError::ProtectedTarget(format!(
                "refusing to target system pid {pid}"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_allows_t0_and_denies_t1_and_init() {
        let policy = SecurityPolicy::default();
        assert!(policy.check_tier("maps", SecurityTier::T0).is_ok());
        assert!(matches!(
            policy.check_tier("scan_exact", SecurityTier::T1),
            Err(ScriptError::PolicyDenied { .. })
        ));
        assert!(matches!(
            policy.check_pid(1),
            Err(ScriptError::ProtectedTarget(_))
        ));
    }

    #[test]
    fn inspects_self_capabilities() {
        let cap = inspect_capabilities().unwrap();
        assert_eq!(cap.pid, std::process::id());
        assert_eq!(cap.is_root, cap.uid == 0);
    }
}
