//! Process discovery helpers mirroring the kernel driver's `target.find` / `GetPid(package)`.

use crate::ProcError;
use std::fs;

const CMDLINE_PROBE_BYTES: usize = 256;

/// Find the first process whose `/proc/<pid>/cmdline` first argument equals `package_name`.
/// Scans numeric `/proc` entries in ascending PID order for deterministic results.
pub fn find_pid_by_package(package_name: &str) -> Result<Option<u32>, ProcError> {
    if package_name.is_empty() {
        return Ok(None);
    }
    let mut pids: Vec<u32> = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if let Ok(pid) = name.parse::<u32>() {
            if pid > 0 {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    for pid in pids {
        let path = format!("/proc/{pid}/cmdline");
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        let probe = &bytes[..bytes.len().min(CMDLINE_PROBE_BYTES)];
        let end = probe.iter().position(|&b| b == 0).unwrap_or(probe.len());
        if &probe[..end] == package_name.as_bytes() {
            return Ok(Some(pid));
        }
    }
    Ok(None)
}

/// Return true when `/proc/<pid>` exists.
pub fn process_exists(pid: u32) -> bool {
    pid > 0 && std::path::Path::new(&format!("/proc/{pid}")).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_self_pid_by_cmdline_or_comm() {
        // On Linux the current test binary's cmdline first token is the executable path.
        let cmdline = fs::read(format!("/proc/{}/cmdline", std::process::id())).unwrap();
        let end = cmdline
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(cmdline.len());
        let exe = String::from_utf8_lossy(&cmdline[..end]).into_owned();
        let found = find_pid_by_package(&exe).unwrap();
        assert_eq!(found, Some(std::process::id()));
        assert!(process_exists(std::process::id()));
        assert!(!process_exists(0));
    }
}
