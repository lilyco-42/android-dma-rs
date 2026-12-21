use std::process::Command;
const SAMPLE: &str = include_str!("../examples/system.toml");
fn check(text: &str) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.toml");
    std::fs::write(&path, text).unwrap();
    Command::new(env!("CARGO_BIN_EXE_android-dma-rs"))
        .arg("check")
        .arg(path)
        .output()
        .unwrap()
}
#[test]
fn check_bounds_without_device() {
    for (field, limit) in [
        ("repeat = 2", 64),
        ("interval_ms = 50", 1000),
        ("pattern = 165", 255),
    ] {
        let name = field.split_whitespace().next().unwrap();
        let plan = |v| SAMPLE.replace(field, &format!("{name} = {v}"));
        assert!(check(&plan(limit)).status.success(), "{name}");
        assert!(!check(&plan(limit + 1)).status.success(), "{name}");
    }
}
#[test]
fn rejects_oversized_even_if_only_comments() {
    let text = format!("{SAMPLE}#{}", "x".repeat(65535 - SAMPLE.len()));
    assert!(check(&text).status.success());
    assert!(!check(&(text + "x")).status.success());
}
#[test]
fn validates_later_steps_before_execution() {
    let plan = format!("{SAMPLE}\n[[probe]]\nheap='/dev/dma_heap/protected'\nbytes=4\npattern=0\n");
    assert!(!check(&plan).status.success());
}
#[cfg(feature = "lilyco")]
#[test]
fn automation_denies_probe_before_device_access() {
    let output = Command::new(env!("CARGO_BIN_EXE_android-dma-lilyco"))
        .args(["probe", "--heap", "/dev/dma_heap/system", "--bytes", "4096"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("T1"));
}
