use android_dma_rs::{list_heaps, probe_owned_buffer, DEFAULT_HEAP_ROOT};
use std::env;

fn help() -> &'static str {
    "android-dma-rs list [HEAP_ROOT] | probe HEAP_PATH SIZE [PATTERN] | check PLAN | run PLAN"
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, file] if cmd == "check" => print_json(&android_dma_rs::plan::Plan::load(file)?),
        [cmd, file] if cmd == "run" => print_json(&android_dma_rs::plan::Plan::load(file)?.run()?),
        [cmd] if cmd == "list" => print_json(&list_heaps(DEFAULT_HEAP_ROOT)?),
        [cmd, root] if cmd == "list" => print_json(&list_heaps(root)?),
        [cmd, path, size] if cmd == "probe" => probe(path, size, "165"),
        [cmd, path, size, pattern] if cmd == "probe" => probe(path, size, pattern),
        _ => Err(help().into()),
    }
}
fn probe(path: &str, size: &str, pattern: &str) -> Result<(), Box<dyn std::error::Error>> {
    let size = size.parse::<usize>()?;
    let pattern = pattern.parse::<u8>()?;
    print_json(&probe_owned_buffer(path, size, pattern)?)
}
fn print_json<T: serde::Serialize>(value: &T) -> Result<(), Box<dyn std::error::Error>> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
