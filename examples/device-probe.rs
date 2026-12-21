#![allow(unexpected_cfgs)]
#[cfg(not(all(target_os = "android", device_probe)))]
fn main() {
    eprintln!("Requires Android arm64; use tools/android/build.sh")
}
#[cfg(all(target_os = "android", device_probe))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    android::run()
}
#[cfg(all(target_os = "android", device_probe))]
mod android {
    use android_dma_rs::OwnedBuffer;
    use std::os::fd::AsRawFd;
    extern "C" {
        fn gpu(src: i32, dst: i32, len: usize) -> i32;
    }
    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        const N: usize = 1024 * 1024;
        let mut src = OwnedBuffer::allocate("/dev/dma_heap/system", N + 65536)?;
        let mut dst = OwnedBuffer::allocate("/dev/dma_heap/system", N + 65536)?;
        let input: Vec<u8> = (0..N).map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8).collect();
        src.write(0, &input)?;
        dst.fill(0, dst.size(), 0xcc)?;
        src.unmap();
        dst.unmap();
        let a = src.export()?;
        let b = dst.export()?;
        // Both allocations remain live until clFinish and release of the OpenCL objects.
        let result = unsafe { gpu(a.as_raw_fd(), b.as_raw_fd(), N) };
        if result != 0 {
            std::process::exit(1)
        }
        let out = dst.read(0, N)?;
        for i in 0..N {
            if out[i] != input[i] ^ 0x5a {
                return Err(
                    format!("mismatch {i}: {} expected {}", out[i], input[i] ^ 0x5a).into(),
                );
            }
        }
        assert_eq!(src.read(0, N)?, input);
        println!("PASS: {N} bytes GPU XOR, source unchanged");
        Ok(())
    }
}
