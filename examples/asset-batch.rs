use android_dma_rs::OwnedBuffer;
use std::time::Instant;
fn main() -> Result<(), android_dma_rs::Error> {
    const SIZE: usize = 4096;
    const COUNT: usize = 128;
    let mut b = OwnedBuffer::allocate("/dev/dma_heap/system", SIZE * COUNT)?;
    let input: Vec<_> = (0..COUNT * SIZE).map(|i| (i / SIZE) as u8).collect();
    b.write(0, &input)?;
    for batch in [false, true] {
        let mut buf = vec![0; input.len()];
        let mut dest: Vec<_> = buf
            .chunks_mut(SIZE)
            .enumerate()
            .map(|(i, x)| (i * SIZE, x))
            .collect();
        let mut times = vec![];
        for _ in 0..51 {
            let t = Instant::now();
            if batch {
                b.read_batch(&mut dest)?
            } else {
                for x in &mut dest {
                    b.read_batch(std::slice::from_mut(x))?
                }
            }
            times.push(t.elapsed());
            std::hint::black_box(&dest);
        }
        assert_eq!(buf, input);
        times.sort();
        println!("batch={batch} 128 x 4KiB median {:?}", times[25]);
    }
    Ok(())
}
