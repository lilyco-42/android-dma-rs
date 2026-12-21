use crate::{Error, MAX_PROBE_BYTES};
use dma_buf::{DmaBuf, MappedDmaBuf};
use dma_heap::{Heap, HeapKind};
use rustix::event::{poll, PollFd, PollFlags};
use std::{
    io,
    ops::Range,
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::Path,
    time::Duration,
};

#[derive(Clone, Copy, Debug)]
pub enum Access {
    Read,
    Write,
}

/// Heap allocation. CPU mapping is lazy so device-only buffers can be shared too.
/// The caller must serialize device access with CPU operations.
#[derive(Debug)]
pub struct OwnedBuffer {
    fd: OwnedFd,
    size: usize,
    mapping: Option<MappedDmaBuf>,
}
impl AsFd for OwnedBuffer {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
fn checked(size: usize, offset: usize, count: usize) -> Result<Range<usize>, Error> {
    let end = offset
        .checked_add(count)
        .filter(|&n| n <= size)
        .ok_or(Error::Bounds)?;
    Ok(offset..end)
}
impl OwnedBuffer {
    /// Copy multiple asset ranges under a single CPU sync, reusing caller storage.
    /// Check all offsets before modifying any destination. Wait for producers first.
    pub fn read_batch(&mut self, targets: &mut [(usize, &mut [u8])]) -> Result<(), Error> {
        for (start, dest) in targets.iter() {
            checked(self.size, *start, dest.len())?;
        }
        if targets.is_empty() {
            return Ok(());
        }
        self.map()?.read(
            |bytes, args| {
                for (start, dest) in args.unwrap() {
                    dest.copy_from_slice(&bytes[*start..*start + dest.len()]);
                }
                Ok(())
            },
            Some(targets),
        )?;
        Ok(())
    }
    /// As with probe_owned_buffer, the library caller selects a trusted heap.
    pub fn allocate(path: impl AsRef<Path>, size: usize) -> Result<Self, Error> {
        if !(1..=MAX_PROBE_BYTES).contains(&size) {
            return Err(Error::InvalidSize);
        }
        crate::validate_heap(path.as_ref())?;
        let heap = Heap::new(HeapKind::Custom(path.as_ref().to_path_buf()))?;
        Ok(Self {
            fd: heap.allocate(size)?,
            size,
            mapping: None,
        })
    }
    pub fn size(&self) -> usize {
        self.size
    }
    pub fn export(&self) -> io::Result<OwnedFd> {
        self.fd.try_clone()
    }
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }
    /// Wait for implicit fences only. False means timeout, not an ioctl failure.
    pub fn wait(&self, access: Access, timeout: Duration) -> io::Result<bool> {
        let flags = match access {
            Access::Read => PollFlags::IN,
            Access::Write => PollFlags::OUT,
        };
        let mut fds = [PollFd::new(self, flags)];
        let ts = timeout
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        if poll(&mut fds, Some(&ts))? == 0 {
            return Ok(false);
        }
        let events = fds[0].revents();
        if !events.contains(flags)
            || events.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
        {
            return Err(io::Error::other("DMA-BUF fence poll error"));
        }
        Ok(true)
    }
    fn map(&mut self) -> Result<&mut MappedDmaBuf, Error> {
        if self.mapping.is_none() {
            self.mapping = Some(DmaBuf::from(self.export()?).memory_map()?);
        }
        Ok(self.mapping.as_mut().unwrap())
    }
    pub fn unmap(&mut self) {
        self.mapping = None;
    }
    pub fn write(&mut self, offset: usize, data: &[u8]) -> Result<(), Error> {
        let range = checked(self.size, offset, data.len())?;
        self.map()?.write(
            |bytes, _| {
                bytes[range.clone()].copy_from_slice(data);
                Ok(())
            },
            None::<()>,
        )?;
        Ok(())
    }
    pub fn fill(&mut self, offset: usize, count: usize, value: u8) -> Result<(), Error> {
        let range = checked(self.size, offset, count)?;
        self.map()?.write(
            |bytes, _| {
                bytes[range.clone()].fill(value);
                Ok(())
            },
            None::<()>,
        )?;
        Ok(())
    }
    pub fn read(&mut self, offset: usize, count: usize) -> Result<Vec<u8>, Error> {
        let range = checked(self.size, offset, count)?;
        Ok(self
            .map()?
            .read(|bytes, _| Ok(bytes[range.clone()].to_vec()), None::<()>)?)
    }
    pub fn verify(&mut self, expected: u8) -> Result<(), Error> {
        let size = self.size;
        let mismatch = self.map()?.read(
            |bytes, _| {
                Ok(bytes[..size]
                    .iter()
                    .copied()
                    .enumerate()
                    .find(|(_, b)| *b != expected))
            },
            None::<()>,
        )?;
        if let Some((index, actual)) = mismatch {
            return Err(Error::Verification {
                index,
                expected,
                actual,
            });
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        assert_eq!(checked(9, 9, 0).unwrap(), 9..9);
        assert!(checked(9, 8, 2).is_err());
        assert!(checked(9, usize::MAX, 2).is_err());
        assert!(matches!(
            OwnedBuffer::allocate("/none", MAX_PROBE_BYTES + 1),
            Err(Error::InvalidSize)
        ));
    }
    #[test]
    #[ignore = "requires a CPU-mappable system heap"]
    fn system_heap() -> Result<(), Error> {
        let mut b = OwnedBuffer::allocate("/dev/dma_heap/system", 4097)?;
        assert!(b.wait(Access::Write, Duration::from_secs(1))?);
        b.fill(0, b.size(), 7)?;
        b.write(4095, &[1, 2])?;
        let mut first = [0; 1];
        let mut last = [0; 2];
        assert!(b
            .read_batch(&mut [(0, &mut first), (4096, &mut last)])
            .is_err());
        assert_eq!(first, [0]);
        b.read_batch(&mut [(0, &mut first), (4095, &mut last)])?;
        assert_eq!(first, [7]);
        assert_eq!(last, [1, 2]);
        assert!(matches!(
            b.verify(7),
            Err(Error::Verification { index: 4095, .. })
        ));
        assert!(matches!(b.read(4097, 1), Err(Error::Bounds)));
        b.unmap();
        assert!(b.wait(Access::Read, Duration::from_secs(1))?);
        assert_eq!(b.read(4094, 3)?, [7, 1, 2]);
        let fd = b.export()?;
        drop(b);
        let m = DmaBuf::from(fd).memory_map()?;
        assert_eq!(m.read(|s, _| Ok(s[4096]), None::<()>)?, 2);
        Ok(())
    }
}
