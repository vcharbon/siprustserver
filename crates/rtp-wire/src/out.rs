//! The writer into a caller's buffer, front to back, and what a write
//! refuses.

/// Why a writer wrote nothing it can stand by: the buffer holds less than
/// the packet, or a field holds more than its wire form can state. The
/// bytes of the buffer are then unspecified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WriteError {
    #[error("the packet takes {needed} bytes, the buffer holds {available}")]
    BufferTooShort { needed: usize, available: usize },
    #[error("{0} CSRCs, past the 15 of the CSRC count (RFC 3550 §5.1)")]
    TooManyCsrcs(usize),
    #[error("a header extension of {0} bytes, not whole 32-bit words up to 65535 of them (RFC 3550 §5.3.1)")]
    ExtensionLength(usize),
    #[error("{0} report blocks, past the 31 of the report count (RFC 3550 §6.4)")]
    TooManyReportBlocks(usize),
    #[error("{0} sources, past the 31 of the source count (RFC 3550 §6.6)")]
    TooManySources(usize),
    #[error("a text of {0} bytes, past the 255 its length octet states (RFC 3550 §6.5, §6.6)")]
    TextTooLong(usize),
    #[error("a volume of {0}, past the 63 of its 6 bits (RFC 4733 §2.3.4)")]
    VolumeOutOfRange(u8),
}

/// The first `needed` bytes of a caller's buffer of `available`, being
/// written: the bytes before `at` are written.
pub(crate) struct Out<'b> {
    buf: &'b mut [u8],
    at: usize,
    needed: usize,
    available: usize,
}

impl<'b> Out<'b> {
    /// A writer of a packet of `needed` bytes into `buf`, refused when `buf`
    /// holds fewer.
    pub(crate) fn sized(buf: &'b mut [u8], needed: usize) -> Result<Self, WriteError> {
        let available = buf.len();
        let buf = buf.get_mut(..needed).ok_or(WriteError::BufferTooShort { needed, available })?;
        Ok(Self { buf, at: 0, needed, available })
    }

    pub(crate) fn bytes(&mut self, src: &[u8]) -> Result<(), WriteError> {
        for (d, s) in self.next(src.len())?.iter_mut().zip(src) {
            *d = *s;
        }
        Ok(())
    }

    pub(crate) fn u8(&mut self, value: u8) -> Result<(), WriteError> {
        self.bytes(&[value])
    }

    pub(crate) fn u16(&mut self, value: u16) -> Result<(), WriteError> {
        self.bytes(&value.to_be_bytes())
    }

    pub(crate) fn u32(&mut self, value: u32) -> Result<(), WriteError> {
        self.bytes(&value.to_be_bytes())
    }

    /// `n` zero bytes.
    pub(crate) fn zeros(&mut self, n: usize) -> Result<(), WriteError> {
        self.next(n)?.fill(0);
        Ok(())
    }

    /// The next `n` bytes of the buffer, counted as written.
    fn next(&mut self, n: usize) -> Result<&mut [u8], WriteError> {
        let short = self.short();
        let end = self.at.checked_add(n).ok_or(short)?;
        let dst = self.buf.get_mut(self.at..end).ok_or(short)?;
        self.at = end;
        Ok(dst)
    }

    /// The length written, which is the `needed` the writer was sized with
    /// when the packet filled it.
    pub(crate) fn finish(self) -> Result<usize, WriteError> {
        if self.at == self.needed {
            Ok(self.at)
        } else {
            Err(self.short())
        }
    }

    fn short(&self) -> WriteError {
        WriteError::BufferTooShort { needed: self.needed, available: self.available }
    }
}
