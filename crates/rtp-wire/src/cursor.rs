//! The reader of a datagram, front to back: each read takes the bytes it
//! names or, when fewer are left, takes nothing and answers `None`.

/// The bytes of a datagram not read yet.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    /// The next `N` bytes.
    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, tail) = self.rest.split_first_chunk::<N>()?;
        self.rest = tail;
        Some(*head)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    /// The next byte, left unread.
    pub(crate) fn peek(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next four bytes, in network order (RFC 3550 §4).
    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// The next `n` bytes.
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.rest.split_at_checked(n)?;
        self.rest = tail;
        Some(head)
    }

    /// The next `count` records of `N` bytes each.
    pub(crate) fn records<const N: usize>(&mut self, count: usize) -> Option<&'a [[u8; N]]> {
        let (records, _) = self.rest.as_chunks::<N>();
        let taken = records.get(..count)?;
        self.rest = self.rest.get(taken.as_flattened().len()..)?;
        Some(taken)
    }

    /// The bytes read since `mark`, a copy of this reader taken earlier;
    /// none when `mark` is not behind this reader.
    pub(crate) fn since(&self, mark: Self) -> &'a [u8] {
        let read = mark.rest.len().saturating_sub(self.rest.len());
        mark.rest.get(..read).unwrap_or_default()
    }

    /// Whether every byte not read yet is null, none left included.
    pub(crate) fn null_to_end(&self) -> bool {
        self.rest.iter().all(|b| *b == 0)
    }

    pub(crate) const fn rest(&self) -> &'a [u8] {
        self.rest
    }

    pub(crate) const fn len(&self) -> usize {
        self.rest.len()
    }
}
