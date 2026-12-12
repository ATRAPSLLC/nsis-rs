//! Length-prefixed chunks of an installer's data block.
//!
//! The data block holds every payload a script names by offset: the files
//! `File` extracts (`EW_EXTRACTFILE`), the bytes `WriteRegBin` writes
//! (`EW_WRITEREG` with `REG_BINARY`), and the uninstaller `WriteUninstaller`
//! writes. NSIS reads each one the same way (`exec.c`,
//! `GetCompressedDataFromDataBlock` and its `ToMemory` twin): a 4-byte length
//! prefix, bit 31 set for a compressed payload and the low 31 bits its size,
//! then the payload. [`DataChunk`] is that read, shared by every instruction
//! that names one.

use crate::{
    decompress::{self, CompressionMode},
    error::Error,
    installer::{NsisInstaller, nsisinstaller::SolidStatus},
};

/// One length-prefixed payload of the data block, at the offset an
/// instruction names.
///
/// In non-solid mode the offset is relative to the data block's start in the
/// original file, and [`data`](Self::data) borrows from the file. In solid
/// mode it is a position in the decompressed solid stream, which the parser
/// decompresses once and caches, and [`data`](Self::data) slices that cache.
///
/// If the solid stream hit the decompression budget or failed to decode, the
/// cache is short or empty. A chunk past that point reports the reason -
/// [`Error::OutputTooLarge`] or the underlying decode error - rather than a
/// bounds error. See
/// [`NsisInstaller::solid_status`](crate::installer::NsisInstaller::solid_status).
#[derive(Debug, Clone, Copy)]
pub struct DataChunk<'a> {
    installer: &'a NsisInstaller<'a>,
    offset: u32,
}

impl<'a> DataChunk<'a> {
    /// Builds a view over the chunk at `offset` in `installer`'s data block.
    pub(crate) fn new(installer: &'a NsisInstaller<'a>, offset: u32) -> Self {
        Self { installer, offset }
    }

    /// Returns the chunk's offset within the data block, as the instruction
    /// states it.
    #[inline]
    pub fn offset(&self) -> u32 {
        self.offset
    }

    /// Reads the chunk's 4-byte length prefix: whether the payload is
    /// compressed, and its stored size in bytes.
    ///
    /// `None` when the prefix lies outside the data.
    pub fn length_prefix(&self) -> Option<(bool, u32)> {
        let slice = self.source().get(self.source_offset()..)?;
        if slice.len() < 4 {
            return None;
        }
        decompress::read_length_prefix(slice).ok()
    }

    /// Returns `true` if the payload is compressed (bit 31 of the prefix).
    pub fn is_compressed(&self) -> bool {
        self.length_prefix()
            .is_some_and(|(is_compressed, _)| is_compressed)
    }

    /// Returns the payload's stored bytes, after the length prefix.
    ///
    /// For a compressed payload these are the compressed bytes; use
    /// [`decompress`](Self::decompress) for the content. Empty when the chunk
    /// lies outside the data.
    pub fn data(&self) -> &'a [u8] {
        self.payload().unwrap_or(&[])
    }

    /// Returns the payload's content: the stored bytes, decompressed with the
    /// installer's method when the prefix marks them compressed.
    ///
    /// # Errors
    ///
    /// Returns an error if the prefix or payload is out of bounds, the solid
    /// stream ended before the chunk, or decompression fails.
    pub fn decompress(&self) -> Result<Vec<u8>, Error> {
        let (is_compressed, _) = self.length_prefix().ok_or_else(|| {
            self.solid_failure().unwrap_or(Error::TooShort {
                expected: 4,
                actual: 0,
                context: "data block length prefix",
            })
        })?;
        let payload = self.payload()?;
        if !is_compressed {
            return Ok(payload.to_vec());
        }
        // The uncompressed size is unknown: the length prefix encodes the
        // *compressed* size, not the decompressed one. `Capped` lets the
        // decoder run to the stream's end-of-stream marker rather than
        // demanding a fixed size (a fixed size made the LZMA decoder reject the
        // EOS marker), and rejects an over-budget stream outright with
        // `Error::OutputTooLarge` instead of truncating it. A successful decode
        // is therefore always complete, so the truncation flag says nothing
        // here.
        decompress::decompress_block(
            payload,
            self.installer.compression(),
            decompress::DecodeLimit::Capped(self.installer.max_decompressed_size()),
        )
        .map(|decoded| decoded.data)
    }

    /// Returns the chunk stored right after this one, the way `exec.c` reads
    /// the next payload of a pair (`GetCompressedDataFromDataBlock(-1, ...)`
    /// after `WriteUninstaller`'s icon data).
    ///
    /// # Errors
    ///
    /// Returns an error if this chunk's prefix or payload is out of bounds,
    /// or the solid stream ended before it.
    pub(crate) fn following(&self) -> Result<Self, Error> {
        let size = self.payload()?.len();
        let offset = u32::try_from(size)
            .ok()
            .and_then(|size| self.offset.checked_add(4)?.checked_add(size))
            .ok_or(Error::TooShort {
                expected: usize::MAX,
                actual: self.source().len(),
                context: "data block length prefix",
            })?;
        Ok(Self::new(self.installer, offset))
    }

    /// Validates that the length prefix and payload are within the data.
    ///
    /// # Errors
    ///
    /// Returns an error if either is out of bounds, or the solid stream ended
    /// before the chunk.
    pub(crate) fn validate_bounds(&self) -> Result<(), Error> {
        self.payload().map(|_| ())
    }

    /// Returns the payload's stored bytes, after the length prefix.
    ///
    /// # Errors
    ///
    /// Returns an error if the prefix or payload is out of bounds, or the
    /// solid stream ended before the chunk.
    fn payload(&self) -> Result<&'a [u8], Error> {
        let source = self.source();
        let prefix_offset = self.source_offset();
        let prefix_end = prefix_offset.checked_add(4).ok_or(Error::TooShort {
            expected: usize::MAX,
            actual: source.len(),
            context: "data block length prefix",
        })?;
        let prefix = source.get(prefix_offset..prefix_end).ok_or_else(|| {
            self.solid_failure().unwrap_or(Error::TooShort {
                expected: prefix_end,
                actual: source.len(),
                context: "data block length prefix",
            })
        })?;
        let (_, size) = decompress::read_length_prefix(prefix)?;
        let payload_end = prefix_end
            .checked_add(size as usize)
            .ok_or(Error::TooShort {
                expected: usize::MAX,
                actual: source.len(),
                context: "data block payload",
            })?;
        source.get(prefix_end..payload_end).ok_or_else(|| {
            self.solid_failure().unwrap_or(Error::TooShort {
                expected: payload_end,
                actual: source.len(),
                context: "data block payload",
            })
        })
    }

    /// Returns the buffer the chunk is read from: the original file bytes for
    /// a non-solid installer, the decompressed solid stream for a solid one.
    fn source(&self) -> &'a [u8] {
        if self.installer.compression_mode() == CompressionMode::Solid {
            self.installer.solid_data()
        } else {
            self.installer.file_data()
        }
    }

    /// Returns the byte offset within [`source`](Self::source) where the
    /// chunk's length prefix starts.
    fn source_offset(&self) -> usize {
        if self.installer.compression_mode() == CompressionMode::Solid {
            // A position within the decompressed solid stream.
            self.offset as usize
        } else {
            // Relative to the data block's start in the original file.
            self.installer
                .data_block_offset()
                .saturating_add(self.offset as usize)
        }
    }

    /// Returns the error to report when the chunk cannot be reached because
    /// the solid stream is incomplete.
    ///
    /// A bounds failure against a truncated or missing solid buffer says
    /// nothing useful on its own - it reads like corrupt input. Where the
    /// installer recorded why the stream is short, that reason is reported
    /// instead.
    fn solid_failure(&self) -> Option<Error> {
        if self.installer.compression_mode() != CompressionMode::Solid {
            return None;
        }
        match self.installer.solid_status() {
            SolidStatus::Truncated { limit } => Some(Error::OutputTooLarge { limit: *limit }),
            SolidStatus::Failed(e) => Some(e.clone()),
            SolidStatus::NotSolid | SolidStatus::Complete => None,
        }
    }
}
