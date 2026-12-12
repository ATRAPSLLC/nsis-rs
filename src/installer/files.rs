//! File extraction API for NSIS installers.
//!
//! Provides zero-copy iteration over embedded files found via `EW_EXTRACTFILE`
//! instructions in the NSIS script.
//!
//! # Example
//!
//! ```no_run
//! use nsis::NsisInstaller;
//!
//! let data = std::fs::read("installer.exe").unwrap();
//! let inst = NsisInstaller::from_bytes(&data).unwrap();
//!
//! for file in inst.files() {
//!     let file = file.unwrap();
//!     println!("{}: {} bytes (compressed: {})",
//!         file.name().unwrap(),
//!         file.data().len(),
//!         file.is_compressed());
//! }
//! ```

use crate::{
    error::Error,
    installer::{
        NsisInstaller,
        analysis::{Instruction, InstructionIter},
        datablock::DataChunk,
    },
    nsis::entry::{Entry, EntryIter},
    strings::{NsisString, StringSegment},
};

/// A single embedded file found in an NSIS installer.
///
/// Provides zero-copy access to the file's metadata and raw data. The raw
/// data slice borrows directly from the original file buffer - no copies
/// are made until you call [`decompress`](Self::decompress).
///
/// # Data layout (non-solid mode)
///
/// In non-solid mode, each file in the data block is prefixed with a 4-byte
/// length header: bit 31 indicates whether the payload is compressed, and
/// the lower 31 bits give the byte count. The [`data`](Self::data) method
/// returns the payload bytes after this prefix.
///
/// # Solid mode
///
/// In solid mode, all files are concatenated in a single compressed stream,
/// which the parser decompresses once and caches. [`data`](Self::data) and
/// [`decompress`](Self::decompress) then slice that cache, so both work the
/// same as in non-solid mode.
///
/// If the solid stream hit the decompression budget or failed to decode, the
/// cache is short or empty. Files that fall past that point report the reason -
/// [`Error::OutputTooLarge`] or the underlying decode error - rather than a
/// bounds error. See
/// [`NsisInstaller::solid_status`](crate::installer::NsisInstaller::solid_status).
#[derive(Debug)]
pub struct ExtractedFile<'a> {
    installer: &'a NsisInstaller<'a>,
    entry: Entry<'a>,
    /// Output directory in effect when this file was extracted, or `None` for
    /// a name that already carries its own root.
    out_dir: Option<NsisString>,
}

impl<'a> ExtractedFile<'a> {
    /// Builds a view over an `EW_EXTRACTFILE` entry.
    pub(crate) fn new(
        installer: &'a NsisInstaller<'a>,
        entry: Entry<'a>,
        out_dir: Option<NsisString>,
    ) -> Self {
        Self {
            installer,
            entry,
            out_dir,
        }
    }

    /// Returns the file's full destination path.
    ///
    /// [`name`](Self::name) gives only what the `EW_EXTRACTFILE` instruction
    /// stores, which is usually a bare file name. The directory comes from the
    /// `SetOutPath` in effect at that point in the script, so this joins the
    /// two and yields the path the installer would actually write:
    ///
    /// ```no_run
    /// # let data = std::fs::read("installer.exe").unwrap();
    /// # let inst = nsis::NsisInstaller::from_bytes(&data).unwrap();
    /// for file in inst.files() {
    ///     let path = file.unwrap().dest_path().unwrap();
    ///
    ///     // "Lang\de_DE.ini", relative to the install directory, as 7-Zip lists it.
    ///     println!("{}", path.to_install_path());
    ///
    ///     // "Lang/de_DE.ini", safe to join onto an output directory.
    ///     println!("{}", path.to_path());
    /// }
    /// ```
    ///
    /// A name that already carries its own root is returned unchanged, so an
    /// electron-builder payload stays `$PLUGINSDIR\app-64.7z` rather than being
    /// moved under the install directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the name cannot be read from the string table.
    pub fn dest_path(&self) -> Result<NsisString, Error> {
        let name = self.name()?;
        let Some(out_dir) = &self.out_dir else {
            return Ok(name);
        };
        if out_dir.is_empty() {
            return Ok(name);
        }

        let mut segments = out_dir.segments.clone();
        // Only add a separator if the directory does not already end with one.
        let ends_with_separator = matches!(
            segments.last(),
            Some(StringSegment::Literal(text)) if text.ends_with('\\') || text.ends_with('/')
        );
        if !ends_with_separator {
            segments.push(StringSegment::Literal("\\".into()));
        }
        segments.extend(name.segments);
        Ok(NsisString { segments })
    }

    /// Returns the output directory this file is extracted into.
    ///
    /// `None` when the name carries its own root and no directory applies. The
    /// directory is reconstructed by replaying `SetOutPath` instructions, so it
    /// still contains unresolved references such as `$INSTDIR`.
    #[inline]
    pub fn out_dir(&self) -> Option<&NsisString> {
        self.out_dir.as_ref()
    }

    /// Returns the file name as a decoded NSIS string.
    ///
    /// The name may contain variable references (e.g., `$INSTDIR\app.exe`).
    /// Use the [`Display`](std::fmt::Display) impl on [`NsisString`] to
    /// render it with resolved variable names.
    pub fn name(&self) -> Result<NsisString, Error> {
        self.installer.read_string(self.entry.offset(1))
    }

    /// Returns the overwrite mode flags from the `EW_EXTRACTFILE` instruction.
    #[inline]
    pub fn overwrite_flags(&self) -> i32 {
        self.entry.offset(0)
    }

    /// Returns the byte offset of this file within the data block.
    #[inline]
    pub fn data_block_offset(&self) -> u32 {
        self.entry.offset(2) as u32
    }

    /// Returns the FILETIME timestamp as `(low, high)`, or `None` if unset.
    pub fn datetime(&self) -> Option<(u32, u32)> {
        let lo = self.entry.offset(3);
        let hi = self.entry.offset(4);
        if lo == 0 && hi == 0 {
            None
        } else {
            Some((lo as u32, hi as u32))
        }
    }

    /// Returns the file's payload in the data block: the chunk at
    /// [`data_block_offset`](Self::data_block_offset).
    #[inline]
    pub fn chunk(&self) -> DataChunk<'a> {
        DataChunk::new(self.installer, self.data_block_offset())
    }

    /// Returns `true` if the file payload is compressed.
    ///
    /// In non-solid mode this is determined by bit 31 of the length prefix.
    /// In solid mode, individual file entries within the decompressed stream
    /// may still have their own compression (bit 31 of their length prefix).
    pub fn is_compressed(&self) -> bool {
        self.chunk().is_compressed()
    }

    /// Returns the raw payload bytes for this file (after the length prefix).
    ///
    /// For non-solid mode, this is a zero-copy slice into the original file
    /// buffer. For solid mode, this is a slice into the decompressed solid
    /// data cache. In both cases, no copies are made.
    ///
    /// For compressed entries (bit 31 set in length prefix), this returns the
    /// compressed bytes. For uncompressed entries, this is the raw file content.
    pub fn data(&self) -> &[u8] {
        self.chunk().data()
    }

    /// Decompresses the file and returns its content.
    ///
    /// For uncompressed entries, this simply copies the raw bytes. For
    /// compressed entries within a non-solid archive, this decompresses
    /// using the installer's compression method. For solid archives, the
    /// entries in the decompressed stream are typically uncompressed
    /// (bit 31 clear), so this just copies them.
    ///
    /// # Errors
    ///
    /// Returns an error if the data is out of bounds or decompression fails.
    pub fn decompress(&self) -> Result<Vec<u8>, Error> {
        self.chunk().decompress()
    }

    /// Returns the underlying entry.
    #[inline]
    pub fn entry(&self) -> &Entry<'a> {
        &self.entry
    }

    /// Reads the 4-byte length prefix for this file's data entry.
    ///
    /// Returns a boolean indicating whether the file is compressed
    /// and an unsigned 32-bit integer indicating the file size.
    pub fn length_prefix(&self) -> Option<(bool, u32)> {
        self.chunk().length_prefix()
    }

    /// Validates that the file length prefix and payload are within the source.
    pub(crate) fn validate_data_bounds(&self) -> Result<(), Error> {
        self.chunk().validate_bounds()
    }
}

/// Iterator over embedded files in an NSIS installer.
///
/// Filters [`InstructionIter`](crate::installer::analysis::InstructionIter)
/// down to `EW_EXTRACTFILE` entries. Created by [`NsisInstaller::files`].
#[derive(Debug)]
pub struct FileIter<'a>(InstructionIter<'a>);

impl<'a> FileIter<'a> {
    pub(crate) fn new(installer: &'a NsisInstaller<'a>, entries: EntryIter<'a>) -> Self {
        Self(InstructionIter::new(installer, entries))
    }
}

impl<'a> Iterator for FileIter<'a> {
    type Item = Result<ExtractedFile<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.0.next()? {
                Ok(Instruction::File(file)) => return Some(Ok(file)),
                Ok(_) => continue,
                Err(e) => return Some(Err(e)),
            }
        }
    }
}
