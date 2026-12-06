//! Read-only access to an UNTRUSTED ZIP export (1Password `.1pux`, Proton
//! Pass). Only stored and deflated entries are read, never written to disk,
//! and every read is capped: by entry count, by the bytes one entry may
//! inflate to, by the bytes all reads together may inflate to, and by the
//! compression ratio, so a ZIP bomb fails fast instead of filling memory.
//! Sizes declared in the archive are not trusted: reads stop at the cap.

use std::io::{Cursor, Read};

use zeroize::Zeroizing;

/// Most entries an archive may list.
pub(crate) const MAX_ZIP_ENTRIES: usize = 20_000;
/// Most bytes all reads from one archive may inflate to.
pub(crate) const MAX_ZIP_TOTAL: u64 = 512 * 1024 * 1024;
/// Highest inflated/compressed ratio accepted for an entry above
/// `RATIO_FLOOR` bytes. Real JSON and files stay far below it.
const MAX_RATIO: u64 = 250;
/// Entries up to this size are never judged by ratio.
const RATIO_FLOOR: u64 = 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ZipReadError {
    /// Not a ZIP, a damaged one, an encrypted or unsupported entry, or a
    /// suspicious compression ratio.
    Invalid,
    /// Too many entries, or more data than the caps allow.
    TooLarge,
}

/// One entry's read outcome.
pub(crate) enum EntryRead {
    Data(Zeroizing<Vec<u8>>),
    /// The entry inflates past the per-entry cap it was read with; nothing of
    /// it is kept.
    OverCap,
}

pub(crate) struct ZipReader<'a> {
    archive: zip::ZipArchive<Cursor<&'a [u8]>>,
    read_total: u64,
}

/// Whether the bytes start like a ZIP archive (local file header).
pub(crate) fn looks_like_zip(bytes: &[u8]) -> bool {
    bytes.starts_with(b"PK\x03\x04")
}

impl<'a> ZipReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Result<Self, ZipReadError> {
        let archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| ZipReadError::Invalid)?;
        if archive.len() > MAX_ZIP_ENTRIES {
            return Err(ZipReadError::TooLarge);
        }
        Ok(Self { archive, read_total: 0 })
    }

    /// The names of the file entries (directories left out), in archive order.
    pub(crate) fn file_names(&self) -> Vec<String> {
        self.archive
            .file_names()
            .filter_map(|n| n.ok())
            .filter(|n| !n.ends_with('/'))
            .map(|n| n.into_owned())
            .collect()
    }

    /// Reads the entry named exactly `name`, up to `cap` inflated bytes.
    /// `Ok(None)` when there is no such entry.
    pub(crate) fn read(&mut self, name: &str, cap: u64) -> Result<Option<EntryRead>, ZipReadError> {
        let Some(index) = self.archive.index_for_name(name) else {
            return Ok(None);
        };
        let mut file = self.archive.by_index(index).map_err(|_| ZipReadError::Invalid)?;
        if file.is_dir() {
            return Ok(None);
        }
        if file.encrypted() {
            return Err(ZipReadError::Invalid);
        }
        match file.compression() {
            zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated => {}
            _ => return Err(ZipReadError::Invalid),
        }
        let compressed = file.compressed_size();
        // Never more than what the archive-wide budget still allows.
        let left = MAX_ZIP_TOTAL.saturating_sub(self.read_total);
        let limit = cap.min(left);
        let mut buf = Zeroizing::new(Vec::new());
        (&mut file)
            .take(limit.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|_| ZipReadError::Invalid)?;
        let len = buf.len() as u64;
        if len > RATIO_FLOOR && len / compressed.max(1) > MAX_RATIO {
            return Err(ZipReadError::Invalid);
        }
        if len > limit {
            if limit < cap {
                // The archive as a whole is over budget, not just this entry.
                return Err(ZipReadError::TooLarge);
            }
            self.read_total = self.read_total.saturating_add(limit);
            return Ok(Some(EntryRead::OverCap));
        }
        self.read_total = self.read_total.saturating_add(len);
        Ok(Some(EntryRead::Data(buf)))
    }

    /// Reads a file to attach, up to `attachments::MAX_ATTACHMENT_SIZE`.
    /// `Ok(None)` when it cannot be attached: too large, missing, or
    /// unreadable (encrypted, another compression, a suspicious ratio). Only
    /// an archive past its overall budget is an error.
    pub(crate) fn read_attachment(&mut self, name: &str) -> Result<Option<Vec<u8>>, ZipReadError> {
        match self.read(name, crate::attachments::MAX_ATTACHMENT_SIZE as u64) {
            Ok(Some(EntryRead::Data(mut d))) => Ok(Some(std::mem::take(&mut *d))),
            Ok(Some(EntryRead::OverCap) | None) | Err(ZipReadError::Invalid) => Ok(None),
            Err(e @ ZipReadError::TooLarge) => Err(e),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;

    /// A ZIP holding `files` (name, bytes), deflated.
    pub(crate) fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut out);
            let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in files {
                if name.ends_with('/') {
                    w.add_directory(*name, opts).unwrap();
                } else {
                    w.start_file(*name, opts).unwrap();
                    w.write_all(data).unwrap();
                }
            }
            w.finish().unwrap();
        }
        out.into_inner()
    }

    fn data(r: Option<EntryRead>) -> Vec<u8> {
        match r {
            Some(EntryRead::Data(d)) => d.to_vec(),
            _ => panic!("expected data"),
        }
    }

    #[test]
    fn reads_named_entries_and_lists_files() {
        let z = zip_of(&[("dir/", b""), ("dir/a.txt", b"hello"), ("b.bin", &[1, 2, 3])]);
        assert!(looks_like_zip(&z));
        let mut r = ZipReader::new(&z).unwrap();
        assert_eq!(r.file_names(), vec!["dir/a.txt", "b.bin"]);
        assert_eq!(data(r.read("dir/a.txt", 100).unwrap()), b"hello");
        assert!(r.read("missing", 100).unwrap().is_none());
    }

    #[test]
    fn entry_over_its_cap_is_reported_not_kept() {
        let z = zip_of(&[("a", &[7u8; 50])]);
        let mut r = ZipReader::new(&z).unwrap();
        assert!(matches!(r.read("a", 49).unwrap(), Some(EntryRead::OverCap)));
        assert_eq!(data(r.read("a", 50).unwrap()).len(), 50);
    }

    #[test]
    fn highly_compressible_entry_is_a_bomb() {
        let zeros = vec![0u8; (RATIO_FLOOR as usize) * 4];
        let z = zip_of(&[("bomb", &zeros)]);
        let mut r = ZipReader::new(&z).unwrap();
        assert_eq!(r.read("bomb", u64::MAX).err(), Some(ZipReadError::Invalid));
    }

    #[test]
    fn archive_budget_is_shared_by_all_reads() {
        let z = zip_of(&[("a", &[1u8; 10]), ("b", &[2u8; 10])]);
        let mut r = ZipReader::new(&z).unwrap();
        r.read_total = MAX_ZIP_TOTAL - 15;
        assert_eq!(data(r.read("a", 100).unwrap()).len(), 10);
        assert_eq!(r.read("b", 100).err(), Some(ZipReadError::TooLarge));
    }

    #[test]
    fn not_a_zip_is_invalid() {
        assert_eq!(ZipReader::new(b"{\"vaults\":{}}").err(), Some(ZipReadError::Invalid));
        assert!(!looks_like_zip(b"{}"));
    }
}
