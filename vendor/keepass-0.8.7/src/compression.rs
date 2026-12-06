use flate2::read::GzDecoder;
#[cfg(feature = "save_kdbx4")]
use flate2::write::GzEncoder;
#[cfg(feature = "save_kdbx4")]
use flate2::Compression as Flate2Compression;
use std::io::Read;
#[cfg(feature = "save_kdbx4")]
use std::io::Write;

/// Kokos patch: upper bound on decompressed database payload size, and the
/// default budget for everything one `Database::parse` inflates.
pub(crate) const MAX_DECOMPRESSED_SIZE: u64 = 1024 * 1024 * 1024;

thread_local! {
    /// Kokos patch: bytes the running parse may still inflate, summed over the
    /// payload and every gzip-compressed `Meta/Binaries` entry; `None` outside
    /// a parse. Without it each stream gets its own 1 GiB, and a file of a few
    /// dozen gzip bombs asks for tens of GiB.
    static INFLATE_LEFT: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Kokos patch: puts every decompression on this thread under one shared byte
/// budget while it lives; dropping it restores the budget that was there.
pub(crate) struct InflateBudget {
    previous: Option<u64>,
}

impl InflateBudget {
    pub(crate) fn start(bytes: u64) -> Self {
        InflateBudget {
            previous: INFLATE_LEFT.with(|c| c.replace(Some(bytes))),
        }
    }
}

impl Drop for InflateBudget {
    fn drop(&mut self) {
        INFLATE_LEFT.with(|c| c.set(self.previous));
    }
}

pub trait Compression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error>;
}

pub struct NoCompression;

impl Compression for NoCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        Ok(in_buffer.to_vec())
    }
}

pub struct GZipCompression;

impl Compression for GZipCompression {
    #[cfg(feature = "save_kdbx4")]
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        let mut encoder = GzEncoder::new(&mut res, Flate2Compression::default());
        encoder.write_all(in_buffer)?;
        encoder.flush()?;
        encoder.finish()?;
        Ok(res)
    }
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>, std::io::Error> {
        let mut res = Vec::new();
        // Kokos patch: cap inflated output so a gzip bomb fails with an error
        // instead of exhausting memory and aborting the process. Inside a
        // parse the cap is what is left of its shared `InflateBudget`.
        let left = INFLATE_LEFT.with(|c| c.get());
        let cap = left.map_or(MAX_DECOMPRESSED_SIZE, |l| l.min(MAX_DECOMPRESSED_SIZE));
        GzDecoder::new(in_buffer).take(cap + 1).read_to_end(&mut res)?;
        let used = res.len() as u64;
        if used > cap {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed payload exceeds size limit",
            ));
        }
        if let Some(l) = left {
            INFLATE_LEFT.with(|c| c.set(Some(l - used)));
        }
        Ok(res)
    }
}
