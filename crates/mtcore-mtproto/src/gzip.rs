use std::io::Read;

pub const GZIP_CONSTRUCTOR: u32 = 0x3072_cfa1;
pub const DEFAULT_DECOMPRESSED_LIMIT: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GzipError {
    NotCompressed,
    Truncated,
    TooLarge,
    Corrupt,
}

impl std::fmt::Display for GzipError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotCompressed => formatter.write_str("body is not gzip_packed"),
            Self::Truncated => formatter.write_str("truncated gzip_packed body"),
            Self::TooLarge => formatter.write_str("decompressed body exceeds the limit"),
            Self::Corrupt => formatter.write_str("corrupt gzip stream"),
        }
    }
}

impl std::error::Error for GzipError {}

pub fn decompress(body: &[u8], limit: usize) -> Result<Vec<u8>, GzipError> {
    if body.len() < 8 {
        return Err(GzipError::Truncated);
    }
    if u32::from_le_bytes(body[..4].try_into().unwrap_or_default()) != GZIP_CONSTRUCTOR {
        return Err(GzipError::NotCompressed);
    }
    let declared = body[4];
    let length = if declared < 254 {
        usize::from(declared)
    } else {
        if body.len() < 8 {
            return Err(GzipError::Truncated);
        }
        usize::from(body[5]) | usize::from(body[6]) << 8 | usize::from(body[7]) << 16
    };
    let header: usize = if declared < 254 { 5 } else { 8 };
    let end = header.checked_add(length).ok_or(GzipError::TooLarge)?;
    if body.len() < end {
        return Err(GzipError::Truncated);
    }
    let mut decoder = flate2::read::GzDecoder::new(&body[header..end]);
    let mut output = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = decoder.read(&mut chunk).map_err(|_| GzipError::Corrupt)?;
        if read == 0 {
            break;
        }
        if output.len() + read > limit {
            return Err(GzipError::TooLarge);
        }
        output.extend_from_slice(&chunk[..read]);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packed(payload: &[u8]) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(payload).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&GZIP_CONSTRUCTOR.to_le_bytes());
        body.push(compressed.len() as u8);
        body.extend_from_slice(&compressed);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        body
    }

    #[test]
    fn roundtrips_a_packed_body() {
        let payload = b"updates body with some repeated content repeated content repeated content";
        let body = packed(payload);
        assert_eq!(decompress(&body, 1024).unwrap(), payload);
    }

    #[test]
    fn enforces_the_decompressed_limit() {
        let payload = vec![0x41u8; 4096];
        let body = packed(&payload);
        assert_eq!(decompress(&body, 1024), Err(GzipError::TooLarge));
        assert_eq!(decompress(&body, 4096).unwrap().len(), 4096);
    }

    #[test]
    fn rejects_malformed_bodies() {
        assert_eq!(decompress(&[0, 0], 16), Err(GzipError::Truncated));
        assert_eq!(
            decompress(&[0, 0, 0, 0, 1, 2, 3, 4], 16),
            Err(GzipError::NotCompressed)
        );
        let mut body = packed(b"payload");
        body[4] = 200;
        assert_eq!(decompress(&body, 1024), Err(GzipError::Truncated));
        let mut body = packed(b"payload");
        let length = body[4] as usize;
        body[5] ^= 0xff;
        body[6] ^= 0xff;
        let _ = length;
        assert!(matches!(
            decompress(&body, 1024),
            Err(GzipError::Corrupt) | Err(GzipError::TooLarge)
        ));
    }
}
