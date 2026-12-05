//! Image metadata sanitization (EXIF/GPS/XMP/camera serial removal), compact WebP
//! thumbnail generation (`<= 160x160`, `< 5 KiB`), and filename path-traversal hardening.

use std::io::Cursor;
use std::path::Path;

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use image::ImageFormat;
use img_parts::jpeg::markers;
use img_parts::{Bytes, DynImage, ImageEXIF, ImageICC};

use crate::error::MediaError;

/// Maximum width or height (in pixels) for inline chat preview thumbnails.
pub const MAX_THUMBNAIL_DIMENSION: u32 = 160;

/// Strict upper bound (5 KiB) for serialized inline WebP preview thumbnails.
pub const MAX_THUMBNAIL_BYTES: usize = 5_120;

/// Progressive dimension ladder used when lossless WebP at 160px exceeds 5 KiB.
const THUMBNAIL_DIMENSION_LADDER: &[u32] = &[160, 128, 96, 72, 56, 44, 32, 24, 16];

/// Domain separation label for deriving the thumbnail AEAD subkey from a `FileKey`.
const THUMBNAIL_KEY_CONTEXT: &str = "anytimechat thumbnail-key v1";

/// Domain separation label for deriving the 12-byte thumbnail AEAD nonce from `stream_nonce`.
const THUMBNAIL_NONCE_CONTEXT: &str = "anytimechat thumbnail-nonce v1";

/// Strips EXIF, GPS coordinates, camera serial numbers, XMP/IPTC blocks, ICC profiles,
/// timestamps, and embedded comments from JPEG, PNG, and WebP containers prior to encryption.
pub fn strip_image_metadata(input_bytes: &[u8]) -> Result<Vec<u8>, MediaError> {
    let mut dyn_img = DynImage::from_bytes(Bytes::copy_from_slice(input_bytes))
        .map_err(|err| MediaError::MetadataStripFailed(err.to_string()))?
        .ok_or(MediaError::UnsupportedImageFormat)?;

    // Clear container-level EXIF and ICC profile sections across all supported formats.
    dyn_img.set_exif(None);
    dyn_img.set_icc_profile(None);

    // Strip residual format-specific metadata blocks (XMP, IPTC, COM, PNG text/time chunks).
    match &mut dyn_img {
        DynImage::Jpeg(jpeg) => {
            jpeg.segments_mut().retain(|segment| {
                let marker = segment.marker();
                let is_comment = marker == markers::COM;
                let is_app_metadata = (markers::APP1..=markers::APP15).contains(&marker);
                !is_comment && !is_app_metadata
            });
        }
        DynImage::Png(png) => {
            png.chunks_mut().retain(|chunk| {
                !matches!(
                    &chunk.kind(),
                    b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"tIME" | b"iCCP" | b"pHYs"
                )
            });
        }
        DynImage::WebP(webp) => {
            webp.chunks_mut()
                .retain(|chunk| !matches!(&chunk.id(), b"EXIF" | b"XMP " | b"ICCP"));
        }
    }

    let mut sanitized = Vec::with_capacity(input_bytes.len());
    dyn_img
        .encoder()
        .write_to(&mut sanitized)
        .map_err(|err| MediaError::MetadataStripFailed(err.to_string()))?;

    Ok(sanitized)
}

/// Decodes an image and generates a metadata-free WebP thumbnail scaled to fit within
/// `160x160` pixels and strictly smaller than `5_120` bytes (< 5 KB) for instant
/// inline chat previews.
///
/// The returned bytes are ready to be embedded inside an E2EE Double Ratchet
/// [`shared_proto::FileOfferMetadata`] envelope (or sealed with a dedicated file key via
/// [`encrypt_thumbnail_with_key`]).
pub fn generate_encrypted_thumbnail(image_bytes: &[u8]) -> Result<Vec<u8>, MediaError> {
    let decoded = image::load_from_memory(image_bytes)
        .map_err(|err| MediaError::ThumbnailGenerationFailed(err.to_string()))?;

    let mut last_size = 0usize;
    for &dim in THUMBNAIL_DIMENSION_LADDER {
        let bounded_dim = dim.min(MAX_THUMBNAIL_DIMENSION);
        let resized = decoded.thumbnail(bounded_dim, bounded_dim);

        let mut webp_buf = Vec::with_capacity(MAX_THUMBNAIL_BYTES);
        resized
            .write_to(&mut Cursor::new(&mut webp_buf), ImageFormat::WebP)
            .map_err(|err| MediaError::ThumbnailGenerationFailed(err.to_string()))?;

        last_size = webp_buf.len();
        if webp_buf.len() < MAX_THUMBNAIL_BYTES {
            return Ok(webp_buf);
        }
    }

    Err(MediaError::ThumbnailTooLarge {
        size: last_size,
        max: MAX_THUMBNAIL_BYTES,
    })
}

/// Generates a `< 5 KiB` `160x160` WebP thumbnail and seals it with ChaCha20-Poly1305
/// using a BLAKE3-derived subkey of `file_key` and `stream_nonce`.
pub fn encrypt_thumbnail_with_key(
    image_bytes: &[u8],
    file_key: &[u8; 32],
    stream_nonce: &[u8; 7],
) -> Result<Vec<u8>, MediaError> {
    let webp_thumb = generate_encrypted_thumbnail(image_bytes)?;
    let thumb_key = blake3::derive_key(THUMBNAIL_KEY_CONTEXT, file_key);
    let nonce_hash = blake3::derive_key(THUMBNAIL_NONCE_CONTEXT, stream_nonce);

    let cipher = ChaCha20Poly1305::new_from_slice(&thumb_key)
        .map_err(|_| MediaError::ThumbnailCryptoFailed)?;
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&nonce_hash[..12]);
    let nonce = Nonce::from(nonce_bytes);

    cipher
        .encrypt(&nonce, webp_thumb.as_slice())
        .map_err(|_| MediaError::ThumbnailCryptoFailed)
}

/// Authenticates and decrypts an inline WebP thumbnail produced by [`encrypt_thumbnail_with_key`].
pub fn decrypt_thumbnail_with_key(
    encrypted_thumbnail: &[u8],
    file_key: &[u8; 32],
    stream_nonce: &[u8; 7],
) -> Result<Vec<u8>, MediaError> {
    let thumb_key = blake3::derive_key(THUMBNAIL_KEY_CONTEXT, file_key);
    let nonce_hash = blake3::derive_key(THUMBNAIL_NONCE_CONTEXT, stream_nonce);

    let cipher = ChaCha20Poly1305::new_from_slice(&thumb_key)
        .map_err(|_| MediaError::ThumbnailCryptoFailed)?;
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&nonce_hash[..12]);
    let nonce = Nonce::from(nonce_bytes);

    cipher
        .decrypt(&nonce, encrypted_thumbnail)
        .map_err(|_| MediaError::ThumbnailCryptoFailed)
}

/// Produces a traversal-safe basename from an arbitrary local file path.
#[must_use]
pub fn sanitize_filename(path: &Path) -> String {
    let raw = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("attachment.bin");

    // Strip any Windows-style backslashes or Unix slashes embedded in raw names.
    let after_sep = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("attachment.bin");

    let cleaned: String = after_sep
        .chars()
        .filter(|c| !c.is_control() && *c != '/' && *c != '\\' && *c != '\0')
        .take(128)
        .collect();

    let trimmed = cleaned.trim_start_matches('.').trim();
    if trimmed.is_empty() {
        "attachment.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use image::{ImageBuffer, Rgb};
    use img_parts::jpeg::{Jpeg, JpegSegment};
    use img_parts::png::{Png, PngChunk};

    use super::*;

    fn sample_rgb_image(width: u32, height: u32) -> image::DynamicImage {
        let img = ImageBuffer::from_fn(width, height, |x, y| {
            let r = ((x * 255) / width.max(1)) as u8;
            let g = ((y * 255) / height.max(1)) as u8;
            let b = (((x + y) * 127) / (width + height).max(1)) as u8;
            Rgb([r, g, b])
        });
        image::DynamicImage::ImageRgb8(img)
    }

    #[test]
    fn strip_image_metadata_removes_jpeg_exif_gps_and_comments() {
        let img = sample_rgb_image(64, 64);
        let mut raw_jpeg = Vec::new();
        img.write_to(&mut Cursor::new(&mut raw_jpeg), ImageFormat::Jpeg)
            .unwrap();

        let mut jpeg = Jpeg::from_bytes(Bytes::from(raw_jpeg)).unwrap();
        jpeg.set_exif(Some(Bytes::from_static(
            b"Exif\0\0GPS_LAT_37_7749_CAMERA_SERIAL_XYZ987",
        )));
        jpeg.segments_mut().insert(
            1,
            JpegSegment::new_with_contents(
                markers::COM,
                Bytes::from_static(b"SECRET_CAMERA_COMMENT"),
            ),
        );

        let mut dirty_bytes = Vec::new();
        jpeg.encoder().write_to(&mut dirty_bytes).unwrap();
        assert!(
            dirty_bytes
                .windows(16)
                .any(|w| w == b"CAMERA_SERIAL_XY")
        );

        let stripped = strip_image_metadata(&dirty_bytes).expect("jpeg metadata strip succeeds");
        assert!(
            !stripped
                .windows(16)
                .any(|w| w == b"CAMERA_SERIAL_XY")
        );
        assert!(
            !stripped
                .windows(13)
                .any(|w| w == b"SECRET_CAMERA")
        );

        let parsed = Jpeg::from_bytes(Bytes::from(stripped.clone())).unwrap();
        assert!(parsed.exif().is_none());
        assert!(parsed.icc_profile().is_none());

        // Stripped JPEG remains a valid decodable image.
        let decoded = image::load_from_memory(&stripped).expect("stripped jpeg decodes");
        assert_eq!(decoded.width(), 64);
        assert_eq!(decoded.height(), 64);
    }

    #[test]
    fn strip_image_metadata_removes_png_exif_and_text_chunks() {
        let img = sample_rgb_image(48, 48);
        let mut raw_png = Vec::new();
        img.write_to(&mut Cursor::new(&mut raw_png), ImageFormat::Png)
            .unwrap();

        let mut png = Png::from_bytes(Bytes::from(raw_png)).unwrap();
        png.set_exif(Some(Bytes::from_static(b"GPS_SECRET_COORDS")));
        png.chunks_mut().insert(
            1,
            PngChunk::new(*b"tEXt", Bytes::from_static(b"Author\0LeakName")),
        );

        let mut dirty_bytes = Vec::new();
        png.encoder().write_to(&mut dirty_bytes).unwrap();

        let stripped = strip_image_metadata(&dirty_bytes).expect("png metadata strip succeeds");
        assert!(!stripped.windows(10).any(|w| w == b"GPS_SECRET"));
        assert!(!stripped.windows(8).any(|w| w == b"LeakName"));

        let decoded = image::load_from_memory(&stripped).expect("stripped png decodes");
        assert_eq!(decoded.width(), 48);
        assert_eq!(decoded.height(), 48);
    }

    #[test]
    fn generate_thumbnail_enforces_160x160_webp_under_5kb_and_aead_roundtrip() {
        let large = sample_rgb_image(640, 480);
        let mut png_bytes = Vec::new();
        large
            .write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
            .unwrap();

        let thumb = generate_encrypted_thumbnail(&png_bytes).expect("thumbnail generated");
        assert!(thumb.len() < MAX_THUMBNAIL_BYTES);
        assert_eq!(&thumb[0..4], b"RIFF");
        assert_eq!(&thumb[8..12], b"WEBP");

        let decoded = image::load_from_memory(&thumb).expect("webp thumbnail decodes");
        assert!(decoded.width() <= MAX_THUMBNAIL_DIMENSION);
        assert!(decoded.height() <= MAX_THUMBNAIL_DIMENSION);

        let key = [0x77; 32];
        let nonce = [0x22; 7];
        let encrypted =
            encrypt_thumbnail_with_key(&png_bytes, &key, &nonce).expect("thumb encrypt");
        let decrypted =
            decrypt_thumbnail_with_key(&encrypted, &key, &nonce).expect("thumb decrypt");
        assert_eq!(decrypted, thumb);

        let mut tampered = encrypted;
        tampered[0] ^= 0x01;
        assert!(matches!(
            decrypt_thumbnail_with_key(&tampered, &key, &nonce),
            Err(MediaError::ThumbnailCryptoFailed)
        ));
    }

    #[test]
    fn sanitize_filename_blocks_path_traversal() {
        assert_eq!(sanitize_filename(Path::new("../../etc/passwd")), "passwd");
        assert_eq!(
            sanitize_filename(Path::new(r"C:\Users\alice\..\secret.jpg")),
            "secret.jpg"
        );
        assert_eq!(sanitize_filename(Path::new("...hidden")), "hidden");
        assert_eq!(sanitize_filename(Path::new("..")), "attachment.bin");
    }
}
