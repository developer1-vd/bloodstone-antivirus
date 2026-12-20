//! QR-code decoding from images (files, clipboard pixels, screenshots).
use image::{DynamicImage, GrayImage};

/// Decode all QR codes in an encoded image (PNG, JPEG, GIF, BMP, WebP).
pub fn decode_bytes(bytes: &[u8]) -> Result<Vec<String>, String> {
    let img = image::load_from_memory(bytes).map_err(|e| format!("could not read image: {e}"))?;
    decode_image(&img)
}

pub fn decode_file(path: &std::path::Path) -> Result<Vec<String>, String> {
    decode_bytes(&std::fs::read(path).map_err(|e| e.to_string())?)
}

/// Decode raw RGBA pixels (e.g. from the clipboard).
pub fn decode_rgba(width: u32, height: u32, rgba: Vec<u8>) -> Result<Vec<String>, String> {
    let buf = image::RgbaImage::from_raw(width, height, rgba).ok_or("bad pixel buffer")?;
    decode_image(&DynamicImage::ImageRgba8(buf))
}

pub fn decode_image(img: &DynamicImage) -> Result<Vec<String>, String> {
    let luma = img.to_luma8();
    let mut found = scan(&luma);
    if found.is_empty() {
        // Light-on-dark QR codes (dark-mode screenshots): try the inverted image.
        let mut inv = luma.clone();
        image::imageops::invert(&mut inv);
        found = scan(&inv);
    }
    if found.is_empty() && luma.width().max(luma.height()) > 1600 {
        // Very large photos/screenshots: retry at a smaller scale.
        let small = image::imageops::resize(&luma, luma.width() / 2, luma.height() / 2, image::imageops::FilterType::Triangle);
        found = scan(&small);
    }
    if found.is_empty() {
        Err("no QR code found in the image".into())
    } else {
        Ok(found)
    }
}

fn scan(img: &GrayImage) -> Vec<String> {
    let mut prep = rqrr::PreparedImage::prepare(img.clone());
    prep.detect_grids().into_iter().filter_map(|g| g.decode().ok().map(|(_, s)| s)).collect()
}
