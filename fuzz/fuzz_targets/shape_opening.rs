#![no_main]

// The shapes of a connection: what the proxy hashes of the
// bytes that a client sends before anything is known of it. The input is
// read three times: as the ciphers of a ClientHello, as the value of the
// header of an ingress, and as the frames with which a client opens
// HTTP/2. Nothing panics, however the lengths lie. A shape is never zero
// where there is one. The values of GREASE are no part of the shape of
// the ciphers, and the content of a frame that says nothing of the
// program is no part of the shape of the opening.

use arkgate_proxy::shape::{Opening, ciphers, named};
use libfuzzer_sys::fuzz_target;

/// A frame of the input: its kind, its flags, its stream and its content.
type Frame<'a> = (u8, u8, u32, &'a [u8]);

/// The input as frames: a kind, flags, one byte of the stream, a length
/// and that many bytes, for as long as the input lasts. The kinds are
/// folded onto the ten of HTTP/2 and a few that it does not have.
fn frames(mut data: &[u8]) -> Vec<Frame<'_>> {
    let mut all = Vec::new();
    while let [kind, flags, stream, length, rest @ ..] = data {
        let length = usize::from(*length).min(rest.len());
        let (content, rest) = rest.split_at(length);
        all.push((kind % 12, *flags, u32::from(*stream % 3), content));
        data = rest;
    }
    all
}

/// The shape of the frames, as the proxy feeds them, and how many of them
/// were read. `None` while the opening is not over.
fn opened(frames: &[Frame<'_>]) -> Option<(u64, usize)> {
    let mut opening = Opening::default();
    for (at, (kind, flags, stream, content)) in frames.iter().enumerate() {
        if let Some(shape) = opening.frame(*kind, *flags, *stream, content.len()) {
            return Some((shape, at + 1));
        }
        content.iter().for_each(|byte| opening.byte(*byte));
    }
    None
}

/// Whether the content of a frame is a part of the shape.
fn counts(frame: &Frame<'_>) -> bool {
    let (kind, flags, stream, _) = *frame;
    (kind == 0x4 && stream == 0 && flags & 0x1 == 0) || (kind == 0x8 && stream == 0)
}

fuzz_target!(|data: &[u8]| {
    // The ciphers. The first byte of the input is the compression.
    let (compression, list) = data.split_at(data.len().min(1));
    let shape = ciphers(list, compression);
    assert_eq!(shape == 0, list.is_empty());
    assert_eq!(shape, ciphers(list, compression));
    // Another value of GREASE in the place of each one is the same shape.
    let mut drawn = list.to_vec();
    for pair in drawn.chunks_exact_mut(2) {
        if pair[0] == pair[1] && pair[0] & 0x0f == 0x0a {
            let other = pair[0].wrapping_add(0x10);
            pair.fill(other);
        }
    }
    assert_eq!(ciphers(&drawn, compression), shape);

    // The value that an ingress names.
    let visible = !data.is_empty() && data.len() <= 256 && data.iter().all(u8::is_ascii_graphic);
    assert_eq!(named(data) != 0, visible);

    // The opening of HTTP/2.
    let frames = frames(data);
    let found = opened(&frames);
    assert_eq!(found, opened(&frames));
    match found {
        Some((shape, read)) => {
            assert_ne!(shape, 0);
            // It is over at the first request, or after sixteen frames.
            assert!(read <= 16, "{read}");
            let request = frames[read - 1].0 == 0x1;
            assert!(request || read == 16, "{read}");
            assert!(frames[..read - 1].iter().all(|frame| frame.0 != 0x1));
        }
        None => {
            assert!(frames.len() < 16);
            assert!(frames.iter().all(|frame| frame.0 != 0x1));
        }
    }
    // What a frame carries that says nothing of the program changes
    // nothing: the bytes of a ping, of data, of a priority.
    let zeroed: Vec<Vec<u8>> = frames
        .iter()
        .map(|frame| match counts(frame) {
            true => frame.3.to_vec(),
            false => vec![0; frame.3.len()],
        })
        .collect();
    let plain: Vec<Frame<'_>> = frames
        .iter()
        .zip(&zeroed)
        .map(|(frame, content)| (frame.0, frame.1, frame.2, content.as_slice()))
        .collect();
    assert_eq!(opened(&plain), found);
});
