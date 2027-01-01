#![no_main]

// Prompts. The first byte of the input says how the rest is
// used as an answer: as one document or as a stream of events, and in
// parts of how many bytes. The rest is read three times.
//
// As the text of a prompt: nothing panics, the hash of the whole is never
// zero, and capital letters and runs of spaces make no other text.
//
// As a JSON body: at most 1024 texts are found, however the document is
// built, and none without a pointer.
//
// As an answer on its way to a client, under a policy that cuts an answer
// with a mark: what the client has is a start of the answer, and it never
// holds the mark, wherever the parts end. An answer whose bytes hold the
// mark is cut, and one that is not cut reaches the client whole.

use arkgate_behavior::prompt::{hidden, sketch, turn};
use arkgate_engine::given::steps;
use arkgate_engine::ir::CompiledPolicy;
use arkgate_engine::prompts::{Marks, PromptRoute, Prompts as Node, texts};
use arkgate_proxy::prompt::{Prompts, Watch};
use libfuzzer_sys::fuzz_target;

const MARK: &str = "kept-apart-7f3a9c41d2e8";
/// Twice what a sketch reads of each end of a long text.
const SKETCHED: usize = 64 * 1024;

fn node() -> Node {
    Node {
        keep_ticks: Node::DEFAULT_KEEP_TICKS,
        tries: 8,
        window_ticks: Node::DEFAULT_WINDOW_TICKS,
        asked: 0,
        answered: 0,
        refuse: false,
        cut: true,
        holder: None,
        marks: vec![MARK.into()],
        routes: vec![PromptRoute {
            route: 0,
            prompt: vec![
                steps("/messages/*/content").unwrap(),
                steps("/messages/*/content/*/text").unwrap(),
            ],
            answer: vec![steps("/choices/*/delta/content").unwrap()],
        }],
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let node = node();

    let text = String::from_utf8_lossy(rest);
    let _ = (hidden(&text), turn(&text));
    let (made, whole) = sketch(&text);
    assert_ne!(whole, 0);
    let loud = text.to_ascii_uppercase().replace(' ', "  ");
    let (other, same) = sketch(&loud);
    assert_eq!(same, whole);
    // A sketch reads the two ends of a text that is longer than this, so
    // only a shorter one has the same sketch with more spaces in it.
    if loud.len() <= SKETCHED {
        assert_eq!(other, made);
    }

    if let Ok(document) = serde_json::from_slice::<serde_json::Value>(rest) {
        let mut count = 0usize;
        texts(&document, &node.routes[0].prompt, &mut |_| count += 1);
        assert!(count <= Node::MAX_TEXTS);
        let mut none = 0usize;
        texts(&document, &[], &mut |_| none += 1);
        assert_eq!(none, 0);
    }

    if rest.is_empty() {
        return;
    }
    let policy = CompiledPolicy {
        prompts: Some(node.clone()),
        ..CompiledPolicy::default()
    };
    let prompts = Prompts::default();
    prompts.retain(&policy);
    let marks = Marks::new(&node.marks).unwrap();
    let kind = match first & 1 {
        0 => "application/json",
        _ => "text/event-stream",
    };
    let mut headers = http::HeaderMap::new();
    headers.insert("content-type", http::HeaderValue::from_static(kind));
    let mut watch = Watch::new(&node, &node.routes[0], prompts.listed());
    watch.begin(&headers);
    let size = usize::from(first >> 1) + 1;
    let parts: Vec<&[u8]> = rest.chunks(size).collect();
    let (mut got, mut cut) = (Vec::new(), false);
    for (at, part) in parts.iter().enumerate() {
        let mut body = Some(bytes::Bytes::copy_from_slice(part));
        if watch.push(&mut body, at + 1 == parts.len()) {
            assert!(body.is_none());
            cut = true;
            break;
        }
        got.extend_from_slice(&body.unwrap_or_default());
    }
    assert!(rest.starts_with(&got));
    assert!(!marks.found(&got));
    assert_eq!(watch.leaked, cut);
    assert_eq!(watch.bytes, got.len() as u64);
    if marks.found(rest) {
        assert!(cut);
    }
    if !cut {
        assert_eq!(got, rest);
    }
});
