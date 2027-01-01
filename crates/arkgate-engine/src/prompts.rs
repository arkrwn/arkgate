//! Prompts: what a client has a model read, on the routes of an
//! application that passes it on to one. Experimental.
//!
//! An application with a language model behind it takes text from its
//! clients and gives it to the model as it is. What that text does there
//! is no matter of HTTP: no rule of a firewall finds an instruction among
//! words. A few things of it can be told without reading its meaning, and
//! each of them is a thing that a person who types does not do: text that
//! no reader sees, the marks that separate the turns of a conversation
//! inside the model, the same text sent again and again with a part of it
//! changed, and more text than anybody reads. And one thing of the answer:
//! a text of the instructions of the application, which the application
//! put there to be found.
//!
//! This module has what a compiled policy holds, the limits that the
//! compiler enforces, and the one thing that the compiler and the proxy
//! both need: the texts that no answer may carry, prepared for a search.

use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::given::{Holder, Step};

/// The `prompts` node of the `behavior` block, with the routes that take
/// a prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prompts {
    /// How long the proxy remembers the last prompt of a client, in ticks
    /// of 100 ms.
    pub keep_ticks: u32,
    /// How many times a client sends a prompt that is the one before with
    /// a part of it changed before that is a sign.
    pub tries: u16,
    /// The time that the two budgets are counted over, in ticks of 100 ms.
    pub window_ticks: u32,
    /// The most bytes of prompts that one client sends within the window.
    /// Zero is no budget.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub asked: u32,
    /// The most bytes of answers that one client gets within the window.
    /// Zero is no budget.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub answered: u32,
    /// Whether a client that is over a budget gets 429 and not only a
    /// sign.
    #[serde(default, skip_serializing_if = "is_false")]
    pub refuse: bool,
    /// Whether an answer ends where it carries a mark, and is not only
    /// recorded.
    #[serde(default, skip_serializing_if = "is_false")]
    pub cut: bool,
    /// What tells one client from another when a request has no subject
    /// of a verified token. Without it that is the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<Holder>,
    /// The texts that no answer may carry, sorted and without one twice.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub marks: Vec<String>,
    /// The routes that take a prompt, by their position in the policy,
    /// ascending.
    pub routes: Vec<PromptRoute>,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Where one route carries the text for the model, and where the lines of
/// a stream that it answers with carry the text of the model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptRoute {
    /// The position of the route in the policy.
    pub route: u16,
    /// The ways from the top of the JSON body of a request to a text.
    pub prompt: Vec<Vec<Step>>,
    /// The ways from the top of one line of a stream to a piece of the
    /// answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answer: Vec<Vec<Step>>,
}

impl Prompts {
    /// One minute.
    pub const MIN_KEEP_TICKS: u32 = 600;
    /// 24 hours.
    pub const MAX_KEEP_TICKS: u32 = 24 * 36_000;
    /// 30 minutes.
    pub const DEFAULT_KEEP_TICKS: u32 = 18_000;
    pub const MIN_TRIES: u32 = 3;
    pub const MAX_TRIES: u32 = 1_000;
    pub const DEFAULT_TRIES: u32 = 8;
    /// Ten seconds.
    pub const MIN_WINDOW_TICKS: u32 = 100;
    /// 24 hours.
    pub const MAX_WINDOW_TICKS: u32 = 24 * 36_000;
    /// One minute.
    pub const DEFAULT_WINDOW_TICKS: u32 = 600;
    /// The least and the most bytes of a budget: 1 KiB and 1 GiB.
    pub const MIN_BUDGET: u32 = 1024;
    pub const MAX_BUDGET: u32 = 1 << 30;
    /// The most marks of a policy.
    pub const MAX_MARKS: usize = 16;
    /// The most `prompt` nodes of one route, and the most `answer` nodes.
    pub const MAX_PLACES: usize = 4;
    /// The most routes that take a prompt.
    pub const MAX_ROUTES: usize = 256;
    /// The most texts of one request that are read. A body with more has
    /// the first of them read.
    pub const MAX_TEXTS: usize = 1024;
    /// The most bytes of the value that says which session a request is
    /// of. A longer one is not read, and the address is the client.
    pub const MAX_HOLDER: usize = 4096;
    /// The most bytes of one line of a stream that is read as JSON. A
    /// longer line is searched as the bytes that it is.
    pub const MAX_LINE: usize = 64 * 1024;

    /// What the route at `route` of the policy takes.
    pub fn route(&self, route: usize) -> Option<&PromptRoute> {
        let route = u16::try_from(route).ok()?;
        let at = self.routes.binary_search_by_key(&route, |r| r.route).ok()?;
        self.routes.get(at)
    }
}

/// The places of a document that are still followed at one point of it:
/// what is left of each pointer.
type Followed<'p> = [Option<&'p [Step]>; Prompts::MAX_PLACES];

/// What is followed below a member or an element that `fits` says the
/// next step of a pointer names. `None` when nothing is.
fn below<'p>(followed: &Followed<'p>, fits: impl Fn(&Step) -> bool) -> Option<Followed<'p>> {
    let mut next: Followed<'p> = [None; Prompts::MAX_PLACES];
    let mut any = false;
    for (slot, path) in next.iter_mut().zip(followed) {
        if let Some((step, rest)) = path.and_then(|path| path.split_first())
            && fits(step)
        {
            *slot = Some(rest);
            any = true;
        }
    }
    any.then_some(next)
}

/// A step as the index of an element, as RFC 6901 writes one: digits with
/// no zero before them.
fn index(step: &str) -> Option<usize> {
    let plain = step == "0" || !step.starts_with('0');
    let digits = !step.is_empty() && step.len() <= 9 && step.bytes().all(|b| b.is_ascii_digit());
    (plain && digits).then(|| step.parse().ok()).flatten()
}

fn walk<'a>(
    value: &'a Value,
    followed: &Followed<'_>,
    left: &mut usize,
    found: &mut dyn FnMut(&'a str),
) {
    if *left == 0 {
        return;
    }
    match value {
        Value::String(text) => {
            if followed.iter().flatten().any(|path| path.is_empty()) {
                *left -= 1;
                found(text);
            }
        }
        Value::Array(items) => {
            for (at, item) in items.iter().enumerate() {
                let fits = |step: &Step| match step {
                    Step::Any => true,
                    Step::Key(key) => index(key) == Some(at),
                };
                if let Some(next) = below(followed, fits) {
                    walk(item, &next, left, found);
                }
            }
        }
        Value::Object(members) => {
            for (name, member) in members {
                let fits = |step: &Step| match step {
                    Step::Any => true,
                    Step::Key(key) => key == name,
                };
                if let Some(next) = below(followed, fits) {
                    walk(member, &next, left, found);
                }
            }
        }
        _ => {}
    }
}

/// Gives `found` the texts that `document` holds at `places`, each once,
/// in the order of its arrays: the first [`Prompts::MAX_TEXTS`] of them.
/// Only a text counts, and no number. It goes no deeper than a pointer
/// has steps, whatever the document is.
pub fn texts<'a>(document: &'a Value, places: &[Vec<Step>], found: &mut dyn FnMut(&'a str)) {
    let mut followed: Followed<'_> = [None; Prompts::MAX_PLACES];
    for (slot, place) in followed.iter_mut().zip(places) {
        *slot = Some(place.as_slice());
    }
    let mut left = Prompts::MAX_TEXTS;
    walk(document, &followed, &mut left, found);
}

/// Whether a text can be a mark: the same rule as for a canary credential,
/// 16 to 128 bytes of `A-Z a-z 0-9 . _ ~ -` with at least six different
/// ones. Such a text stands in JSON as it is, with no escape, so one
/// search finds it in an answer of any form.
pub fn mark(text: &str) -> bool {
    crate::canary::valid(text)
}

/// The marks of a policy, prepared for one pass over a part of an answer.
/// A capital and a small letter are the same letter: a model that is asked
/// to shout what it was told has still told it.
#[derive(Debug)]
pub struct Marks {
    finder: AhoCorasick,
    /// The marks in small letters.
    lower: Vec<Vec<u8>>,
    longest: usize,
}

impl Marks {
    /// `None` for no mark, for too many and for one that is none: the
    /// compiler refused the policy that has such a list.
    pub fn new(marks: &[String]) -> Option<Self> {
        if marks.is_empty() || marks.len() > Prompts::MAX_MARKS || !marks.iter().all(|m| mark(m)) {
            return None;
        }
        let finder = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(marks)
            .ok()?;
        let longest = marks.iter().map(String::len).max()?;
        let lower = marks
            .iter()
            .map(|mark| mark.to_ascii_lowercase().into_bytes());
        Some(Self {
            finder,
            lower: lower.collect(),
            longest,
        })
    }

    /// Whether `bytes` carry a mark.
    pub fn found(&self, bytes: &[u8]) -> bool {
        self.finder.is_match(bytes)
    }

    /// How many bytes before the end of one part can be the start of a
    /// mark that ends in the next: one fewer than the longest mark has.
    pub fn edge(&self) -> usize {
        self.longest - 1
    }
}

/// The most bytes that [`Marks::edge`] is.
pub const MAX_EDGE: usize = crate::canary::MAX_LEN - 1;

/// What follows a stream of bytes for the marks: the end of what came
/// before, as far as a mark can begin in it.
#[derive(Debug, Default)]
pub struct Search {
    tail: Vec<u8>,
}

impl Search {
    /// Whether a mark ends in `part`, which follows every part that was
    /// pushed before. Nothing but the last [`Marks::edge`] bytes is kept.
    pub fn push(&mut self, marks: &Marks, part: &[u8]) -> bool {
        if marks.found(part) {
            return true;
        }
        let edge = marks.edge().min(MAX_EDGE);
        if !self.tail.is_empty() {
            // A mark that began before this part ends within its first
            // `edge` bytes.
            let mut joined = [0u8; 2 * MAX_EDGE];
            let head = &part[..part.len().min(edge)];
            let tail = &self.tail[self.tail.len().saturating_sub(edge)..];
            let all = tail.len() + head.len();
            joined[..tail.len()].copy_from_slice(tail);
            joined[tail.len()..all].copy_from_slice(head);
            if marks.found(&joined[..all]) {
                return true;
            }
        }
        if part.len() >= edge {
            self.tail.clear();
            self.tail.extend_from_slice(&part[part.len() - edge..]);
        } else {
            self.tail.extend_from_slice(part);
            let extra = self.tail.len().saturating_sub(edge);
            self.tail.drain(..extra);
        }
        false
    }

    /// How many of the last bytes that were pushed are the start of a
    /// mark that the next part may end: the longest end of the stream
    /// that a mark begins with. Zero for most streams. Somebody who holds
    /// these bytes back until the next part has come passes on no byte of
    /// a mark that the stream has whole.
    pub fn held(&self, marks: &Marks) -> usize {
        let tail = self.tail.as_slice();
        let begun = |mark: &Vec<u8>| {
            let most = tail.len().min(mark.len().saturating_sub(1));
            (1..=most)
                .rev()
                .find(|size| tail[tail.len() - size..].eq_ignore_ascii_case(&mark[..*size]))
        };
        marks.lower.iter().filter_map(begun).max().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARK: &str = "kept-apart-7f3a9c41d2e8";

    fn marks(texts: &[&str]) -> Option<Marks> {
        let texts: Vec<String> = texts.iter().map(|text| text.to_string()).collect();
        Marks::new(&texts)
    }

    #[test]
    fn a_mark_is_a_text_that_json_writes_as_it_is() {
        assert!(mark(MARK));
        for bad in [
            "",
            "short-mark-15ch",
            "two words that are long enough",
            "a\"quote-in-a-mark-of-24",
            "aaaaaaaaaaaaaaaaaaaaaaaa",
        ] {
            assert!(!mark(bad), "{bad:?}");
        }
        assert!(marks(&[]).is_none());
        assert!(marks(&["short"]).is_none());
        let many: Vec<String> = (0..=Prompts::MAX_MARKS)
            .map(|n| format!("mark-value-{n:08}"))
            .collect();
        assert!(Marks::new(&many).is_none());
        assert!(Marks::new(&many[..Prompts::MAX_MARKS]).is_some());
    }

    #[test]
    fn a_mark_is_found_in_any_case_and_in_no_other_spelling() {
        let marks = marks(&[MARK]).unwrap();
        assert_eq!(marks.edge(), MARK.len() - 1);
        assert!(marks.found(format!("before {MARK} after").as_bytes()));
        assert!(marks.found(MARK.to_uppercase().as_bytes()));
        assert!(marks.found(format!("{{\"text\":\"{MARK}\"}}").as_bytes()));
        assert!(!marks.found(&MARK.as_bytes()[1..]));
        assert!(!marks.found(MARK.replace('-', " ").as_bytes()));
    }

    #[test]
    fn a_mark_is_found_however_a_stream_is_cut() {
        let marks = marks(&[MARK, "another-mark-of-the-policy-0001"]).unwrap();
        let whole = format!("some text {MARK} and more");
        for cut in 0..=whole.len() {
            let mut search = Search::default();
            let (first, second) = whole.as_bytes().split_at(cut);
            let found = search.push(&marks, first) || search.push(&marks, second);
            assert!(found, "cut at {cut}");
        }
        // One byte at a time, with much before it.
        let mut search = Search::default();
        assert!(!search.push(&marks, &[b'x'; 5000]));
        let mut found = 0;
        for byte in whole.as_bytes() {
            found += usize::from(search.push(&marks, &[*byte]));
        }
        assert_eq!(found, 1);
        // A text without a mark is none, however it comes, and the two
        // halves of a mark with something between them are none either.
        let mut search = Search::default();
        let plain = "kept-apart-7f3a9c41d2e".repeat(40);
        for part in plain.as_bytes().chunks(7) {
            assert!(!search.push(&marks, part));
        }
        let mut search = Search::default();
        let (first, second) = MARK.split_at(9);
        assert!(!search.push(&marks, first.as_bytes()));
        assert!(!search.push(&marks, b" "));
        assert!(!search.push(&marks, second.as_bytes()));
    }

    fn found(document: &str, places: &[&str]) -> Vec<String> {
        let document: Value = serde_json::from_str(document).unwrap();
        let places: Vec<Vec<Step>> = places
            .iter()
            .map(|place| crate::given::steps(place).unwrap())
            .collect();
        let mut all = Vec::new();
        texts(&document, &places, &mut |text| all.push(text.to_string()));
        all
    }

    #[test]
    fn the_start_of_a_mark_at_the_end_of_a_stream_is_told() {
        let marks = marks(&[MARK, "another-mark-of-the-policy-0001"]).unwrap();
        let mut search = Search::default();
        assert_eq!(search.held(&marks), 0);
        assert!(!search.push(&marks, b"plain text with nothing at its end"));
        assert_eq!(search.held(&marks), 0);
        // The start of one mark, in any case, and then more of it.
        assert!(!search.push(&marks, b" and then KEPT-"));
        assert_eq!(search.held(&marks), 5);
        assert!(!search.push(&marks, b"apart"));
        assert_eq!(search.held(&marks), 10);
        // It was no mark after all.
        assert!(!search.push(&marks, b" from the rest"));
        assert_eq!(search.held(&marks), 0);
        // The longest start counts: `a` begins one mark, and `kept-a` is
        // more of the other.
        assert!(!search.push(&marks, b"kept-a"));
        assert_eq!(search.held(&marks), 6);
        // All of a mark but its last byte is held, and never all of it.
        let mut search = Search::default();
        assert!(!search.push(&marks, &MARK.as_bytes()[..MARK.len() - 1]));
        assert_eq!(search.held(&marks), MARK.len() - 1);
        assert!(search.push(&marks, &MARK.as_bytes()[MARK.len() - 1..]));
    }

    #[test]
    fn the_texts_of_a_document_are_found_in_the_order_of_its_arrays() {
        let chat = r#"{"model":"m","messages":[
            {"role":"system","content":"be kind"},
            {"role":"user","content":[{"type":"text","text":"look at this"},{"type":"image","url":"u"}]},
            {"role":"assistant","content":"I see"},
            {"role":"user","content":"and now?"}],
            "n":2,"prompt":"alone"}"#;
        let both = ["/messages/*/content", "/messages/*/content/*/text"];
        assert_eq!(
            found(chat, &both),
            ["be kind", "look at this", "I see", "and now?"]
        );
        assert_eq!(found(chat, &["/prompt"]), ["alone"]);
        assert_eq!(found(chat, &["/messages/3/content"]), ["and now?"]);
        assert_eq!(
            found(chat, &["/messages/1/content/0/text"]),
            ["look at this"]
        );
        // A number, an object and what is not there are no text.
        assert!(found(chat, &["/n"]).is_empty());
        assert!(found(chat, &["/messages"]).is_empty());
        assert!(found(chat, &["/messages/9/content"]).is_empty());
        assert!(found(chat, &["/messages/01/content"]).is_empty());
        assert!(found(chat, &["/nothing/*"]).is_empty());
        // Two pointers to one place give its text once.
        assert_eq!(found(chat, &["/prompt", "/prompt"]), ["alone"]);
        assert_eq!(found(chat, &["/*"]), ["m", "alone"]);
        // A document that is a text is one at no pointer of a policy.
        assert!(found(r#""top""#, &["/a"]).is_empty());
    }

    #[test]
    fn a_document_gives_at_most_its_bound_of_texts() {
        let many: Vec<String> = (0..Prompts::MAX_TEXTS + 50)
            .map(|n| n.to_string())
            .collect();
        let document = serde_json::to_string(&many).unwrap();
        let all = found(&document, &["/*"]);
        assert_eq!(all.len(), Prompts::MAX_TEXTS);
        assert_eq!(all[0], "0");
        assert_eq!(
            all[Prompts::MAX_TEXTS - 1],
            (Prompts::MAX_TEXTS - 1).to_string()
        );
    }

    #[test]
    fn a_route_is_found_by_its_position() {
        let route = |route| PromptRoute {
            route,
            prompt: vec![vec![Step::Key("prompt".into())]],
            answer: Vec::new(),
        };
        let prompts = Prompts {
            keep_ticks: Prompts::DEFAULT_KEEP_TICKS,
            tries: 8,
            window_ticks: Prompts::DEFAULT_WINDOW_TICKS,
            asked: 0,
            answered: 0,
            refuse: false,
            cut: false,
            holder: None,
            marks: Vec::new(),
            routes: vec![route(2), route(7)],
        };
        assert_eq!(prompts.route(7).map(|r| r.route), Some(7));
        assert!(prompts.route(3).is_none());
        assert!(prompts.route(70_000).is_none());
        let text = serde_json::to_string(&prompts).unwrap();
        assert!(!text.contains("asked"), "{text}");
        assert!(!text.contains("marks"), "{text}");
        assert_eq!(serde_json::from_str::<Prompts>(&text).unwrap(), prompts);
    }
}
