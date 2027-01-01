//! Shapes: the `shapes` node of the `behavior` block.

use arkgate_config::model as m;
use arkgate_engine::shapes::{self as ir, Shapes as Limits};

use super::{Compiler, parse_duration_ms};

/// The headers that a request needs for something else. The header of an
/// ingress is taken off every request that came through no ingress, so
/// none of these can be it.
const NEEDED: [&str; 14] = [
    "accept",
    "authorization",
    "connection",
    "content-length",
    "content-type",
    "cookie",
    "forwarded",
    "host",
    "origin",
    "referer",
    "transfer-encoding",
    "upgrade",
    "user-agent",
    "x-forwarded-for",
];

impl Compiler<'_> {
    /// A number of the node within its bounds, or an error and the
    /// default.
    fn shapes_number(&mut self, found: Option<u32>, range: (u32, u32, u32), at: &str) -> u32 {
        let (low, high, default) = range;
        match found {
            None => default,
            Some(value) if (low..=high).contains(&value) => value,
            Some(value) => {
                self.error(at, format!("{value} is outside {low} to {high}"));
                default
            }
        }
    }

    pub(super) fn shapes(&mut self, policy: &m::Policy) -> Option<ir::Shapes> {
        let node = policy.behavior.as_ref()?.shapes.as_ref()?;
        let at = "behavior.shapes";
        let keep_ticks = match node.keep.as_deref().map(parse_duration_ms) {
            None => Limits::DEFAULT_KEEP_TICKS,
            Some(Ok(ms)) => {
                let range = Limits::MIN_KEEP_TICKS..=Limits::MAX_KEEP_TICKS;
                match u32::try_from(ms / 100) {
                    Ok(ticks) if ms % 100 == 0 && range.contains(&ticks) => ticks,
                    _ => {
                        self.error(&format!("{at}.keep"), "`keep` is from 10m to 24h");
                        Limits::DEFAULT_KEEP_TICKS
                    }
                }
            }
            Some(Err(message)) => {
                self.error(&format!("{at}.keep"), message);
                Limits::DEFAULT_KEEP_TICKS
            }
        };
        let many = (Limits::MIN_MANY, Limits::MAX_MANY, Limits::DEFAULT_MANY);
        let many = self.shapes_number(node.many, many, &format!("{at}.many"));
        let share = (Limits::MIN_SHARE, Limits::MAX_SHARE, Limits::DEFAULT_SHARE);
        let share = self.shapes_number(node.share, share, &format!("{at}.share"));
        let header = node.header.as_deref().map(|name| {
            let at = format!("{at}.header");
            let name = self.header_name(name, &at);
            if name.len() > Limits::MAX_HEADER {
                self.error(&at, "the name of a header has at most 64 characters");
            }
            if NEEDED.contains(&name.as_str()) {
                let message = format!(
                    "`{name}` is a header that a request needs: an ingress names the shape of its client in a header of its own"
                );
                self.error(&at, message);
            }
            if policy.trust.is_empty() {
                let message = "the policy has no `trust` block, so no request comes through an ingress and none carries this header";
                self.warning(&at, message);
            }
            name
        });
        let holder = node.holder.as_ref();
        let holder = holder.and_then(|h| self.holder(h, &format!("{at}.holder")));
        let mut listed = Vec::new();
        if node.listed.len() > Limits::MAX_LISTED {
            let message = format!(
                "at most {} shapes are listed, found {}",
                Limits::MAX_LISTED,
                node.listed.len()
            );
            self.error(&format!("{at}.listed"), message);
        }
        for (place, text) in node.listed.iter().enumerate() {
            let at = format!("{at}.listed[{place}]");
            if ir::read(text).is_none() {
                let message = format!(
                    "`{text}` is no shape: a shape is the 16 hex digits of a record, in small letters"
                );
                self.error(&at, message);
            } else if listed.contains(text) {
                self.error(&at, "the shape is listed twice");
            } else {
                listed.push(text.clone());
            }
        }
        listed.sort_unstable();
        Some(ir::Shapes {
            keep_ticks,
            // Both are within what their types hold: the bounds are.
            many: u16::try_from(many).unwrap_or(Limits::DEFAULT_MANY as u16),
            share: u8::try_from(share).unwrap_or(Limits::DEFAULT_SHARE as u8),
            holder,
            header,
            listed,
        })
    }
}
