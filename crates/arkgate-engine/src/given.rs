//! Given objects: which objects the application gave to which
//! client, read from its answers. Experimental.
//!
//! An application says whose an object is by listing it: the answer to
//! "my orders" names the orders of the client that asked. A route of the
//! policy says where in such an answer the IDs stand, and a route with the
//! role `object` says which kind of object its ID names. A client that
//! asks for an object that the application gave to another client, and not
//! to it, asks for something that nothing told it of.
//!
//! This module has what a compiled policy holds, the limits that the
//! compiler enforces, and the one thing that the compiler and the proxy
//! both need: the steps of a pointer into an answer.

use serde::{Deserialize, Serialize};

/// The `given` node of the `behavior` block, with the routes that give
/// objects and the routes that ask for them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Given {
    /// How long an object stays with its holders after an answer last
    /// gave it, in ticks of 100 ms.
    pub keep_ticks: u32,
    /// The slots of the table, 16 bytes each.
    pub slots: u32,
    /// The most bytes of one answer that are read.
    pub max_bytes: u32,
    /// The kinds of object, by name and sorted. A route names a kind by
    /// its place here. The name is hashed with every ID, so a table
    /// outlives a policy that adds or removes a kind.
    pub kinds: Vec<String>,
    /// What tells one client from another when a request has no subject
    /// of a verified token. Without it that is the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder: Option<Holder>,
    /// The routes that give or ask, by their position in the policy,
    /// ascending.
    pub routes: Vec<GivenRoute>,
}

/// Where a request says which session it is of. The value is hashed with
/// the key of the process and kept nowhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Holder {
    /// The value of a cookie with this name.
    Cookie(String),
    /// The value of a request header with this name, in small letters.
    Header(String),
}

/// What one route has to do with the objects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GivenRoute {
    /// The position of the route in the policy.
    pub route: u16,
    /// The kind of object that the `id` of the route names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asks: Option<u8>,
    /// Where the answers of the route name objects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gives: Vec<Gives>,
}

/// One place of an answer that names objects of one kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gives {
    pub kind: u8,
    /// The way from the top of the JSON document to an ID.
    pub path: Vec<Step>,
}

/// One step of the way to an ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Step {
    /// Every element of an array, or every value of an object.
    Any,
    /// The member of an object with this name, or the element of an array
    /// at this index.
    Key(String),
}

impl Given {
    /// The bytes of one slot of the table.
    pub const SLOT_BYTES: u64 = 16;
    pub const MIN_MEMORY_MIB: u32 = 1;
    pub const MAX_MEMORY_MIB: u32 = 1024;
    pub const DEFAULT_MEMORY_MIB: u32 = 16;
    /// One minute.
    pub const MIN_KEEP_TICKS: u32 = 600;
    /// 168 hours.
    pub const MAX_KEEP_TICKS: u32 = 7 * 24 * 36_000;
    /// 24 hours.
    pub const DEFAULT_KEEP_TICKS: u32 = 24 * 36_000;
    pub const MIN_BYTES: u32 = 1024;
    pub const MAX_BYTES: u32 = 4 * 1024 * 1024;
    pub const DEFAULT_BYTES: u32 = 256 * 1024;
    /// The most kinds of a policy, and the most bytes of the name of one.
    pub const MAX_KINDS: usize = 16;
    pub const MAX_KIND: usize = 32;
    /// The most `gives` nodes of one route.
    pub const MAX_GIVES: usize = 4;
    /// The most steps of a pointer, and the most bytes of one step.
    pub const MAX_STEPS: usize = 8;
    pub const MAX_STEP: usize = 64;
    /// The most IDs that one answer gives. An answer with more gives the
    /// first of them.
    pub const MAX_IDS: usize = 1024;
    /// The most bytes of an ID, as a request names one.
    pub const MAX_ID: usize = 128;
    /// The most bytes of the value that says which session a request is
    /// of. A longer one is not read, and the address is the holder.
    pub const MAX_HOLDER: usize = 4096;
    /// The most routes that give or ask.
    pub const MAX_ROUTES: usize = 256;

    /// What the route at `route` of the policy has to do with the objects.
    pub fn route(&self, route: usize) -> Option<&GivenRoute> {
        let route = u16::try_from(route).ok()?;
        let at = self.routes.binary_search_by_key(&route, |r| r.route).ok()?;
        self.routes.get(at)
    }

    /// The name of a kind.
    pub fn kind(&self, kind: u8) -> Option<&str> {
        self.kinds.get(usize::from(kind)).map(String::as_str)
    }
}

/// The steps of a pointer such as `/items/*/id`: a JSON Pointer, RFC 6901,
/// in which a step that is `*` alone means every element. `~1` is a `/`
/// and `~0` is a `~`, as in the standard, so a member that is named `*`
/// cannot be pointed at, and none has to be.
pub fn steps(pointer: &str) -> Result<Vec<Step>, &'static str> {
    let Some(rest) = pointer.strip_prefix('/') else {
        return Err("a pointer starts with `/`, as in `/items/*/id`");
    };
    let mut steps = Vec::new();
    for part in rest.split('/') {
        if steps.len() == Given::MAX_STEPS {
            return Err("a pointer has at most 8 steps");
        }
        if part == "*" {
            steps.push(Step::Any);
            continue;
        }
        let mut name = String::with_capacity(part.len());
        let mut chars = part.chars();
        while let Some(c) = chars.next() {
            if c != '~' {
                name.push(c);
                continue;
            }
            match chars.next() {
                Some('0') => name.push('~'),
                Some('1') => name.push('/'),
                _ => return Err("a `~` in a pointer is followed by `0` or `1`"),
            }
        }
        if name.is_empty() || name.len() > Given::MAX_STEP {
            return Err("a step of a pointer has 1 to 64 bytes");
        }
        if name.chars().any(char::is_control) {
            return Err("a step of a pointer has no control character");
        }
        steps.push(Step::Key(name));
    }
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> Step {
        Step::Key(name.into())
    }

    #[test]
    fn a_pointer_is_read_as_its_steps() {
        assert_eq!(steps("/id"), Ok(vec![key("id")]));
        assert_eq!(
            steps("/items/*/id"),
            Ok(vec![key("items"), Step::Any, key("id")])
        );
        assert_eq!(steps("/*"), Ok(vec![Step::Any]));
        assert_eq!(steps("/0/id"), Ok(vec![key("0"), key("id")]));
        assert_eq!(steps("/a~1b/c~0d"), Ok(vec![key("a/b"), key("c~d")]));
        // A star inside a name is a part of the name.
        assert_eq!(steps("/a*"), Ok(vec![key("a*")]));
        let most = "/a".repeat(Given::MAX_STEPS);
        assert_eq!(steps(&most).map(|steps| steps.len()), Ok(8));
        let name = "n".repeat(Given::MAX_STEP);
        assert_eq!(steps(&format!("/{name}")), Ok(vec![key(&name)]));
    }

    #[test]
    fn what_is_no_pointer_is_refused() {
        for bad in ["", "id", "/", "//id", "/id/", "/a~", "/a~2", "/a\u{7}"] {
            assert!(steps(bad).is_err(), "{bad:?}");
        }
        assert!(steps(&"/a".repeat(Given::MAX_STEPS + 1)).is_err());
        assert!(steps(&format!("/{}", "n".repeat(Given::MAX_STEP + 1))).is_err());
    }

    #[test]
    fn a_route_is_found_by_its_position() {
        let route = |route: u16| GivenRoute {
            route,
            asks: Some(0),
            gives: Vec::new(),
        };
        let given = Given {
            keep_ticks: Given::DEFAULT_KEEP_TICKS,
            slots: 1024,
            max_bytes: Given::DEFAULT_BYTES,
            kinds: vec!["order".into()],
            holder: None,
            routes: vec![route(1), route(4), route(9)],
        };
        assert_eq!(given.route(4).map(|r| r.route), Some(4));
        assert_eq!(given.route(5), None);
        assert_eq!(given.route(70_000), None);
        assert_eq!(given.kind(0), Some("order"));
        assert_eq!(given.kind(1), None);
    }
}
