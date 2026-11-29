//! Tool naming across connections (threat T14, control C29).
//!
//! A tool exposed to clients is named `alias__tool`:
//! - `alias` is fixed per connection, matches `[a-z][a-z0-9-]{0,15}`, and never
//!   changes (re-pointing a connection means a new alias);
//! - `tool` is the upstream tool name, limited to `[A-Za-z0-9_-]`;
//! - the whole name is at most 64 characters;
//! - names that break a rule are rejected, never truncated or rewritten.
//!
//! Because an alias can't contain `_`, the first `__` in an exposed name is
//! always the boundary, so `parse(format(a, t)) == (a, t)` and `format` is
//! injective. Both properties are tested below.

use std::fmt;

pub const MAX_EXPOSED_LEN: usize = 64;
pub const MAX_ALIAS_LEN: usize = 16;
pub const SEPARATOR: &str = "__";

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Alias(String);

impl Alias {
    pub fn new(s: &str) -> Result<Self, NameError> {
        let mut chars = s.chars();
        let ok = match chars.next() {
            Some(c) if c.is_ascii_lowercase() => {
                s.len() <= MAX_ALIAS_LEN
                    && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            }
            _ => false,
        };
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(NameError::BadAlias)
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    /// The alias does not match `[a-z][a-z0-9-]{0,15}`.
    BadAlias,
    /// The upstream tool name is empty or uses characters outside `[A-Za-z0-9_-]`.
    BadToolChars,
    /// `alias__tool` would exceed 64 characters.
    TooLong,
    /// An exposed name has no `__` separator.
    NoSeparator,
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadAlias => "alias must match [a-z][a-z0-9-]{0,15}",
            Self::BadToolChars => "upstream tool name must be non-empty [A-Za-z0-9_-]",
            Self::TooLong => "exposed tool name would exceed 64 characters",
            Self::NoSeparator => "exposed tool name has no alias separator",
        })
    }
}

fn valid_tool_chars(tool: &str) -> bool {
    !tool.is_empty()
        && tool
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Build the name clients see for `tool` on the connection called `alias`.
pub fn format(alias: &Alias, tool: &str) -> Result<String, NameError> {
    if !valid_tool_chars(tool) {
        return Err(NameError::BadToolChars);
    }
    let len = alias.0.len() + SEPARATOR.len() + tool.len();
    if len > MAX_EXPOSED_LEN {
        return Err(NameError::TooLong);
    }
    Ok(format!("{}{SEPARATOR}{tool}", alias.0))
}

/// Split an exposed name back into its alias and upstream tool name.
/// Applies the same rules as [`format`], so anything `format` would refuse
/// is refused here too.
pub fn parse(exposed: &str) -> Result<(Alias, &str), NameError> {
    if exposed.len() > MAX_EXPOSED_LEN {
        return Err(NameError::TooLong);
    }
    let (alias, tool) = exposed
        .split_once(SEPARATOR)
        .ok_or(NameError::NoSeparator)?;
    let alias = Alias::new(alias)?;
    if !valid_tool_chars(tool) {
        return Err(NameError::BadToolChars);
    }
    Ok((alias, tool))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn alias() -> impl Strategy<Value = Alias> {
        "[a-z][a-z0-9-]{0,15}".prop_map(|s| Alias::new(&s).unwrap())
    }

    fn tool() -> impl Strategy<Value = String> {
        "[A-Za-z0-9_-]{1,50}"
    }

    proptest! {
        #[test]
        fn round_trips(a in alias(), t in tool()) {
            if let Ok(name) = format(&a, &t) {
                let (pa, pt) = parse(&name).unwrap();
                prop_assert_eq!(pa, a);
                prop_assert_eq!(pt, t.as_str());
                prop_assert!(name.len() <= MAX_EXPOSED_LEN);
            }
        }

        #[test]
        fn injective(a1 in alias(), t1 in tool(), a2 in alias(), t2 in tool()) {
            if let (Ok(n1), Ok(n2)) = (format(&a1, &t1), format(&a2, &t2))
                && n1 == n2
            {
                prop_assert_eq!(a1, a2);
                prop_assert_eq!(t1, t2);
            }
        }

        #[test]
        fn rejects_any_disallowed_char(a in alias(), pre in "[a-z]{0,5}", bad in "[^A-Za-z0-9_-]", post in "[a-z]{0,5}") {
            let t = format!("{pre}{bad}{post}");
            prop_assert_eq!(format(&a, &t), Err(NameError::BadToolChars));
        }

        #[test]
        fn parse_never_panics(s in "\\PC{0,80}") {
            let _ = parse(&s);
        }

        #[test]
        fn alias_rejects_uppercase_and_underscore(s in "[a-z]{0,4}[A-Z_][a-z]{0,4}") {
            prop_assert!(Alias::new(&s).is_err());
        }
    }

    #[test]
    fn fixed_cases() {
        let g = Alias::new("gmail-1").unwrap();
        assert_eq!(
            format(&g, "search_threads").unwrap(),
            "gmail-1__search_threads"
        );
        // Upstream names may contain `__`; the first one is still the boundary.
        let (a, t) = parse("gmail-1__a__b").unwrap();
        assert_eq!((a.as_str(), t), ("gmail-1", "a__b"));
        // Dots are legal in MCP tool names but outside C29's charset: rejected.
        assert_eq!(format(&g, "files.list"), Err(NameError::BadToolChars));
        // Homoglyphs and other Unicode are rejected rather than normalized.
        assert_eq!(format(&g, "sеarch"), Err(NameError::BadToolChars));
        assert_eq!(parse("Gmail__x").unwrap_err(), NameError::BadAlias);
        assert_eq!(parse("gmail_x").unwrap_err(), NameError::NoSeparator);
        let long = "a".repeat(64 - "gmail-1__".len());
        assert!(format(&g, &long).is_ok());
        assert_eq!(format(&g, &format!("{long}a")), Err(NameError::TooLong));
        assert_eq!(Alias::new(&"a".repeat(17)), Err(NameError::BadAlias));
    }
}
