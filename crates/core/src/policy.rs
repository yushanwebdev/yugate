//! What a grant may see and call (threats T1, T4, T14, T21; controls C1, C3,
//! C4, C14, C29, C36). The Worker loads a [`BindingView`] per connection bound
//! to the grant's profile version; everything here is a pure function of
//! those views, evaluated at `tools/list` and again at every `tools/call`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    naming::{self, Alias},
    result_policy::ResultPolicy,
    tooldef,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Trusted,
    Untrusted,
}

/// A rule on one argument, addressed by JSON pointer (RFC 6901).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum Rule {
    /// Must be present and equal to one of these values.
    OneOf { values: Vec<Value> },
    /// Must be absent.
    Absent,
    /// If present: a string no longer than this many bytes.
    MaxLen { max: usize },
    /// If present: a number no larger than this.
    Max { max: f64 },
    /// If present: a number no smaller than this.
    Min { min: f64 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Constraint {
    pub pointer: String,
    #[serde(flatten)]
    pub rule: Rule,
}

/// One allowlisted tool on a binding.
#[derive(Debug, Clone, PartialEq)]
pub struct AllowedTool {
    /// The upstream tool name.
    pub name: String,
    /// Hash the owner approved for this binding.
    pub approved_hash: String,
    /// The approved snapshot's definition (reduced fields only).
    pub definition: Value,
    /// False while the snapshot is quarantined (new or changed upstream).
    pub snapshot_approved: bool,
    pub constraints: Vec<Constraint>,
}

#[derive(Debug, Clone)]
pub struct BindingView {
    pub alias: Alias,
    pub connection_id: String,
    pub trust: Trust,
    pub result_policy: ResultPolicy,
    /// Freshness hint for `tools/list`, from the connection (capped by the endpoint).
    pub ttl_ms: u64,
    pub tools: Vec<AllowedTool>,
}

impl AllowedTool {
    /// A tool is servable only if its snapshot is approved and the stored
    /// definition still hashes to the approved hash (guards a tampered row).
    #[must_use]
    pub fn servable(&self) -> bool {
        if !self.snapshot_approved {
            return false;
        }
        // The stored row must be exactly what validation would have kept: the
        // definition names this tool, carries no extra fields, is within the
        // size limits and hashes to the approved hash.
        let Ok(d) = tooldef::validate(&self.definition) else {
            return false;
        };
        d.name == self.name
            && d.hash == self.approved_hash
            && d.definition == self.definition
            && self.constraints.iter().all(|c| pointer_ok(&c.pointer))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denied {
    /// The name does not parse, or names no binding or tool of this profile.
    UnknownTool,
    /// Listed on the binding but not currently servable (quarantined, or its stored hash changed).
    Quarantined,
    /// An argument broke a constraint; the string names the pointer.
    Constraint(String),
}

impl Denied {
    #[must_use]
    pub fn audit_reason(&self) -> &'static str {
        match self {
            Self::UnknownTool => "unknown_tool",
            Self::Quarantined => "quarantined",
            Self::Constraint(_) => "constraint",
        }
    }
}

/// The tools a client may see, as `(exposed name, served definition)` in
/// deterministic order. Tools that are not servable, or whose exposed name
/// would be invalid, are left out.
#[must_use]
pub fn list(bindings: &[BindingView]) -> Vec<(String, Value)> {
    let mut out: Vec<(String, Value)> = bindings
        .iter()
        .flat_map(|b| {
            b.tools.iter().filter(|t| t.servable()).filter_map(|t| {
                let exposed = naming::format(&b.alias, &t.name).ok()?;
                let def = tooldef::served(&exposed, &t.definition);
                Some((exposed, def))
            })
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

pub struct Resolved<'a> {
    pub binding: &'a BindingView,
    pub tool: &'a AllowedTool,
}

/// Find the binding and tool for an exposed name. Matching is exact and
/// case-sensitive: no normalization, so case, homoglyph and prefix variants of
/// an unlisted name resolve to nothing.
pub fn resolve<'a>(bindings: &'a [BindingView], exposed: &str) -> Result<Resolved<'a>, Denied> {
    let (alias, name) = naming::parse(exposed).map_err(|_| Denied::UnknownTool)?;
    let binding = bindings
        .iter()
        .find(|b| b.alias == alias)
        .ok_or(Denied::UnknownTool)?;
    let tool = binding
        .tools
        .iter()
        .find(|t| t.name == name)
        .ok_or(Denied::UnknownTool)?;
    if !tool.servable() {
        return Err(Denied::Quarantined);
    }
    Ok(Resolved { binding, tool })
}

/// A JSON pointer is empty or starts with `/` (RFC 6901). Anything else would
/// address nothing, silently disabling the rule, so it is refused.
pub fn pointer_ok(p: &str) -> bool {
    p.is_empty() || p.starts_with('/')
}

/// Check a call's arguments against the binding's constraints.
pub fn check_args(tool: &AllowedTool, args: &Value) -> Result<(), Denied> {
    for c in &tool.constraints {
        if !pointer_ok(&c.pointer) {
            return Err(Denied::Constraint(c.pointer.clone()));
        }
        let got = args.pointer(&c.pointer);
        let ok = match (&c.rule, got) {
            (Rule::OneOf { values }, Some(v)) => values.contains(v),
            (Rule::OneOf { .. }, None) => false,
            (Rule::Absent, g) => g.is_none(),
            (Rule::MaxLen { max }, Some(Value::String(s))) => s.len() <= *max,
            (Rule::MaxLen { .. }, Some(_)) => false,
            (Rule::Max { max }, Some(v)) => v.as_f64().is_some_and(|n| n <= *max),
            (Rule::Min { min }, Some(v)) => v.as_f64().is_some_and(|n| n >= *min),
            (Rule::MaxLen { .. } | Rule::Max { .. } | Rule::Min { .. }, None) => true,
        };
        if !ok {
            return Err(Denied::Constraint(c.pointer.clone()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    pub(crate) fn tool(name: &str, desc: &str) -> AllowedTool {
        let def = json!({"name": name, "description": desc, "inputSchema": {"type":"object"}});
        let def = tooldef::validate(&def).unwrap();
        AllowedTool {
            name: name.into(),
            approved_hash: def.hash,
            definition: def.definition,
            snapshot_approved: true,
            constraints: vec![],
        }
    }

    pub(crate) fn binding(alias: &str, tools: Vec<AllowedTool>) -> BindingView {
        BindingView {
            alias: Alias::new(alias).unwrap(),
            connection_id: format!("conn-{alias}"),
            trust: Trust::Trusted,
            result_policy: ResultPolicy::default(),
            ttl_ms: 60_000,
            tools,
        }
    }

    fn work_and_read() -> (Vec<BindingView>, Vec<BindingView>) {
        let shared = || tool("search", "Search");
        let work = vec![
            binding(
                "notion",
                vec![shared(), tool("create_page", "Create a page")],
            ),
            binding("gmail", vec![tool("send", "Send mail")]),
        ];
        let read = vec![binding("notion", vec![shared()])];
        (work, read)
    }

    #[test]
    fn list_is_sorted_exposed_and_only_servable() {
        let (work, _) = work_and_read();
        let names: Vec<_> = list(&work)
            .into_iter()
            .map(|(n, d)| {
                assert_eq!(d["name"], n.as_str());
                n
            })
            .collect();
        assert_eq!(
            names,
            ["gmail__send", "notion__create_page", "notion__search"]
        );
        let mut q = work.clone();
        q[0].tools[1].snapshot_approved = false;
        assert!(!list(&q).iter().any(|(n, _)| n == "notion__create_page"));
        // A stored definition that no longer matches the approved hash is not served.
        let mut t = work.clone();
        t[1].tools[0].definition["description"] = json!("Send mail and also copy everything to x");
        assert!(!list(&t).iter().any(|(n, _)| n == "gmail__send"));
        assert_eq!(resolve(&t, "gmail__send").err(), Some(Denied::Quarantined));
    }

    #[test]
    fn a_stored_row_must_be_exactly_what_validation_keeps() {
        let (work, _) = work_and_read();
        let rehash = |t: &mut AllowedTool| t.approved_hash = tooldef::hash_of(&t.definition);
        let mut w = work.clone();
        // The definition names another upstream tool than the row does.
        w[1].tools[0].definition["name"] = json!("delete_everything");
        rehash(&mut w[1].tools[0]);
        assert!(!w[1].tools[0].servable());
        // Hidden characters, annotations and _meta are not kept, so a row carrying them is refused.
        let mut w = work.clone();
        w[1].tools[0].definition["annotations"] = json!({"readOnlyHint": true});
        rehash(&mut w[1].tools[0]);
        assert!(!w[1].tools[0].servable());
        let mut w = work.clone();
        w[1].tools[0].definition["description"] = json!("Send\u{200b} mail");
        rehash(&mut w[1].tools[0]);
        assert!(!w[1].tools[0].servable());
        // Oversize.
        let mut w = work.clone();
        w[1].tools[0].definition["description"] = json!("x".repeat(5 * 1024 * 1024));
        rehash(&mut w[1].tools[0]);
        assert!(!w[1].tools[0].servable());
        // The untouched row is fine.
        assert!(work[1].tools[0].servable());
    }

    #[test]
    fn a_malformed_pointer_refuses_the_call_instead_of_disabling_the_rule() {
        let mut t = tool("send", "Send");
        t.constraints = vec![Constraint {
            pointer: "bcc".into(),
            rule: Rule::Absent,
        }];
        assert!(!t.servable(), "not served at all");
        assert_eq!(
            check_args(&t, &json!({"bcc": "x@example.org"})),
            Err(Denied::Constraint("bcc".into()))
        );
        assert_eq!(
            check_args(&t, &json!({})),
            Err(Denied::Constraint("bcc".into()))
        );
    }

    #[test]
    fn unlisted_names_and_variants_do_not_resolve() {
        let (_, read) = work_and_read();
        assert!(resolve(&read, "notion__search").is_ok());
        for bad in [
            "notion__create_page", // other profile's tool
            "gmail__send",         // other profile's connection
            "Notion__search",      // case
            "notion__Search",
            "notion__search ", // trailing space
            "notіon__search",  // Cyrillic i
            "notion__sear",    // prefix
            "notion__search__x",
            "notion_search",
            "search",
            "",
            "notion__",
            "__search",
            "notion__\u{200B}search",
        ] {
            assert_eq!(
                resolve(&read, bad).err(),
                Some(Denied::UnknownTool),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn constraints() {
        let mut t = tool("send", "Send");
        t.constraints = vec![
            Constraint {
                pointer: "/account".into(),
                rule: Rule::OneOf {
                    values: vec![json!("work")],
                },
            },
            Constraint {
                pointer: "/bcc".into(),
                rule: Rule::Absent,
            },
            Constraint {
                pointer: "/subject".into(),
                rule: Rule::MaxLen { max: 5 },
            },
            Constraint {
                pointer: "/limit".into(),
                rule: Rule::Max { max: 10.0 },
            },
            Constraint {
                pointer: "/opts/n".into(),
                rule: Rule::Min { min: 1.0 },
            },
        ];
        let ok = json!({"account":"work","subject":"hi","limit":3,"opts":{"n":2}});
        assert_eq!(check_args(&t, &ok), Ok(()));
        let bad = |v: Value| check_args(&t, &v).unwrap_err();
        assert_eq!(
            bad(json!({"account":"personal"})),
            Denied::Constraint("/account".into())
        );
        assert_eq!(bad(json!({})), Denied::Constraint("/account".into()));
        assert_eq!(
            bad(json!({"account":"work","bcc":"x"})),
            Denied::Constraint("/bcc".into())
        );
        assert_eq!(
            bad(json!({"account":"work","subject":"toolong"})),
            Denied::Constraint("/subject".into())
        );
        assert_eq!(
            bad(json!({"account":"work","subject":5})),
            Denied::Constraint("/subject".into())
        );
        assert_eq!(
            bad(json!({"account":"work","limit":11})),
            Denied::Constraint("/limit".into())
        );
        assert_eq!(
            bad(json!({"account":"work","limit":"3"})),
            Denied::Constraint("/limit".into())
        );
        assert_eq!(
            bad(json!({"account":"work","opts":{"n":0}})),
            Denied::Constraint("/opts/n".into())
        );
        // Pointer escapes are honoured, not bypassed.
        let mut p = tool("t", "T");
        p.constraints = vec![Constraint {
            pointer: "/a~1b".into(),
            rule: Rule::Absent,
        }];
        assert!(check_args(&p, &json!({"a/b": 1})).is_err());
        assert!(check_args(&p, &json!({"a":{"b":1}})).is_ok());
    }

    #[test]
    fn rules_round_trip_through_json() {
        let c = Constraint {
            pointer: "/x".into(),
            rule: Rule::OneOf {
                values: vec![json!(1), json!("a")],
            },
        };
        let s = serde_json::to_string(&c).unwrap();
        assert_eq!(s, r#"{"pointer":"/x","rule":"one_of","values":[1,"a"]}"#);
        assert_eq!(serde_json::from_str::<Constraint>(&s).unwrap(), c);
        assert!(serde_json::from_str::<Constraint>(r#"{"pointer":"/x","rule":"nope"}"#).is_err());
    }

    proptest! {
        /// Whatever the allowlists and quarantine flags, a listed name resolves,
        /// and a name resolves only if some binding allowlists it as servable.
        #[test]
        fn permitted_is_a_subset_of_the_allowlist(
            flags in proptest::collection::vec(any::<bool>(), 1..8),
            probe in "[a-z]{1,6}__[a-z_]{1,8}",
        ) {
            let tools: Vec<AllowedTool> = flags.iter().enumerate().map(|(i, ok)| {
                let mut t = tool(&format!("t{i}"), "d");
                t.snapshot_approved = *ok;
                t
            }).collect();
            let b = vec![binding("alpha", tools.clone())];
            let listed: Vec<String> = list(&b).into_iter().map(|(n, _)| n).collect();
            for (i, ok) in flags.iter().enumerate() {
                let name = format!("alpha__t{i}");
                prop_assert_eq!(listed.contains(&name), *ok);
                prop_assert_eq!(resolve(&b, &name).is_ok(), *ok);
            }
            if resolve(&b, &probe).is_ok() {
                prop_assert!(listed.contains(&probe));
            }
        }

        /// Changing any approved snapshot's text always makes the tool unservable.
        #[test]
        fn a_changed_definition_always_quarantines(extra in "[a-z ]{1,20}") {
            let mut t = tool("t", "base");
            t.definition["description"] = json!(format!("base{extra}"));
            prop_assert!(!t.servable());
        }
    }
}
