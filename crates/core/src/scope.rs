//! Scope handling (endpoint E6). The gateway has one scope, `mcp`. Unknown
//! scopes, including `offline_access`, are ignored, never an error: clients
//! add the scope from a `WWW-Authenticate` challenge on reconnect, and the
//! outcome must be the same grant as before (decisions DD3).

pub const MCP: &str = "mcp";

/// The effective scope for a request: always exactly `mcp`, and whether the
/// request asked for anything we ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveScope {
    pub ignored: Vec<String>,
}

impl EffectiveScope {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        MCP
    }
}

#[must_use]
pub fn effective(requested: Option<&str>) -> EffectiveScope {
    let ignored = requested
        .unwrap_or("")
        .split(' ')
        .filter(|s| !s.is_empty() && *s != MCP)
        .map(str::to_owned)
        .collect();
    EffectiveScope { ignored }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_scopes_are_ignored_not_rejected() {
        assert!(effective(Some("mcp")).ignored.is_empty());
        assert!(effective(None).ignored.is_empty());
        let e = effective(Some("mcp mcp:extra offline_access"));
        assert_eq!(e.ignored, ["mcp:extra", "offline_access"]);
        assert_eq!(e.as_str(), "mcp");
    }
}
