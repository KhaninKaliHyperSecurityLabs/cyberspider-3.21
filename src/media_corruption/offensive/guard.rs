use anyhow::{anyhow, Result};

use crate::spider::scope::Scope;

/// Active media testing is never enabled by the passive flags. The operator must
/// explicitly select an offensive tag, and every URL must still be in scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authorization {
    Passive,
    Authorized,
}

impl Authorization {
    pub fn from_tag(tag: Option<&str>) -> Self {
        match tag {
            Some("media-offensive")
            | Some("media-corruption")
            | Some("offensive")
            | Some("defcon") => Self::Authorized,
            _ => Self::Passive,
        }
    }

    pub fn is_authorized(self) -> bool {
        matches!(self, Self::Authorized)
    }

    pub fn require(self) -> Result<()> {
        if self.is_authorized() {
            Ok(())
        } else {
            Err(anyhow!(
                "active media testing requires --tag media-offensive (authorized scope only)"
            ))
        }
    }

    pub fn require_in_scope(self, scope: &Scope, url: &str) -> Result<()> {
        self.require()?;
        if scope.is_allowed(url) {
            Ok(())
        } else {
            Err(anyhow!("refusing out-of-scope active request: {}", url))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passive_never_authorizes() {
        assert!(Authorization::from_tag(None).require().is_err());
        assert!(Authorization::from_tag(Some("media-check"))
            .require()
            .is_err());
        assert!(Authorization::from_tag(Some("media-offensive"))
            .require()
            .is_ok());
    }

    #[test]
    fn scope_is_enforced() {
        let mut scope = Scope::new();
        scope.add_target("https://example.com").unwrap();
        let auth = Authorization::Authorized;
        assert!(auth
            .require_in_scope(&scope, "https://api.example.com/upload")
            .is_ok());
        assert!(auth
            .require_in_scope(&scope, "https://evil.test/upload")
            .is_err());
    }
}
