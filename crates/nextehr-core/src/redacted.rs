use serde::{Deserialize, Serialize};
use std::fmt;

/// Wrapper for PHI-containing values so accidental logging via `Debug` or `Display`
/// never prints raw protected health information.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Redacted<T>(T);

impl<T> Redacted<T> {
    pub fn new(inner: T) -> Self {
        Self(inner)
    }

    pub fn expose(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_PHI]")
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_PHI]")
    }
}

/// Classification of the dataset handled by the deployment/request.
/// Live PHI is strictly blocked from reaching any LLM provider without a BAA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    SyntheticOnly,
    LivePhi,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_never_leaks_inner_value() {
        let secret = Redacted::new("Maria Garcia SSN 123-45-6789".to_string());
        let dbg = format!("{:?}", secret);
        let disp = format!("{}", secret);
        assert_eq!(dbg, "[REDACTED_PHI]");
        assert_eq!(disp, "[REDACTED_PHI]");
        assert!(!dbg.contains("Maria"));
        assert!(!disp.contains("123-45-6789"));
    }
}
