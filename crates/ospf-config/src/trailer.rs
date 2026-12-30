//! RFC 7166 key schedules, in Unix seconds.
use crate::ConfigError;
use serde::{Deserialize, Serialize};

const fn forever() -> u64 {
    u64::MAX
}

/// Inclusive start and exclusive stop times for one association.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Lifetime {
    /// Earliest permitted incoming packet time.
    pub start_accept: u64,
    /// First signing time.
    pub start_generate: u64,
    /// End of signing.
    pub stop_generate: u64,
    /// End of reception.
    pub stop_accept: u64,
}
impl Default for Lifetime {
    fn default() -> Self {
        Self {
            start_accept: 0,
            start_generate: 0,
            stop_generate: forever(),
            stop_accept: forever(),
        }
    }
}

/// Additional scheduled association on the same interface.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledKey {
    /// Distinct association ID.
    pub sa_id: u16,
    /// Shared secret.
    pub key: String,
    /// Generate and accept windows.
    pub lifetime: Lifetime,
}

/// RFC 7166 HMAC-SHA-256 association.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrailerConfig {
    /// Security association identifier.
    pub sa_id: u16,
    /// Shared secret.
    pub key: String,
    /// Generate and accept windows for the first association.
    #[serde(default)]
    pub lifetime: Lifetime,
    /// Scheduled replacement associations.
    #[serde(default)]
    pub additional_keys: Vec<ScheduledKey>,
    /// Dedicated persistent sequence generation file.
    pub epoch_file: std::path::PathBuf,
}
impl std::fmt::Debug for TrailerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrailerConfig")
            .field("sa_id", &self.sa_id)
            .finish_non_exhaustive()
    }
}

impl TrailerConfig {
    /// Iterate over the primary and replacement associations.
    pub fn keys(&self) -> impl Iterator<Item = (u16, &str, Lifetime)> {
        std::iter::once((self.sa_id, self.key.as_str(), self.lifetime)).chain(
            self.additional_keys
                .iter()
                .map(|k| (k.sa_id, k.key.as_str(), k.lifetime)),
        )
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        let mut ids = std::collections::BTreeSet::new();
        let mut windows = Vec::new();
        for (id, key, w) in self.keys() {
            if !ids.insert(id)
                || key.is_empty()
                || w.start_accept > w.start_generate
                || w.start_generate >= w.stop_generate
                || w.stop_generate > w.stop_accept
            {
                return Err(ConfigError::Validation(
                    "invalid auth_v3 key, duplicate SA ID or inconsistent lifetime".into(),
                ));
            }
            windows.push((w.start_generate, w.stop_generate));
        }
        windows.sort_unstable();
        if windows
            .windows(2)
            .any(|p| p[0].0 == p[1].0 || p[0].1 < p[1].0 || p[0].1 > p[1].1)
        {
            return Err(ConfigError::Validation(
                "auth_v3 generation windows must progress without gaps".into(),
            ));
        }
        Ok(())
    }
}

#[test]
fn rejects_gaps_and_duplicate_association_ids() -> Result<(), serde_json::Error> {
    let mut at: TrailerConfig = serde_json::from_value(serde_json::json!({
        "sa_id":1,"key":"one","epoch_file":"/example/epoch","lifetime":{"stop_generate":20},
        "additional_keys":[{"sa_id":2,"key":"two","lifetime":{"start_generate":21}}]
    }))?;
    assert!(at.validate().is_err());
    at.additional_keys[0].lifetime.start_generate = 20;
    assert!(at.validate().is_ok());
    at.additional_keys[0].sa_id = 1;
    assert!(at.validate().is_err());
    Ok(())
}
