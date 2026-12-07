use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::error::{MAX_POLICY_FILE_BYTES, PolicyError};
use crate::schema::PolicyConfig;
use crate::validate::{ValidationReport, validate_config};

/// Strict loader for declarative `agentwall.toml` (`version = 1`) policy files.
///
/// Deserialization enforces `#[serde(deny_unknown_fields)]` across all configuration structs so
/// unrecognized keys fail closed (`INV-01`). Call [`validate_config`] (or
/// [`PolicyLoader::load_and_validate_str`] / [`PolicyLoader::load_and_validate_path`]) to verify
/// semantic v1 invariants after parsing.
#[derive(Debug, Clone, Copy, Default)]
pub struct PolicyLoader;

impl PolicyLoader {
    /// Parses a TOML string into a [`PolicyConfig`].
    ///
    /// Rejects malformed TOML, missing required fields (`version`, `[defaults]`,
    /// `defaults.mcp_action`, `defaults.shell_action`, rule `id`/`action`), invalid enum variants,
    /// and any unknown key at top-level or nested tables.
    /// Returns `PolicyConfig` rather than `Self`, matching the `agentwall-policy` loader API contract.
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(toml_str: &str) -> Result<PolicyConfig, PolicyError> {
        let config: PolicyConfig = toml::from_str(toml_str)?;
        Ok(config)
    }

    /// Reads and parses a policy file from disk into a [`PolicyConfig`].
    ///
    /// Fails closed with [`PolicyError::FileTooLarge`] if the file exceeds
    /// [`MAX_POLICY_FILE_BYTES`] (16 MiB).
    pub fn from_path(path: &Path) -> Result<PolicyConfig, PolicyError> {
        let file = File::open(path).map_err(|source| PolicyError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        let mut buf = Vec::new();
        let read_limit = MAX_POLICY_FILE_BYTES.saturating_add(1);
        file.take(read_limit)
            .read_to_end(&mut buf)
            .map_err(|source| PolicyError::Io {
                path: path.to_path_buf(),
                source,
            })?;

        if (buf.len() as u64) > MAX_POLICY_FILE_BYTES {
            return Err(PolicyError::FileTooLarge {
                path: path.to_path_buf(),
                limit_bytes: MAX_POLICY_FILE_BYTES,
            });
        }

        let content = String::from_utf8(buf).map_err(|err| PolicyError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, err),
        })?;

        Self::from_str(&content)
    }

    /// Parses and semantically validates a TOML policy string in one step.
    pub fn load_and_validate_str(
        toml_str: &str,
    ) -> Result<(PolicyConfig, ValidationReport), PolicyError> {
        let config = Self::from_str(toml_str)?;
        let report = validate_config(&config)?;
        Ok((config, report))
    }

    /// Reads, parses, and semantically validates a policy file from disk in one step.
    pub fn load_and_validate_path(
        path: &Path,
    ) -> Result<(PolicyConfig, ValidationReport), PolicyError> {
        let config = Self::from_path(path)?;
        let report = validate_config(&config)?;
        Ok((config, report))
    }
}
