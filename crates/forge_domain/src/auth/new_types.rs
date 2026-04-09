use serde::{Deserialize, Serialize};

#[derive(
    Clone, Serialize, Deserialize, derive_more::From, derive_more::Deref, PartialEq, Eq, Hash, Debug,
)]
#[serde(transparent)]
pub struct ApiKey(String);

impl std::fmt::Display for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", truncate_key(&self.0))
    }
}

impl AsRef<str> for ApiKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Truncates a key string for display purposes
///
/// If the key length is 20 characters or less, returns it unchanged.
/// Otherwise, shows the first 13 characters and last 4 characters with "..." in
/// between.
///
/// # Arguments
/// * `key` - The key string to truncate
///
/// # Returns
/// * A truncated version of the key for safe display
pub fn truncate_key(key: &str) -> String {
    let char_count = key.chars().count();
    if char_count <= 20 {
        key.to_string()
    } else {
        let first_13: String = key.chars().take(13).collect();
        let last_4: String = key.chars().skip(char_count - 4).collect();
        format!("{}...{}", first_13, last_4)
    }
}

#[derive(
    Clone, Serialize, Deserialize, derive_more::From, derive_more::Deref, PartialEq, Eq, Debug,
)]
#[serde(transparent)]
pub struct AuthorizationCode(String);

#[derive(
    Clone, Serialize, Deserialize, derive_more::From, derive_more::Deref, PartialEq, Eq, Debug,
)]
#[serde(transparent)]
pub struct DeviceCode(String);

#[derive(
    Clone, Serialize, Deserialize, derive_more::From, derive_more::Deref, PartialEq, Eq, Debug,
)]
#[serde(transparent)]
pub struct PkceVerifier(String);

#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    derive_more::Deref,
    Hash,
    derive_more::From,
    derive_more::Display,
)]
#[serde(transparent)]
pub struct URLParam(String);

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, derive_more::Deref, derive_more::From,
)]
#[serde(transparent)]
pub struct URLParamValue(String);

/// A URL parameter specification with its name and optional preset options.
///
/// When `options` is `Some`, the UI presents a dropdown for selection.
/// When `options` is `None`, the UI presents a free-text input.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct URLParamSpec {
    /// The parameter name used as the template variable and credential map key.
    pub name: URLParam,
    /// Optional list of allowed values. When present, the UI renders a
    /// dropdown.
    pub options: Option<Vec<String>>,
}

impl URLParamSpec {
    /// Creates a `URLParamSpec` with only a name, rendering as a free-text
    /// input.
    pub fn new(name: impl Into<URLParam>) -> Self {
        Self { name: name.into(), options: None }
    }

    /// Creates a `URLParamSpec` with preset options, rendering as a dropdown.
    pub fn with_options(name: impl Into<URLParam>, options: Vec<String>) -> Self {
        Self { name: name.into(), options: Some(options) }
    }
}

impl From<URLParam> for URLParamSpec {
    fn from(name: URLParam) -> Self {
        Self::new(name)
    }
}

impl From<String> for URLParamSpec {
    fn from(name: String) -> Self {
        Self::new(URLParam::from(name))
    }
}

#[derive(
    Clone,
    Serialize,
    Deserialize,
    derive_more::From,
    derive_more::Display,
    derive_more::Deref,
    Debug,
    PartialEq,
    Eq,
)]
#[serde(transparent)]
pub struct UserCode(String);

#[derive(
    Clone, Serialize, Deserialize, derive_more::From, derive_more::Deref, PartialEq, Eq, Debug,
)]
#[serde(transparent)]
pub struct State(String);

#[derive(
    Clone, Serialize, Deserialize, derive_more::From, derive_more::Deref, PartialEq, Eq, Debug,
)]
#[serde(transparent)]
pub struct RefreshToken(String);

#[derive(
    Clone,
    Serialize,
    Deserialize,
    derive_more::From,
    derive_more::Display,
    derive_more::Deref,
    PartialEq,
    Eq,
    Debug,
)]
#[serde(transparent)]
pub struct AccessToken(String);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_truncate_key_short_key() {
        // Key shorter than 20 chars should not be truncated
        let key = "sk-short-key";
        assert_eq!(truncate_key(key), "sk-short-key");
    }

    #[test]
    fn test_truncate_key_long_ascii_key() {
        // Long ASCII key should be truncated
        let key = "sk-abcdefghijklmnopqrstuvwxyz";
        assert_eq!(truncate_key(key), "sk-abcdefghij...wxyz");
    }

    #[test]
    fn test_truncate_key_multibyte_chars_no_panic() {
        // Multi-byte UTF-8 characters (→ = 3 bytes, 1 char)
        let key = "sk-12345678→→→→→abcdef";
        // 10 (sk-12345678) + 5 arrows (5 chars) + 6 (abcdef) = 21 chars
        let result = truncate_key(key);
        assert_eq!(result, "sk-12345678→→...cdef");
    }

    #[test]
    fn test_truncate_key_emoji_chars_no_panic() {
        // Emoji characters (🔑 = 4 bytes, 1 char)
        let key = "sk-12345678🔑🔑🔑🔑🔑abcd";
        // 10 (sk-12345678) + 5 emojis (5 chars) + 4 (abcd) = 19 chars, not truncated
        let result = truncate_key(key);
        assert_eq!(result, "sk-12345678🔑🔑🔑🔑🔑abcd");
    }

    #[test]
    fn test_truncate_key_21_chars() {
        // Exactly 21 chars should trigger truncation
        // First 13 chars: sk-12345678901
        // Last 4 chars from 21 chars: positions 17-20 = "56ab"
        let key = "sk-1234567890123456ab";
        let result = truncate_key(key);
        assert_eq!(result, "sk-1234567890...56ab");
    }
}
