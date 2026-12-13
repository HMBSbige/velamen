//! `*.runtimeconfig.json`, read as untrusted input into the few facts the packer needs.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A JSON file does not have the shape the .NET host reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError(pub String);

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for JsonError {}

/// A framework reference.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Framework {
    /// Such as `Microsoft.NETCore.App`.
    pub name: String,
    /// The version as written.
    pub version: String,
}

/// The parts of `runtimeOptions` that decide the deployment mode and the .NET version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeOptions {
    /// Target framework moniker, such as `net10.0`.
    pub tfm: Option<String>,
    /// The single framework reference of a framework-dependent app.
    pub framework: Option<Framework>,
    /// Framework references of a framework-dependent app with several.
    #[serde(default)]
    pub frameworks: Vec<Framework>,
    /// The frameworks a self-contained app carries.
    #[serde(default)]
    pub included_frameworks: Vec<Framework>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuntimeConfigFile {
    #[serde(default)]
    runtime_options: RuntimeOptions,
}

impl RuntimeOptions {
    /// Parses a `runtimeconfig.json`.
    ///
    /// # Errors
    ///
    /// Returns [`JsonError`] for invalid JSON or fields of the wrong type.
    pub fn parse(bytes: &[u8]) -> Result<Self, JsonError> {
        // The SDK writes no BOM, but the host's JSON reader accepts one.
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        serde_json::from_slice::<RuntimeConfigFile>(bytes)
            .map(|file| file.runtime_options)
            .map_err(|error| JsonError(error.to_string()))
    }

    /// The framework references, `framework` first.
    #[must_use]
    pub fn framework_references(&self) -> Vec<Framework> {
        self.framework
            .iter()
            .chain(&self.frameworks)
            .cloned()
            .collect()
    }

    /// The .NET major version: from the TFM (`net10.0`), else from the first framework.
    #[must_use]
    pub fn major_version(&self) -> Option<u32> {
        let from_tfm = self
            .tfm
            .as_deref()
            .and_then(|tfm| tfm.strip_prefix("net"))
            .and_then(|version| version.split('.').next())
            .and_then(|major| major.parse().ok());
        let from_framework = || {
            self.included_frameworks
                .iter()
                .chain(self.framework.iter())
                .chain(&self.frameworks)
                .find(|f| f.name == "Microsoft.NETCore.App")
                .and_then(|f| f.version.split('.').next()?.parse().ok())
        };
        from_tfm.or_else(from_framework)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_config_modes() {
        let scd = br#"{"runtimeOptions":{"tfm":"net10.0","includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"10.0.15"}],"configProperties":{"x":true}}}"#;
        let options = RuntimeOptions::parse(scd).unwrap();
        assert_eq!(options.major_version(), Some(10));
        assert_eq!(options.included_frameworks.len(), 1);
        assert_eq!(options.framework_references(), []);

        let fdd = b"\xEF\xBB\xBF{\"runtimeOptions\":{\"framework\":{\"name\":\"Microsoft.NETCore.App\",\"version\":\"11.0.0\"},\"frameworks\":[{\"name\":\"Microsoft.WindowsDesktop.App\",\"version\":\"11.0.0\"}]}}";
        let options = RuntimeOptions::parse(fdd).unwrap();
        assert_eq!(options.major_version(), Some(11));
        assert_eq!(options.framework_references().len(), 2);

        assert!(RuntimeOptions::parse(b"{").is_err());
        assert!(RuntimeOptions::parse(br#"{"runtimeOptions":{"tfm":3}}"#).is_err());
        assert_eq!(
            RuntimeOptions::parse(b"{}").unwrap(),
            RuntimeOptions::default()
        );
    }
}
