use crate::allowlist;
use crate::idn;
use crate::typosquat;
use crate::unicode;
use url::Url;

/// Severity levels for scan findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Safe,
    Warn,
    Block,
}

/// A single finding from a URL scan.
#[derive(Debug, Clone)]
pub struct ScanResult {
    pub severity: Severity,
    pub rule: String,
    pub description: String,
    pub decoded_form: Option<String>,
}

impl ScanResult {
    pub fn safe() -> Self {
        Self {
            severity: Severity::Safe,
            rule: "clean".into(),
            description: "No issues detected".into(),
            decoded_form: None,
        }
    }

    pub fn warn(rule: &str, description: &str) -> Self {
        Self {
            severity: Severity::Warn,
            rule: rule.into(),
            description: description.into(),
            decoded_form: None,
        }
    }

    pub fn block(rule: &str, description: &str) -> Self {
        Self {
            severity: Severity::Block,
            rule: rule.into(),
            description: description.into(),
            decoded_form: None,
        }
    }

    pub fn with_decoded(mut self, decoded: &str) -> Self {
        self.decoded_form = Some(decoded.into());
        self
    }
}

/// Run all detection checks against a URL string.
pub fn scan_url(url_str: &str) -> Vec<ScanResult> {
    let mut results = Vec::new();

    // Try to parse as a URL
    let parsed = match Url::parse(url_str) {
        Ok(u) => u,
        Err(_) => {
            // If it's not a valid URL, try prepending https://
            match Url::parse(&format!("https://{}", url_str)) {
                Ok(u) => u,
                Err(_) => {
                    results.push(ScanResult::warn("parse", "Could not parse as URL"));
                    return results;
                }
            }
        }
    };

    let host = match parsed.host_str() {
        Some(h) => h.to_string(),
        None => {
            results.push(ScanResult::warn("no-host", "URL has no host component"));
            return results;
        }
    };

    // Check allowlist first — if allowed, skip further checks
    if allowlist::is_allowed(&host) {
        results.push(ScanResult::safe());
        return results;
    }

    // Run all detection modules
    results.extend(unicode::check_homoglyphs(&host));
    results.extend(unicode::check_zero_width(&url_str));
    results.extend(unicode::check_rtlo(&url_str));
    results.extend(idn::check_idn(&host));
    results.extend(typosquat::check_typosquat(&host));

    // If nothing was flagged, it's safe
    if results.is_empty() {
        results.push(ScanResult::safe());
    }

    results
}
