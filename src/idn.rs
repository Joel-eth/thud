use crate::detector::ScanResult;

/// Check a hostname for IDN / Punycode abuse.
///
/// Internationalized Domain Names (IDN) use Punycode encoding (xn--) to
/// represent Unicode characters in DNS. Attackers abuse this to register
/// domains that look identical to legitimate ones.
///
/// Example: xn--80ak6aa92e.com decodes to apple.com in Cyrillic.
pub fn check_idn(host: &str) -> Vec<ScanResult> {
    let mut results = Vec::new();

    for label in host.split('.') {
        // Detect raw Punycode labels
        if label.starts_with("xn--") {
            let decoded = decode_punycode_label(label);

            results.push(
                ScanResult::block(
                    "idn-punycode",
                    &format!(
                        "Punycode domain detected: '{}'. This encodes non-ASCII characters \
                         that may impersonate a legitimate domain.",
                        label
                    ),
                )
                .with_decoded(&decoded),
            );
        }

        // Check if the label contains non-ASCII that would become Punycode
        if label.chars().any(|c| !c.is_ascii()) {
            let ascii_form = encode_to_punycode(label);

            // Only flag if encoding succeeds and differs (i.e., it's an IDN)
            if let Some(ref encoded) = ascii_form {
                if encoded != label {
                    results.push(
                        ScanResult::warn(
                            "idn-unicode",
                            &format!(
                                "Domain label '{}' contains non-ASCII characters. \
                                 Punycode form: '{}'. Verify this is intentional.",
                                label, encoded
                            ),
                        )
                        .with_decoded(encoded),
                    );
                }
            }
        }
    }

    results
}

/// Decode a Punycode label (xn--...) to its Unicode representation.
fn decode_punycode_label(label: &str) -> String {
    // Use the idna crate to decode
    match idna::domain_to_unicode(label) {
        (decoded, Ok(())) => decoded,
        (decoded, Err(_)) => {
            if decoded.is_empty() {
                format!("[failed to decode: {}]", label)
            } else {
                decoded
            }
        }
    }
}

/// Encode a Unicode label to its Punycode (ACE) form.
fn encode_to_punycode(label: &str) -> Option<String> {
    match idna::domain_to_ascii(label) {
        Ok(encoded) => Some(encoded),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_punycode_detected() {
        // xn--80ak6aa92e.com is Punycode for аррӏе.com (Cyrillic "apple")
        let results = check_idn("xn--80ak6aa92e.com");
        assert!(!results.is_empty());
        assert!(results.iter().any(|r| r.rule == "idn-punycode"));
    }

    #[test]
    fn test_normal_ascii_domain() {
        let results = check_idn("github.com");
        assert!(results.is_empty());
    }

    #[test]
    fn test_unicode_domain_flagged() {
        // Cyrillic 'а' in what looks like "apple"
        let results = check_idn("аpple.com");
        assert!(!results.is_empty());
    }
}
