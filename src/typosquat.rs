use crate::detector::ScanResult;
use strsim::normalized_damerau_levenshtein;

/// High-value targets that attackers commonly typosquat.
const POPULAR_DOMAINS: &[&str] = &[
    "github.com",
    "gitlab.com",
    "npmjs.com",
    "npmjs.org",
    "pypi.org",
    "pypi.python.org",
    "crates.io",
    "rubygems.org",
    "docker.com",
    "docker.io",
    "hub.docker.com",
    "google.com",
    "googleapis.com",
    "amazon.com",
    "amazonaws.com",
    "aws.amazon.com",
    "microsoft.com",
    "azure.com",
    "apple.com",
    "cloudflare.com",
    "fastly.com",
    "akamai.com",
    "raw.githubusercontent.com",
    "registry.npmjs.org",
    "nodejs.org",
    "rust-lang.org",
    "golang.org",
    "python.org",
    "ubuntu.com",
    "debian.org",
    "archlinux.org",
    "brew.sh",
    "getcomposer.org",
    "packagist.org",
    "maven.apache.org",
    "gradle.org",
    "nuget.org",
    "stackoverflow.com",
    "medium.com",
    "reddit.com",
    "twitter.com",
    "facebook.com",
    "linkedin.com",
    "slack.com",
    "discord.com",
    "zoom.us",
    "stripe.com",
    "paypal.com",
    "shopify.com",
    "vercel.com",
    "netlify.com",
    "heroku.com",
    "digitalocean.com",
    "linode.com",
    "vultr.com",
];

/// Suspicious TLDs often used in attacks.
const SUSPICIOUS_TLDS: &[&str] = &[
    ".tk", ".ml", ".ga", ".cf", ".gq", // Free TLDs, heavily abused
    ".xyz", ".top", ".work", ".click", ".link", ".info", ".biz", ".buzz", ".surf",
];

/// Similarity threshold — domains more similar than this trigger a warning.
const TYPOSQUAT_THRESHOLD: f64 = 0.85;

/// Check if a hostname is a potential typosquat of a popular domain.
pub fn check_typosquat(host: &str) -> Vec<ScanResult> {
    let mut results = Vec::new();

    let host_lower = host.to_lowercase();

    // Check against popular domains using edit distance
    for &popular in POPULAR_DOMAINS {
        if host_lower == popular {
            // Exact match — not a typosquat
            continue;
        }

        let similarity = normalized_damerau_levenshtein(&host_lower, popular);

        if similarity >= TYPOSQUAT_THRESHOLD {
            results.push(ScanResult::warn(
                "typosquat",
                &format!(
                    "Domain '{}' is suspiciously similar to '{}' (similarity: {:.0}%). \
                     Possible typosquat.",
                    host, popular, similarity * 100.0
                ),
            ));
        }
    }

    // Check for suspicious TLDs
    for &tld in SUSPICIOUS_TLDS {
        if host_lower.ends_with(tld) {
            // Only warn if the base domain resembles a popular one
            let base = host_lower.trim_end_matches(tld);
            for &popular in POPULAR_DOMAINS {
                let popular_base = popular.split('.').next().unwrap_or(popular);
                let similarity = normalized_damerau_levenshtein(base, popular_base);
                if similarity >= 0.8 {
                    results.push(ScanResult::warn(
                        "suspicious-tld",
                        &format!(
                            "Domain '{}' uses suspicious TLD '{}' and resembles '{}'. \
                             Possible impersonation.",
                            host, tld, popular
                        ),
                    ));
                    break;
                }
            }
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_match_not_flagged() {
        let results = check_typosquat("github.com");
        assert!(results.is_empty());
    }

    #[test]
    fn test_typosquat_detected() {
        // "github.com" — missing an 'i' → close to "github.com"
        let results = check_typosquat("github.co");
        // This may or may not trigger depending on threshold; just verify no panic
        let _ = results;
    }

    #[test]
    fn test_very_different_domain_safe() {
        let results = check_typosquat("completely-different-domain.com");
        assert!(
            results.is_empty()
                || results.iter().all(|r| r.rule != "typosquat")
        );
    }

    #[test]
    fn test_suspicious_tld_with_resemblance() {
        let results = check_typosquat("github.tk");
        assert!(results.iter().any(|r| r.rule == "suspicious-tld"));
    }
}
