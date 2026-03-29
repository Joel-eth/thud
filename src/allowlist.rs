/// Allowlist of known-good domains that bypass further scanning.
///
/// These are high-confidence safe domains. If a URL's host matches
/// one of these exactly, THUD reports it as safe immediately.

const ALLOWED_DOMAINS: &[&str] = &[
    // Code hosting
    "github.com",
    "www.github.com",
    "raw.githubusercontent.com",
    "gist.github.com",
    "gitlab.com",
    "bitbucket.org",
    // Package registries
    "crates.io",
    "registry.npmjs.org",
    "www.npmjs.com",
    "pypi.org",
    "files.pythonhosted.org",
    "rubygems.org",
    "packagist.org",
    "nuget.org",
    "hub.docker.com",
    "registry.hub.docker.com",
    "maven.apache.org",
    "repo1.maven.org",
    // Language / framework official sites
    "rust-lang.org",
    "www.rust-lang.org",
    "static.rust-lang.org",
    "doc.rust-lang.org",
    "nodejs.org",
    "www.python.org",
    "golang.org",
    "go.dev",
    "pkg.go.dev",
    // Cloud providers
    "aws.amazon.com",
    "console.aws.amazon.com",
    "azure.microsoft.com",
    "cloud.google.com",
    "storage.googleapis.com",
    // CDNs
    "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com",
    "unpkg.com",
    // Documentation
    "docs.github.com",
    "docs.rs",
    "developer.mozilla.org",
    "stackoverflow.com",
    "www.stackoverflow.com",
    // Misc trusted
    "brew.sh",
    "getcomposer.org",
    "gradle.org",
];

/// Check if a hostname is on the allowlist.
pub fn is_allowed(host: &str) -> bool {
    let host_lower = host.to_lowercase();
    ALLOWED_DOMAINS
        .iter()
        .any(|&allowed| host_lower == allowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_allowed_domain() {
        assert!(is_allowed("github.com"));
        assert!(is_allowed("GitHub.com")); // case-insensitive
        assert!(is_allowed("raw.githubusercontent.com"));
    }

    #[test]
    fn test_unknown_domain_not_allowed() {
        assert!(!is_allowed("evil.com"));
        assert!(!is_allowed("not-github.com"));
    }
}
