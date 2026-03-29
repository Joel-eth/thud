use crate::detector::ScanResult;
use unicode_script::{Script, UnicodeScript};

/// Characters that are invisible but can be injected into URLs.
const ZERO_WIDTH_CHARS: &[char] = &[
    '\u{200B}', // Zero-Width Space
    '\u{200C}', // Zero-Width Non-Joiner
    '\u{200D}', // Zero-Width Joiner
    '\u{FEFF}', // Zero-Width No-Break Space (BOM)
    '\u{00AD}', // Soft Hyphen
    '\u{034F}', // Combining Grapheme Joiner
    '\u{2060}', // Word Joiner
    '\u{2061}', // Function Application
    '\u{2062}', // Invisible Times
    '\u{2063}', // Invisible Separator
    '\u{2064}', // Invisible Plus
];

/// Check a hostname for mixed-script homoglyph attacks.
///
/// A legitimate domain like "example.com" uses only Latin characters.
/// An attack domain might mix Cyrillic `а` (U+0430) with Latin characters
/// to create "exаmple.com" — visually identical but pointing to a different server.
pub fn check_homoglyphs(host: &str) -> Vec<ScanResult> {
    let mut results = Vec::new();

    // Split into domain labels (e.g., "www.example.com" → ["www", "example", "com"])
    for label in host.split('.') {
        let scripts: Vec<Script> = label
            .chars()
            .filter(|c| c.is_alphabetic())
            .map(|c| c.script())
            .collect();

        if scripts.is_empty() {
            continue;
        }

        // Collect unique scripts, ignoring Common and Inherited
        let significant_scripts: Vec<Script> = scripts
            .iter()
            .copied()
            .filter(|s| *s != Script::Common && *s != Script::Inherited)
            .collect();

        let mut unique_scripts: Vec<Script> = significant_scripts.clone();
        unique_scripts.sort_by_key(|s| format!("{:?}", s));
        unique_scripts.dedup();

        // Mixed scripts in a single label = homograph attack
        if unique_scripts.len() > 1 {
            let script_names: Vec<String> =
                unique_scripts.iter().map(|s| format!("{:?}", s)).collect();

            results.push(
                ScanResult::block(
                    "mixed-script",
                    &format!(
                        "Mixed scripts detected in '{}': {}. This is a homograph attack pattern.",
                        label,
                        script_names.join(", ")
                    ),
                )
                .with_decoded(&display_char_info(label)),
            );
        }

        // Check for specific dangerous scripts used as lookalikes
        for script in &unique_scripts {
            if matches!(
                script,
                Script::Cyrillic | Script::Greek | Script::Armenian | Script::Cherokee
            ) {
                // Only flag if the label also has Latin-looking structure
                let has_latin_tld = host.ends_with(".com")
                    || host.ends_with(".org")
                    || host.ends_with(".net")
                    || host.ends_with(".io")
                    || host.ends_with(".dev");

                if has_latin_tld && unique_scripts.len() == 1 {
                    results.push(ScanResult::warn(
                        "suspicious-script",
                        &format!(
                            "Domain label '{}' uses {:?} script with a common Latin TLD. Potential homograph.",
                            label, script
                        ),
                    ));
                }
            }
        }
    }

    results
}

/// Check a URL for zero-width character injection.
pub fn check_zero_width(url: &str) -> Vec<ScanResult> {
    let mut results = Vec::new();

    for zwc in ZERO_WIDTH_CHARS {
        if url.contains(*zwc) {
            let char_name = match *zwc {
                '\u{200B}' => "Zero-Width Space",
                '\u{200C}' => "Zero-Width Non-Joiner",
                '\u{200D}' => "Zero-Width Joiner",
                '\u{FEFF}' => "Zero-Width No-Break Space (BOM)",
                '\u{00AD}' => "Soft Hyphen",
                '\u{034F}' => "Combining Grapheme Joiner",
                '\u{2060}' => "Word Joiner",
                '\u{2061}' => "Function Application",
                '\u{2062}' => "Invisible Times",
                '\u{2063}' => "Invisible Separator",
                '\u{2064}' => "Invisible Plus",
                _ => "Unknown invisible character",
            };

            results.push(ScanResult::block(
                "zero-width",
                &format!(
                    "Invisible character detected: {} (U+{:04X}). URL may be visually misleading.",
                    char_name, *zwc as u32
                ),
            ));
        }
    }

    results
}

/// Check for Right-to-Left Override (RTLO) attacks.
///
/// RTLO (U+202E) reverses the visual display of text, allowing an attacker
/// to make "evil.com/txe.exe" appear as "evil.com/exe.ext" in the terminal.
pub fn check_rtlo(url: &str) -> Vec<ScanResult> {
    let rtlo_chars = [
        '\u{202E}', // Right-to-Left Override
        '\u{202D}', // Left-to-Right Override
        '\u{202A}', // Left-to-Right Embedding
        '\u{202B}', // Right-to-Left Embedding
        '\u{2066}', // Left-to-Right Isolate
        '\u{2067}', // Right-to-Left Isolate
        '\u{2068}', // First Strong Isolate
        '\u{202C}', // Pop Directional Formatting
        '\u{2069}', // Pop Directional Isolate
    ];

    let mut results = Vec::new();

    for bidi in &rtlo_chars {
        if url.contains(*bidi) {
            results.push(ScanResult::block(
                "bidi-override",
                &format!(
                    "Bidirectional text override character (U+{:04X}) detected. \
                     Text direction may be manipulated to disguise the real URL.",
                    *bidi as u32
                ),
            ));
        }
    }

    results
}

/// Produce a debug string showing the Unicode codepoint for each character in a label.
fn display_char_info(label: &str) -> String {
    label
        .chars()
        .map(|c| format!("'{}' U+{:04X} ({:?})", c, c as u32, c.script()))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pure_latin_safe() {
        let results = check_homoglyphs("example.com");
        assert!(results.is_empty());
    }

    #[test]
    fn test_mixed_script_detected() {
        // 'а' is Cyrillic U+0430, rest is Latin
        let results = check_homoglyphs("exаmple.com");
        assert!(!results.is_empty());
        assert!(results.iter().any(|r| r.rule == "mixed-script"));
    }

    #[test]
    fn test_zero_width_detected() {
        let url_with_zw = "https://example\u{200B}.com";
        let results = check_zero_width(url_with_zw);
        assert!(!results.is_empty());
        assert!(results.iter().any(|r| r.rule == "zero-width"));
    }

    #[test]
    fn test_rtlo_detected() {
        let url_with_rtlo = "https://example.com/\u{202E}exe.txt";
        let results = check_rtlo(url_with_rtlo);
        assert!(!results.is_empty());
        assert!(results.iter().any(|r| r.rule == "bidi-override"));
    }

    #[test]
    fn test_clean_url_no_zero_width() {
        let results = check_zero_width("https://github.com/rust-lang/rust");
        assert!(results.is_empty());
    }
}
