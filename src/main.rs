mod allowlist;
mod detector;
mod idn;
mod typosquat;
mod unicode;

use clap::{Parser, Subcommand};
use colored::Colorize;
use detector::{ScanResult, Severity};
use std::io::{self, BufRead};

#[derive(Parser)]
#[command(
    name = "thud",
    version,
    about = "Terminal Homograph URL Defense — See what you're really running.",
    long_about = "THUD intercepts URLs in shell commands and detects Unicode homograph attacks,\n\
                  IDN abuse, typosquatting, and domain spoofing before execution."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// URLs to scan (reads from stdin if none provided)
    urls: Vec<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan one or more URLs for homograph attacks
    Scan {
        /// URLs to scan
        urls: Vec<String>,
    },
    /// Check a full shell command for suspicious URLs
    Check {
        /// The command string to inspect
        #[arg(trailing_var_arg = true)]
        command: Vec<String>,
    },
    /// Install shell hooks for automatic protection
    Install {
        /// Shell to install hooks for (bash, zsh, fish)
        shell: String,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Scan { urls }) => {
            let exit_code = scan_urls(&urls);
            std::process::exit(exit_code);
        }
        Some(Commands::Check { command }) => {
            let full_command = command.join(" ");
            let urls = extract_urls_from_command(&full_command);
            if urls.is_empty() {
                println!("{}", "No URLs found in command.".dimmed());
                std::process::exit(0);
            }
            let exit_code = scan_urls(&urls);
            std::process::exit(exit_code);
        }
        Some(Commands::Install { shell }) => {
            install_hook(&shell);
        }
        None => {
            if !cli.urls.is_empty() {
                let exit_code = scan_urls(&cli.urls);
                std::process::exit(exit_code);
            }
            // Read from stdin
            let stdin = io::stdin();
            let urls: Vec<String> = stdin.lock().lines().map_while(Result::ok).collect();
            if urls.is_empty() {
                eprintln!("{}", "No URLs provided. Use --help for usage.".yellow());
                std::process::exit(1);
            }
            let exit_code = scan_urls(&urls);
            std::process::exit(exit_code);
        }
    }
}

fn scan_urls(urls: &[String]) -> i32 {
    let mut worst_severity = Severity::Safe;

    for url_str in urls {
        let results = detector::scan_url(url_str);
        print_results(url_str, &results);

        for result in &results {
            if result.severity > worst_severity {
                worst_severity = result.severity;
            }
        }
    }

    match worst_severity {
        Severity::Safe => 0,
        Severity::Warn => 0,
        Severity::Block => 1,
    }
}

fn print_results(url: &str, results: &[ScanResult]) {
    if results.is_empty() || results.iter().all(|r| r.severity == Severity::Safe) {
        println!("{} {} {}", "✅ SAFE".green().bold(), "—".dimmed(), url);
        return;
    }

    for result in results {
        match result.severity {
            Severity::Safe => {}
            Severity::Warn => {
                println!(
                    "{} {} {}",
                    "⚠️  WARN".yellow().bold(),
                    "—".dimmed(),
                    url
                );
                println!("   {} {}", "→".dimmed(), result.description);
            }
            Severity::Block => {
                println!(
                    "{} {} {}",
                    "🚫 BLOCK".red().bold(),
                    "—".dimmed(),
                    url
                );
                println!("   {} {}", "→".dimmed(), result.description);
                if let Some(ref decoded) = result.decoded_form {
                    println!(
                        "   {} Decoded: {}",
                        "→".dimmed(),
                        decoded.red()
                    );
                }
            }
        }
    }
}

/// Extract URLs from a shell command string.
fn extract_urls_from_command(command: &str) -> Vec<String> {
    command
        .split_whitespace()
        .filter(|token| {
            token.starts_with("http://")
                || token.starts_with("https://")
                || token.starts_with("ftp://")
                || token.contains("://")
        })
        .map(|s| s.trim_matches(|c: char| c == '\'' || c == '"').to_string())
        .collect()
}

fn install_hook(shell: &str) {
    let hook_content = match shell.to_lowercase().as_str() {
        "bash" => include_str!("../hooks/bash_hook.sh"),
        "zsh" => include_str!("../hooks/zsh_hook.sh"),
        "fish" => include_str!("../hooks/fish_hook.fish"),
        _ => {
            eprintln!(
                "{} Unsupported shell: {}. Supported: bash, zsh, fish",
                "Error:".red().bold(),
                shell
            );
            std::process::exit(1);
        }
    };

    let rc_file = match shell.to_lowercase().as_str() {
        "bash" => "~/.bashrc",
        "zsh" => "~/.zshrc",
        "fish" => "~/.config/fish/conf.d/thud.fish",
        _ => unreachable!(),
    };

    println!("{}", "THUD Shell Hook".bold());
    println!();
    println!("Add the following to your {}:", rc_file.cyan());
    println!();
    println!("{}", hook_content);
    println!();
    println!(
        "{}",
        "Or run the appropriate install command from the hooks/ directory.".dimmed()
    );
}
