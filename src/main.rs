use clap::Parser;
use regex::Regex;
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "Redact common secrets and identifiers from text logs")]
struct Args {
    /// Read from a file. If omitted, input is read from stdin.
    #[arg(short, long)]
    input: Option<PathBuf>,
    /// Write sanitized output here. Defaults to stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

struct Rule {
    name: &'static str,
    regex: Regex,
}

fn rules() -> Result<Vec<Rule>, regex::Error> {
    Ok(vec![
        Rule { name: "bearer", regex: Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")? },
        Rule { name: "assignment", regex: Regex::new(r#"(?i)\b(api[_-]?key|access[_-]?token|password|secret)\b(\s*[:=]\s*)["']?[^\s,"';}]+"#)? },
        Rule { name: "email", regex: Regex::new(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")? },
        Rule { name: "ipv4", regex: Regex::new(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b")? },
    ])
}

fn redact(input: &str, rules: &[Rule]) -> (String, Vec<(&'static str, usize)>) {
    let mut result = input.to_owned();
    let mut counts = Vec::new();
    for rule in rules {
        let count = rule.regex.find_iter(&result).count();
        result = rule.regex.replace_all(&result, "[REDACTED]").into_owned();
        if count > 0 { counts.push((rule.name, count)); }
    }
    (result, counts)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let mut input = String::new();
    if let Some(path) = args.input {
        input = fs::read_to_string(path)?;
    } else {
        io::stdin().read_to_string(&mut input)?;
    }
    let (clean, counts) = redact(&input, &rules()?);
    if let Some(path) = args.output {
        fs::write(path, clean)?;
    } else {
        print!("{clean}");
    }
    if !counts.is_empty() {
        eprintln!("redaction counts: {}", counts.iter()
            .map(|(name, count)| format!("{name}={count}"))
            .collect::<Vec<_>>().join(", "));
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("logsieve: {error}");
        std::process::exit(2);
    }
}
