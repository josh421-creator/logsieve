# LogSieve

An offline Rust CLI starter that redacts common secrets and personal identifiers before incident logs are shared.

LogSieve reads UTF-8 text from a file or standard input, applies local redaction rules, and writes the sanitized result. It never uploads logs and does not attempt to infer every secret format.

## Usage

Requires Rust stable.

```sh
cargo run -- --help
cat service.log | cargo run -- --stdin
cargo run -- --input service.log --output service.redacted.log
```

## Scope

The starter recognizes common bearer tokens, email addresses, and assignment-style credentials. Review the result before sharing: custom formats and encoded secrets may remain. Keep the original incident evidence in its approved secure location.

## Status

Early starter. No telemetry, network calls, or automatic deletion. Rules should be tuned to the log formats and privacy requirements of the team using it.

## Next steps

- Add configurable rules and structured JSON handling
- Add a redaction summary without echoing matched values
- Add packaging and platform-specific distribution guidance
