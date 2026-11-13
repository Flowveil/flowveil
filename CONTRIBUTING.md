# Contributing to Flowveil

Flowveil is a Rust project for evidence-first runtime security auditing.

## Development

1. Install stable Rust and a C compiler for bundled SQLite.
2. Run `cargo fmt --all --check`.
3. Run `cargo clippy --workspace --all-targets --locked -- -D warnings`.
4. Run `cargo test --workspace --all-targets --locked`.
5. Explain the observable behavior, evidence limitations, and validation in a pull request.

Prefer flat control flow with guard clauses and early returns or continues.
Add meaningful regression coverage for changed detection, parsing, identity, or
storage behavior. Keep operating-system integrations outside the common model
and detection crates. All code, documentation, issues, and commit messages
should be written in English.

## Detection and evidence

- Findings cite observed event IDs and disclose collection gaps.
- Temporal correlation and byte counts do not establish content exfiltration.
- Preserve process-instance and capture-session boundaries.
- Include negative cases and false-positive boundaries for new rules.
- Keep classification separate from the stored observation.
- Never commit real credentials, private event captures, or personal paths.
- Synthetic fixtures must be labeled; OS-specific validation must identify the host and scope tested.

## Licensing

Contributions are made under Apache License 2.0. Submit only code and datasets
for which you have the necessary rights and compatible licensing.
