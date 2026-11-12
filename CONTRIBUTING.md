# Contributing to Flowveil

Thank you for helping build evidence-first privacy auditing.

## Development

1. Use Python 3.10 or later.
2. Install in editable mode: `python -m pip install -e .`.
3. Run tests: `python -m unittest discover -s tests -v`.
4. Add regression tests for every detection rule and parsing change.
5. Open a pull request explaining behavior, limitations, and test coverage.

## Detection rules

- Findings must cite raw event identifiers and describe collection coverage.
- Never claim verified exfiltration based only on temporal correlation.
- New rules must include false-positive and negative test cases.
- Treat paths, domains, and application identifiers as potentially sensitive.
- All code, documentation, issues, and commit messages should be written in English.

## Licensing

Contributions are made under Apache License 2.0. Do not submit code or datasets
unless you have the necessary rights and compatible licensing.
