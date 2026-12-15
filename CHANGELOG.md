# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-15

### Changed
- Code style is now enforced with ruff (lint + format) and mypy (strict) in CI and pre-commit.
- Docstrings follow Google style throughout; comments describe current behavior only.

### Added
- `CONTRIBUTING.md` with coding, commit and release conventions.

## [0.1.0] - 2026-12-15

### Added
- First public release.
- Native `event` entities for SONOFF SwitchMan R5 / eWeLink BLE remotes (6 buttons; single, double and long press).
- Config-flow pairing ("press any button") and automatic Bluetooth discovery; multiple remotes.
- Bluetooth callback input plus optional Linux HCI monitor input, sharing one deduplicator.
- Diagnostics and repair issues.
- Debugging tools (`tools/`) and documentation (`docs/`).

[Unreleased]: https://github.com/aaron13223/ha-ewelink-remote-local/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/aaron13223/ha-ewelink-remote-local/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/aaron13223/ha-ewelink-remote-local/releases/tag/v0.1.0
