# Changelog

All notable changes to this project will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] - 2026-03-21
### Added
- Comprehensive `README.md` and `CHANGELOG.md` documentation.
- `C` Unit and Integration test suites.
### Fixed
- Final bug fixes and code decorations before release.

## [0.8.0] - 2026-03-20
### Added
- Processing for non-Ethernet headers (resolved issues when testing on a laptop without an Ethernet port).
- MIT License.
- Doxygen-style header comments for functions.
### Changed
- Major code cleanup and formatting.
### Fixed
- Various runtime bugs.
- Removed Python tests.

## [0.7.0] - 2026-03-17
### Added
- Standardized program exit codes compliant with `<sysexits.h>` and `tldp.org` guidelines.
- Internal Python script for personal development testing.

## [0.6.0] - 2026-03-15
### Added
- Initial Python testing script.
### Fixed
- Addressed minor bugs found during initial Python testing.

## [0.5.0] - 2026-03-14
### Added
- `wait_for_port_response` function handling the `FILTERED` port state.
- UDP and IPv6 TCP packet crafting foundation.
### Changed
- Finished core logic for both Scanner and Sniffer modules.

## [0.4.0] - 2026-03-13
### Added
- IPv4 TCP packet header crafting.
- Raw socket creation inside `scanner.c` and `sniffer.c`.
- Packet processing and stripping logic in the Sniffer module.

## [0.3.0] - 2026-03-12
### Added
- `get_interface_ip` function for extracting host IP addresses.
- Pseudo-header construction for correct checksum calculations.
- CLI Help message logic.

## [0.2.0] - 2026-03-11
### Added
- CLI argument parser and `config` struct mapping (ports, targets, etc.).
- DNS hostname resolution integrated into the core `run_scanner` function.
- First attempts at packet crafting.
### Changed
- Refined `Makefile` build rules.

## [0.1.0] - 2026-03-10
### Added
- Initial commit: project structure setup.
- `.gitignore`, basic `Makefile`, and Virtual Machine (VM) setup.