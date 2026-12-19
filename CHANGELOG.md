# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- The provider: sign-in through the AuthProxy CLI (`authproxy auth print-access-token`, CLI 0.5.0+), with
  `organization`, `environment`, `profile` and `cli_path`; no token argument.
- `authproxy_service_account`: create, read, update, delete, import by id (`<organization>/<slug>`) or identity.
