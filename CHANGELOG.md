# Changelog

All notable changes to PodmanLens are documented here. The project follows the pre-1.0 policy in
[API stability](docs/api-stability.md).

## [Unreleased]

## [0.3.1](https://github.com/Strukturpiloten/podman-lens/compare/v0.3.0...v0.3.1) - 2026-12-30

### Fixed

- Require patched URL and JSON dependencies for downstream builds. The minimum versions are
  `url` 2.5.9 (RUSTSEC-2026-0592) and `serde_json` 1.0.157 (RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650).
- When upgrading from 0.3.0, change any exact `Cargo.toml` pin below one of these minimums
  to the corresponding minimum first. If your manifest allows the new versions and your
  `Cargo.lock` still selects older versions, run `cargo update --package url --package serde_json`
  in your project. The tested update selected `url` 2.5.9, `serde_json` 1.0.157, and
  `url`'s dependency `form_urlencoded` 1.2.3.

## [0.3.0](https://github.com/Strukturpiloten/podman-lens/compare/v0.2.5...v0.3.0) - 2026-10-27

### Changed

- Raise the minimum supported Rust version to 1.98.1. Upgrade older Rust toolchains before
  building PodmanLens; remove the obsolete Rust 1.85-only schema-test dependency restriction.

### Fixed

- Require Tokio 1.53.3 and refresh the lockfile to address RUSTSEC-2026-0386 without changing
  PodmanLens APIs or native compatibility claims.

## [0.2.5](https://github.com/Strukturpiloten/podman-lens/compare/v0.2.4...v0.2.5) - 2026-09-28

### Added

- Allow explicit render-time authorization of protected inline environment values in inert output.
  Deployment artifact v2 reports whether it contains protected values; v1 rejects such output before
  writing bytes. Default rendering, debug output, diagnostics, and unresolved external values remain
  protected ([#103](https://github.com/Strukturpiloten/podman-lens/issues/103)).

### Changed

- Refresh the active native Podman 6.1 conformance lane to 6.1.2, with separate rootful and rootless
  acquisition checks and retained package provenance. Historical capture evidence is unchanged
  ([#98](https://github.com/Strukturpiloten/podman-lens/issues/98)).

## [0.2.4](https://github.com/Strukturpiloten/podman-lens/compare/v0.2.3...v0.2.4) - 2026-09-13

### Added

- Expose bounded per-network native alias observations with explicit effective provenance and
  runtime container-ID classification. Alias spellings, state, and counts remain omitted from the
  frozen snapshot v1 schema and are available only through the typed API
  ([#69](https://github.com/Strukturpiloten/podman-lens/issues/69)).

## [0.2.3](https://github.com/Strukturpiloten/podman-lens/compare/v0.2.2...v0.2.3) - 2026-09-07

### Fixed

- Retain bounded, redacted `Config.CreateCommand` image-spelling and SELinux-relabel consistency evidence with independent field states, without exposing raw creation arguments or inferring image/lifecycle history ([#27](https://github.com/Strukturpiloten/podman-lens/issues/27)).

### Changed

- Admit privacy-reviewed Podman 6.1 native capture evidence with exact replay, provenance, semantic, fault, and release-gate contracts while BoxFerry remains owner of the live matrix ([#54](https://github.com/Strukturpiloten/podman-lens/issues/54)).

- Standardize repository-local agent roles and model-independent workflow ownership; add
  non-formatting full verification and regression tests
  ([#55](https://github.com/Strukturpiloten/podman-lens/issues/55)).

## [0.2.2](https://github.com/Strukturpiloten/podman-lens/compare/v0.2.1...v0.2.2) - 2026-08-27

### Fixed

- Ignore dependency-looking fixture data during Renovate scans, require dashboard approval for
  checksum-pinned file-tool updates, and update Tombi with reviewed Linux checksums
  ([#35](https://github.com/Strukturpiloten/podman-lens/issues/35)).
- Preserve configured SELinux `z`/`Z` mount relabel intent through a typed, redaction-safe
  observation; classify reviewed runtime-only inspect projections separately from authored intent;
  and allocate bounded unmodelled path evidence fairly across resource kinds ([#27](https://github.com/Strukturpiloten/podman-lens/issues/27)).

### Changed

- Promote curated `Unreleased` notes under a blank-line-safe release-plz version heading instead
  of generating duplicate changelog groups ([#30](https://github.com/Strukturpiloten/podman-lens/issues/30)).

- Delegate live rootful and rootless version/distribution conformance to BoxFerry's shared
  digest-pinned container harness after its 48-cell matrix passed through PodmanLens's production
  read-only acquisition path ([#3](https://github.com/Strukturpiloten/podman-lens/issues/3)).

## [0.2.1](https://github.com/Strukturpiloten/podman-lens/compare/v0.2.0...v0.2.1) - 2026-08-25

### Fixed

- Accept the reviewed `4.9.4-rhel` service version reported by UBI 8, retain its exact evidence,
  and use normalized protocol paths while rejecting unreviewed vendor spellings. Decode the raw
  object-shaped CNI network response returned by reviewed Ubuntu 22.04 Podman 3.4 services
  ([#20](https://github.com/Strukturpiloten/podman-lens/pull/20)).
- Normalize the valid `HostConfig.MemorySwappiness=-1` Podman inspect sentinel as absent
  system-default intent instead of reporting malformed input.
- Preserve named effective attachments from a standalone container's
  `NetworkSettings.Networks` map while continuing to leave pod-member runtime networking
  inapplicable.

## [0.2.0](https://github.com/Strukturpiloten/podman-lens/compare/v0.1.1...v0.2.0) - 2026-08-25

### Added

- [**breaking**] support finite legacy Podman input anchors ([#12](https://github.com/Strukturpiloten/podman-lens/pull/12))

### Changed

- Separate current architecture, API, testing, security, release, and roadmap guidance from
  milestone history; remove duplicate compatibility and BoxFerry mapping pages while retaining
  public guides and machine-readable evidence
  ([#10](https://github.com/Strukturpiloten/podman-lens/pull/10)).

- distinguish finite legacy input-only Podman anchors from reviewed rendering targets; acquire
  Podman 3.0.1, 3.4.4, 4.3.1, 4.9.3, and 4.9.4 without allowing them as output targets.

  `ServiceObservation::target_profile` is replaced with `input_capability` and
  `output_target_profile`. Callers importing legacy runtime state must select their own modern
  `TargetProfile` before creating a deployment plan.

### Fixed

- preserve single complete Compose-label namespaces as advisory grouping evidence and retain
  bounded structural metadata for runtime network attachments.
- decode Debian 11 / Podman 3.0.1 API-3 volume and CNI-network responses, including its absent
  secret endpoint and empty default container fields.
- apply the repository's pre-1.0 breaking-change policy consistently in pull-request and protected
  release API checks.

## [0.1.1](https://github.com/Strukturpiloten/podman-lens/compare/v0.1.0...v0.1.1) - 2026-08-21

### Fixed

- strengthen versioned Podman conformance ([#5](https://github.com/Strukturpiloten/podman-lens/pull/5))
