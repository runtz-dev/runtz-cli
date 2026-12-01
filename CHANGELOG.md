# Changelog

All notable changes to the runtz CLI are documented here. Versions follow
`1.0.0-rc1 → 1.0.0-rc2 → ... → 1.0.0`, then regular semver.
(Releases rc4–rc7 were tagged without changelog entries; see the GitHub
release notes for those.)

## [Unreleased]

## [1.0.0-rc16]

### Changed

- `runtz login` shows the API token page before asking for a token.
- Cloud scan examples start with `runtz <provider> config`, followed by
  `runtz <provider>`. The CLI handles configuration prompts and directs users
  to log in when authentication is missing.

## [1.0.0-rc15]

### Added

- `runtz gcp`, `runtz aws` and `runtz azure` run read-only cloud scans through
  the public Runtz Security API and upload evaluated results to the workspace.
  Check implementations remain in Security and update independently of the CLI.
- Each cloud command has a `config` subcommand and guided first-run setup.
  Configuration uses the existing owner-only Runtz config file and preserves
  login and other provider settings. Secrets are hidden at prompts.
- Cloud commands support the standard severity gates, provider secret environment
  variables for CI, and `--security-endpoint` / `RUNTZ_SECURITY_ENDPOINT` for
  self-hosted installations. Hosted development and production endpoints remain
  separate, with workspace-token verification in both services.

### Requirements

- Cloud commands require the matching Security deployment with `/v1/cli/*`
  endpoints and an engine with cloud-result ingestion. Credentials are sent
  over HTTPS for request-scoped validation and scanning. Existing SCA, SAST,
  host, container and Kubernetes scan commands keep their current behavior.

## [1.0.0-rc14]

### Changed

- `runtz update` no longer fails with `permission denied` when the binary is
  installed in a root-owned directory such as `/usr/local/bin`. After you
  confirm the update, it retries the install through `sudo` and asks for your
  password. The swap stays atomic. Runs without a terminal keep the previous
  error and hint.

## [1.0.0-rc13]

### Fixed

- `runtz host` matches kernel CVEs against the running kernel (`uname -r`)
  only. Kernels that are installed but not running (old ones waiting for
  `apt autoremove`, or a newer one waiting for a reboot) stay in the package
  inventory without CVEs, so removing them no longer makes hundreds of
  "fixable" CVEs disappear from the Hosts dashboard. The CLI lists the
  skipped kernels and says when a newer kernel needs a reboot. Covers
  Debian/Ubuntu and RPM (RHEL, Rocky, Alma, SUSE) hosts.
- Host and container scans follow OSV pagination. Packages with more than
  1000 advisories (the Ubuntu kernel has about 3500) were cut off at the
  first 1000 without notice.

## [1.0.0-rc12]

### Fixed

- `install.sh` no longer prints the expected GitHub `404` while falling back
  from a missing stable release to the newest prerelease.

## [1.0.0-rc11]

### Added

- `runtz whoami --json` prints a stable, machine-readable authentication status
  for integrations such as the Runtz VS Code extension. When no token is
  configured it reports `authenticated: false` without failing.

## [1.0.0-rc10]

### Fixed

- `runtz host` on Windows now exits with the clear message
  `Host scanning is not supported on Windows` instead of attempting to read
  Linux's `/etc/os-release`.

## [1.0.0-rc8]

### Added

- `runtz login` — verifies a workspace token against the platform
  (`GET /api/v1/keys/verify`, runtz ≥ 1.0.0-rc12) and stores it in
  `os.UserConfigDir()/runtz/config.json` (dir `0700`, file `0600`), so scan
  commands no longer need `--token`. A self-hosted `--endpoint` is stored
  alongside the token and kept across logout/re-login. Reads the token from
  a hidden prompt on a TTY, from stdin when piped, or from `--token`.
- `runtz logout` — removes the stored token (keeps a stored self-hosted
  endpoint) and warns when `RUNTZ_TOKEN` is still set in the environment.
- `runtz whoami` — shows the workspace, key name/prefix/expiry, endpoint and
  where the current token comes from (flag, environment or stored login).
- `RUNTZ_CONFIG_DIR` overrides the config directory.

### Changed

- Scan commands resolve credentials as `--token` > `RUNTZ_TOKEN` (or the
  deprecated `RUNTZ_API_KEY`) > stored login, so CI keeps passing secrets
  explicitly while interactive use is just `runtz host`.
- The no-token error now points to the fix:
  `no token configured: run 'runtz login', pass --token, or set RUNTZ_TOKEN`.
- `runtz <cmd> --help` no longer echoes a token set in the environment as
  the `--token` flag default.

## [1.0.0-rc3]

### Fixed

- `install.sh`: `resolve_newest_tag`'s `grep -m1` closed its input pipe as
  soon as it matched, SIGPIPE-ing the upstream `curl`; combined with
  `pipefail` this silently killed the script on every run that needed the
  "no stable release yet" fallback (i.e. every run right now, since only
  `-rc` releases exist). Dropped `-m1` — `per_page=1` already limits the
  API response to one release, so the match is unaffected.
- `install.sh`: the sudo-vs-direct-write check used `[ -w "$INSTALL_DIR" ]`,
  which is false for a directory that doesn't exist yet (e.g. a fresh
  `RUNTZ_INSTALL_DIR=$HOME/.local/bin`, the documented custom-directory
  example), forcing an unnecessary `sudo` prompt. Now tries `mkdir -p`
  first and only escalates if that — or the resulting directory's
  writability — actually requires it.

## [1.0.0-rc2]

### Changed

- Installer moved from `get.runtz.dev` to `https://runtz.dev/install.sh`.
- `install.sh` now verifies the downloaded binary's SHA-256 against the
  release's `checksums.txt` (matching `runtz update`), guards for missing
  `curl`/`sha256sum`/`shasum`, skips `sudo` when already root, and retries
  the download once on a transient failure.

## [1.0.0-rc1]

Initial public release of the CLI as its own repository (split out from
`runtz-dev/runtz`).

### Added

- `sca`, `sast`, `host`, `container` and `k8s` scans that send results to a
  runtz engine.
- `runtz update` self-updater (`--check`, `--yes`) with SHA-256 verification of
  the downloaded binary.
- CI/CD severity gates on every scan (`--critical-threshold`, `--high-threshold`,
  `--medium-threshold`, `--low-threshold` and matching `RUNTZ_*_THRESHOLD` env
  vars) that exit with code `3` when tripped.
