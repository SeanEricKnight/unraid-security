# Changelog

## 1.0.2 - 2026-12-29

- Fixed a false pass: the public SMB, public NFS and flash share checks now report `unknown` when their configuration is missing, unreadable or empty.
- A share proven to be public is still reported, even if other share files cannot be read.

## 1.0.1 - 2026-12-29

- Fixed a false pass: Telnet, FTP and SSH listener checks now report `unknown` when listener data cannot be collected (#2). The management-listener summary does the same.
- `netstat` is now tried when `ss` is present but fails.
- Added tests for missing, failing and empty listener sources.

## 1.0.0 - 2026-09-04

Initial working base model.

- Replaced the placeholder Vue UI with a traditional Unraid WebGUI `.page` implementation.
- Added a read-only scanner that emits structured JSON.
- Added checks for root account protection, Telnet, FTP, SSH authentication, public SMB shares, flash-share exposure, public NFS exports, WebGUI TLS, common management listeners, and installed Unraid version.
- Explicitly distinguishes local listeners from proven Internet exposure.
- Added fixture-based tests for insecure and secure configurations.
- Reworked the plugin installer so runtime source is installed from an immutable pinned Git commit rather than executing whatever happens to be on `main` at install time.
