# Security Policy

## Supported versions

Sentinel is in maintenance mode. Only the latest published release on npm
(`@uncommon-carp/sentinel`) receives security fixes.

| Version | Supported |
| ------- | --------- |
| 1.x     | ✅        |
| < 1.0   | ❌        |

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report privately through GitHub's
[private vulnerability reporting](https://github.com/uncommon-carp/sentinel/security/advisories/new).
Include the Sentinel version, how you ran it, and steps to reproduce.

This is a solo-maintained project in maintenance mode, so responses are
best-effort. Expect an acknowledgement within 14 days.

## Scope

In scope: vulnerabilities in Sentinel itself, such as unsafe handling of
untrusted OpenAPI specs or target responses, credential leakage (in reports,
logs, or S3 uploads), and issues in the published npm package or Dockerfile.

Out of scope: findings Sentinel reports about a target API, and false
positives or negatives in scan results. Open a regular issue for those.
