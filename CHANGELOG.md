# Changelog

All notable changes to `@useauthio/cloudflare-workers` are documented here. This
project adheres to [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] — 2027-01-01

### Breaking
- Machine-to-machine (client-credentials) tokens are no longer returned as user sessions. `verify` and `verifyRequest` return `null` for them unless `allowM2M: true` is set. With that option the session has `m2m: true` and `userId` is the client id. Widget, developer and platform tokens are refused too.

### Security
- When `projectId` is configured, a token with no `project_id` claim is now
  rejected (previously accepted with a warning). Matches `@useauthio/node`.
- Malformed percent-encoding in the `authio_session` cookie no longer throws;
  the cookie is ignored.

## [0.2.0] — 2026-06-12

### Changed
- **Renamed npm package `@authio/cloudflare-workers` → `@useauthio/cloudflare-workers`.** The
  original `@authio` scope could not be claimed on npm, so every Authio
  SDK now publishes under the organization scope `@useauthio`. Install
  with `npm install @useauthio/cloudflare-workers` and update imports accordingly.
  The old `@authio/cloudflare-workers` name is retired; releases below this entry were
  published (or prepared) under the old name and are kept for history.

