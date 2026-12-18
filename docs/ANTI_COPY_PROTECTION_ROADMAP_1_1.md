# Content protection roadmap — defense in depth

Status: a local playback-authorization primitive is implemented. No media
gateway, CDN, segment encryption, commercial DRM or forensic watermarking is
connected to the application.

## Implemented: signed short-lived playback grants

\`adultcam/playback_tokens.py\` issues and verifies HMAC-SHA256 grants with:

- maximum lifetime of 900 seconds (default 300 seconds);
- fixed issuer, audience and \`hls:read\` scope;
- binding to a pseudonymous subject, asset ID and session ID;
- strict claim/header validation, canonical base64url and duplicate-JSON-key
  rejection;
- constant-time signature comparison and a bounded token size;
- \`kid\`-based signing-key rotation: old keys can remain available until their
  grants expire, then removing a key revokes all grants signed by it.

The module is a domain/security primitive only. It is not connected to a
playback endpoint, media server, packager, CDN, entitlement database or DRM
license service. The token is a bearer credential: anyone who obtains it can
replay it until expiry unless the eventual gateway invokes the revocation
check on every authorization decision. The current \`jti\` is an identifier,
not one-time-use enforcement.

A durable SQLite revocation repository is now present in
\`adultcam/playback_revocations.py\`. It stores only the random JTI, revoked and
expiry timestamps, and a bounded reason code; writes are idempotent and expired
tombstones can be purged. The verifier accepts an injected revocation callback
and fails closed if the repository cannot be checked or returns an invalid
state. This is a tested building block, not yet integrated into an HTTP
playback endpoint or scheduled retention worker.

Tokens must be sent in an Authorization header, never in URLs. No token or
signing secret should be written to logs or analytics.

Tests:
\`python -m pytest -q tests/test_playback_tokens.py\`

## Required media-plane architecture

- Keep OBS ingest/control distinct from media packaging, origin storage, CDN
  playback and the DRM license service.
- Package owned VOD/live outputs as HLS and/or MPEG-DASH using a supported
  packager. Encrypt media segments and protect key/license delivery. AES-128
  HLS segment encryption is not equivalent to a commercial DRM system.
- Use EME/CDM integrations only with properly licensed Widevine, FairPlay and
  PlayReady systems where the target devices support them. Do not attempt to
  bypass another provider's DRM or client controls.
- Add an entitlement service and a server-side JTI/session revocation store
  before using playback grants for real content delivery.
- Issue short-lived, audience-scoped signed cookies or URLs; keep signing keys
  outside the app database and rotate them. Redact tokens from access logs,
  traces, crash reports and analytics.
- Apply per-viewer forensic watermarking at packaging/playback time using a
  pseudonymous session reference. Keep the identity mapping in a separate,
  access-controlled store with a retention policy.
- Add concurrency limits, rapid entitlement revocation, key rotation,
  suspicious-session detection and incident evidence retention.
- Enforce \`Cache-Control: no-store\` and a restrictive \`Referrer-Policy\` on
  playback authorization and key endpoints. Do not put long-lived bearer
  credentials in URLs.

## Important limit

No browser or app can guarantee that a viewer will never copy a picture: an
external camera or compromised endpoint can capture the display. DRM and
watermarking raise the cost of copying, enforce access rules and help attribute
leaks; they do not make copying physically impossible.

## Release gates

Before claiming protected playback: integrate a licensed DRM provider; verify
license denial, expiry, revocation, key rotation and device compatibility;
confirm the watermark survives re-encoding/cropping within documented limits;
test CDN cache isolation; run token-leak and replay tests including revocation;
and perform an independent security review. No such gate is currently passed.
