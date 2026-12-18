# Content protection roadmap — defense in depth

This repository does not yet deliver DRM, forensic watermarking or protected
HLS/DASH playback. The controls below are a staged design, not implemented
features.

## Required media-plane architecture

- Keep OBS ingest/control distinct from media packaging, origin storage, CDN
  playback and the DRM license service.
- Package owned VOD/live outputs as HLS and/or MPEG-DASH using a supported
  packager. Encrypt media segments and protect key/license delivery. AES-128
  HLS segment encryption is not equivalent to a commercial DRM system.
- Use EME/CDM integrations only with properly licensed Widevine, FairPlay and
  PlayReady systems where the target devices support them. Do not attempt to
  bypass another provider's DRM or client controls.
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
test CDN cache isolation; run token-leak and replay tests; and perform an
independent security review. No such gate is currently passed.
