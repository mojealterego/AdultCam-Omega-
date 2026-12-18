# Platform capability matrix — AdultCam Omega 1.1 development

Status: capability inventory only. No external broadcast adapter is enabled.

## Why the registry exists

An API reference, a stream-key endpoint, or an RTMPS URL is not proof that an
adapter exists, that the account is authorized, or that a provider accepts the
content being sent. The registry therefore separates protocol/API evidence,
content-policy eligibility, adapter implementation and delivery evidence.
The domain function \`evaluate_broadcast_capability()\` is a decision-only,
fail-closed policy check; it never sends network requests.

## Verified public constraints as of 18 December 2026

| Provider | Documented transport/API | Adult explicit content | AdultCam integration status |
|---|---|---|---|
| Twitch | Helix \`Get Stream Key\` requires a user token with \`channel:read:stream_key\`; RTMP is an ingest protocol | Pornographic content is prohibited by Twitch Community Guidelines | Read-only status adapter only; no broadcast adapter; explicit adult route blocked |
| YouTube Live | Live Streaming API creates a \`liveStream\`; the resource exposes \`cdn.ingestionInfo.rtmpsIngestionAddress\` | Explicit content intended for sexual gratification is prohibited by YouTube policy | RTMPS API documented; no broadcast adapter; explicit adult route blocked |
| Chaturbate | Optional owner-statistics read adapter exists in this application | Must be assessed against current provider terms for each operation | Statistics only; not a broadcast connector |
| ShowUp | No authorized ingest API was established in this repository audit | Current terms not independently verified | Manual only |
| TikTok LIVE | No authorized ingest capability was established for this app/account | Current LIVE eligibility and terms require verification | Manual only |

Official evidence:

- Twitch API: https://dev.twitch.tv/docs/api/reference/streams/
- Twitch Community Guidelines: https://safety.twitch.tv/s/article/Community-Guidelines?language=en_US
- YouTube Live Streaming API: https://developers.google.com/youtube/data/live/guides/rtmps-ingestion
- YouTube Nudity & Sexual Content Policy: https://support.google.com/youtube/answer/2802002

The policy decision must be refreshed before enabling any operation. This
matrix does not replace review of regional law, current provider terms, account
eligibility, creator permissions or the actual media being transmitted.

## Runtime invariants

1. \`broadcast_adapter_implemented=false\` for every provider in this release.
2. A documented API never changes \`broadcast_authorized\` to true.
3. Explicit-adult routes to Twitch and YouTube are rejected before any external
   call because the cited policies prohibit the relevant content.
4. Manual-only providers cannot be enabled by changing a UI slot or adding a
   stream key. A reviewed adapter and a new release gate are required.
5. Every catalog record reports \`platform_delivery=UNVERIFIED\` until a
   platform-side receipt is independently validated.
6. No credentials, stream keys, or OAuth tokens are stored in this registry.

## Test

\`\`\`bash
python -m pytest -q tests/test_platform_capability_policy.py
\`\`\`

This test validates only the local capability policy. It is not a platform
integration or delivery test.
