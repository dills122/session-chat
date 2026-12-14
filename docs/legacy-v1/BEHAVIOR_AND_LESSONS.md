# Legacy v1 behavior and lessons

Status: historical artifact, outside the v2 specification

Git preserves implementation details at `legacy-v1`. Retain the simple
two-person journey. Replace every security mechanism.

## Product flow worth remembering

1. The inviter chose both display identifiers. The browser generated a UUID room
   ID and participant link.
2. The inviter confirmed sharing the link and participant name before room
   creation and entry.
3. The joiner opened the link and supplied the expected identifier to request
   access.
4. Both saw join/leave notices and exchanged text. Leaving a nonempty room
   triggered a warning about losing access.

## Historical event contract

Shared SDK Socket.IO events included `createSession` (creation), `login`
(request/response), `logout` (leave), `chatToServer` (send), `chatToClient`
(rebroadcast) and `notification` (join, leave, login trouble or timeout).

Messages combined `message`, `room`, `uid`, `timestamp` and bearer `token`.
Login exchanged `room`, `uid` and `referrer` for an ES512 JWT. V2 reserves none
of these names or shapes. Never wrap or reinterpret them as encrypted protocol
objects.

## Historical state and trust model

- Links combined `rid` with SHA-384 of `participant-id + "-" + room-id`. Redis
  tracked availability by SHA-256 of the full link until successful join deleted
  the record. Neither rooms nor links used the available expiry helper.
- Redis held authoritative room lead, participants, creation time and
  `everyoneJoined`. Redis membership and Socket.IO rooms governed delivery. The
  backend rebroadcast plaintext message objects unchanged.
- Browser session storage retained room, participant ID and JWT.

## Security findings to remember

Never revive v1 through adapters or compatibility layers.

- TLS and signed assertions left servers able to read content and fabricate
  state. Deterministic unkeyed hashes offered neither identity proof nor general
  admission. One-use links implied no TTL.
- JWT validation compared decoded user ID with itself, missing caller
  mismatches. Reauthentication and return flows remained incomplete and
  browser-dependent.
- Broad Socket.IO CORS and unauthenticated alert broadcasts expanded exposure.
  Construction and happy-path plumbing tests offered little security evidence.

V2 requires client-owned keys, bounded opaque transport envelopes,
invitation-bound admission, explicit expiry and replay handling, and
state-machine tests independent of UI and network.

## Product ideas retained for v2

- Keep creation quick. Separate invitation sharing from chat transport and
  explain what to share and verify.
- Show joins, departures, timeouts and failures. Warn before destructive exit
  when appropriate.
- Scope display identity to sessions unless admission binds external evidence.
  Initially exclude attachments and rich-content fetching.

## Source pointers in `legacy-v1`

| Evidence | Archived path |
| --- | --- |
| event and payload types | `libs/shared-sdk/index.ts` |
| create/share UX | `apps/chat-frontend/src/app/features/create-session/` |
| join UX | `apps/chat-frontend/src/app/features/login/` |
| chat/leave UX | `apps/chat-frontend/src/app/features/chat-room/` |
| deterministic link construction | `apps/chat-frontend/src/app/services/link-generation/` |
| browser hashing and UUID generation | `apps/chat-frontend/src/app/services/crypto/` |
| server event handling | `apps/chat-backend/src/chat/chat.gateway.ts` |
| room/link state | `apps/chat-backend/src/infrastructure/redis/redis.service.ts` |
| JWT behavior | `apps/chat-backend/src/services/jwt-token/jwt-token.service.ts` |
| local topology | `docker-compose*.yml`, `.docker/`, and `rush.json` |

Use `git show legacy-v1:<path>` to inspect any pointer without restoring v1.
