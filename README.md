# p2p-core

Security-critical core of a serverless, end-to-end encrypted messenger.

## What's implemented (protocol v2)

- **Double Ratchet (direct chats):** libsignal (Signal's official Rust library, pinned to commit 10415b1).
  Setup is PQXDH with a Kyber1024 prekey. Each device publishes a bundle signed by its Ed25519
  identity, and every direct text, edit, delete, media, and emoji message is ratchet-encrypted.
  Prekeys rotate weekly and the previous generation is kept, so in-flight first messages still decrypt.
  Bundles are timestamped, and stale or replayed ones are ignored. A new identity key from a contact
  (for example, after a reinstall) starts a fresh session. Sending before a session exists fails with `NoSession`. Rosters, bundles, and group messages are
  not ratchet-encrypted. Session state is stored encrypted in the vault.
- **Media and emoji:** image (PNG, JPEG, GIF, WebP, up to 8 MiB), sticker (PNG or WebP, up to
  512 KiB), video (MP4 or WebM, up to 15 MiB), and emoji (up to 32 bytes). Content is checked against
  its magic bytes on send and receive. Decoding media is still a UI-side attack surface, so run
  decoders sandboxed.
- **Text limit:** 1 MiB of UTF-8 text, for text, replies, and edits alike.
- **Disappearing messages:** a per-message self-destruct timer of at most 365 days. The timer is
  signed, and receivers enforce it too. A separate "disappear on screen lock" option marks a message
  (the flag is signed in the frame). Calling `onScreenLock` on this device removes every marked message.
  The app calls it when the screen turns off. Receivers must honor both options. A malicious peer can
  keep a copy, so treat these as a deletion request, not a guarantee.
- **Inbox index:** `recentMessageIds` lists received messages (until they expire), for the UI.

- **Identities:** Ed25519 (signing) and X25519 (key agreement), zeroized on drop.
- **Envelopes:** ephemeral X25519 + XChaCha20-Poly1305. The sender's identity is encrypted, and
  the send time, self-destruct deadline, and silent flag are all signed. Version 1 is rejected.
- **Messages:** text with an optional reply reference, edits (original sender only), and
  delete-for-everyone (sender or group admin).
- **Large messages:** bodies up to 16 MiB are split into parts. Each part is its own signed,
  encrypted envelope with its own ACK and retry. The receiver stores parts under derived ids
  until all have arrived, then assembles the message and deletes the parts. Partial messages are
  discarded after 7 days.
- **Vault:** SQLite (WAL, secure delete). Each record has a random data key wrapped under the
  device master key. Retention is 30 days for chats and 365 days for groups; custom values run
  from 1 day to 10 years. Shortening applies to existing messages. Lengthening applies only to
  new ones. The effective expiry is the earlier of the policy and the sender's self-destruct.
- **Scheduled sends:** encrypted at rest until due, and kept until the send is confirmed.
- **Group policy:** admin-signed and versioned. The admin key is pinned at registration, and
  replays and rollbacks are rejected.
- **Transport:** Noise_IK over TCP. The sender pins the recipient's key from the contact QR
  exchange, and the listener accepts only contacts. Several envelopes share one session, and
  each is ACKed separately. An ACK is sent only after the message is durably stored.
- **Messenger pipeline:** an outbox with exponential backoff (30 s up to 6 h, abandoned after 7
  days). Flushing groups envelopes by recipient so each recipient gets one session.
- **Group chats:** the admin signs a versioned roster of members, and the roster is sent to each
  member. A group message fans out as one encrypted envelope per member. Receivers accept group
  messages only from roster members. Edits are limited to the author. Deletes can be made by the
  author or the admin. Removed members are notified and stop receiving group messages. Rosters
  can't roll back, since each version must be higher than the last.
- **Relay (store-and-forward, SQLite-backed):** `RelayServer::bind_persistent` keeps queued envelopes and
  the relay's key across restarts. The key is stored in plaintext in that file, so protect it. when direct delivery fails, an envelope goes to a relay if one is
  configured. The relay holds ciphertext until the recipient fetches and ACKs it. Clients connect
  with Noise_NK and pin the relay's key. Senders stay anonymous to the relay. Fetch and ACK need a
  signature from the recipient over a per-session nonce, so no one can read another inbox.
- **NAT traversal (current):** direct connection first, then the relay fallback. Devices behind
  NAT reach each other through the relay. Direct UDP hole punching is not implemented.
- **FFI (`--features ffi`):** `FfiMessenger` exposes `sendText`, `sendEdit`, `sendDelete`,
  `scheduleText`, `releaseScheduled`, `flush`, `fetchText`, `pendingCount`, `startListener`,
  `stopListener`, `setRelay`, `setAddress`, `pollRelay`, `createGroup`, `updateGroupMembers`, and
  `sendGroupText`. `FfiRelay` hosts a relay. Errors are coarse, and send options are grouped in `FfiSendOptions`.

## Contacts, invites, and QR codes

- **Invites (`invite.rs`):** a checksummed string, `P2P1` plus base32, with the device's identity key,
  its address, a one-time nonce, a 24-hour expiry, and an optional relay. Pasted invites tolerate spaces
  and lowercase. `qr_svg` renders any text as an SVG QR code.
- **Automatic contacts:** the scanner calls `accept_invite`, which sends a signed `Hello` (its identity,
  address, key bundle, and the nonce) to the inviter. The inviter adds the scanner only if the nonce is one
  it issued, unexpired, and unused, then sends its own bundle back. The invite is consumed on first use.
- **Transport:** any key that completes the Noise handshake may connect. Authorization moved into the
  message layer, so a contact added a moment ago can reach the listener without a restart. (Before this
  change, a listener only accepted contacts that existed when it was bound.)
- **Relay quotas:** `RelayLimits` caps the items stored per recipient and in total. Beyond the cap, PUTs fail.

**Gateway, listener, and sender (this round):**
- *Listener:* blocks in `accept` and is woken by a connection on drop, so a dropped listener frees its port at once
  (no polling). Each IP address may hold at most `MAX_CONNECTIONS_PER_IP` (8) connections, so one host can't take every slot.
- *Gateway (relay):* PUTs are rate-limited per source address with a token bucket (`puts_burst`, `puts_per_second`).
  Storage is capped per recipient by bytes (`max_bytes_per_recipient`) as well as by items, and in total.
- *Sender:* a flush delivers to up to 16 recipients at once, one session each. Retry delays are jittered between
  half and the full backoff, so a recovered relay isn't hit by everyone at once.

Not built yet: rate limiting for connection attempts from strangers at the message layer, removing a contact, and QR scanning
(the camera is an app concern). Invite addresses must be reachable, so behind NAT an invite needs a relay.

## Message size

| Limit | Value |
|---|---|
| One envelope's payload (`MAX_MESSAGE`) | 60 KiB |
| Body per envelope (after the 20-byte frame header) | 61,420 bytes |
| Largest body (`MAX_BODY_BYTES`) | 16 MiB, split into at most 274 parts |
| Largest plain text (`MAX_TEXT_BYTES`) | 16 MiB minus 2 bytes, UTF-8 bytes not characters |
| Text with a reply reference | 16 bytes less than the above |

Oversize messages fail with `MessageTooLarge` before anything is queued.

## Tests

Run `cargo test --features ffi`. The build needs `protoc` installed (for libsignal). This covers 47 unit tests, 4 property-based tests on the
untrusted-input path, 8 transport tests over loopback, 14 messenger tests, 5 group tests, 5 relay
tests (including restart survival), and 5 FFI tests (including group and relay flows), 133 in total. Clippy runs clean with `-D warnings`. The messenger tests take about 25 seconds in
debug mode, mostly from the 16 MiB boundary test.

## Not implemented yet

- Ratchet sessions for group chats. Groups still use per-member envelopes, not sender keys.
- A user-facing warning when a contact's identity key changes (the core accepts the change, after
  verifying it with the contact's Ed25519 key, but nothing tells the user).
- Automatic bundle republishing. Rotated bundles reach contacts only when `publishBundle` is called again.

- Hybrid post-quantum handshake (X25519 + ML-KEM).
- UDP hole punching and a rendezvous service. Direct connection needs a reachable address.
- Group rosters have a single admin. Multi-admin needs threshold signatures.
- Group edits and deletes, and group scheduling, are not exposed through FFI yet.
- Reply and edit metadata in `fetchText`, which returns text only.
- A UI-facing "failed" state for abandoned messages.
- Multi-admin groups (needs threshold signatures).
- Cross-device sync of scheduled items and policies.

## Known limits

- Group fan-out: a group message costs one envelope per member, so large groups send more data.
  Member addresses come from the app's address book, which is set manually for now.
- Relay: sees recipient keys, envelope sizes, and timing. It does not see senders.
- Clocks: self-destruct and scheduled sends depend on device clocks. A sender whose clock runs far
  behind may produce a deadline the receiver treats as already expired.
- Large sends: a 16 MiB message is held in memory on the receiver while it's assembled.
- Backups: a backup taken before expiry still contains the data. Keep the master key in
  non-exportable hardware-backed storage.
- Retention is enforced on this device only. Peers must honor the signed expiry themselves.

## Android test app

`android/` is a deliberately simple Compose app for testing. It has no key hardening and is not
for real conversations. `android/README.md` explains how to build and use it.
`.github/workflows/ci.yml` runs the Rust tests and clippy, and builds the native libraries,
the Kotlin bindings, and a debug APK. The bindings and native libraries are generated in CI and not committed.

## Commands

    cargo test --features ffi
    cargo clippy --all-targets --features ffi -- -D warnings
    cargo build --features cli
    cargo run --features cli --bin uniffi-bindgen -- generate \
        --library target/debug/libp2p_core.so --language kotlin --out-dir ../android/app/src/main/java

## Warnings

This code has not been audited. Do not use it to protect real conversations yet.
`FfiIdentity::secret_key` and `FfiMessenger` key handling return or accept secret material across
the FFI boundary. Store secrets in platform secure storage, and wipe copies after use.
