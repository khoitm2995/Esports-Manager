# Security Specification — LMHT Esports Manager Cloud Saves

## 1. Data Invariants & Relationship Mapping
- **Master Source of Truth**: `/users/{userId}` is the root owner document for each verified authenticated player (`request.auth.uid == userId && request.auth.token.email_verified == true`).
- **Saves belong to Users**: `/users/{userId}/saves/{saveId}` cannot exist or be accessed without an authenticated, email-verified owner matching `userId` and an existing parent `/users/{userId}` profile (Master Gate).
- **Chunks belong to Saves**: `/users/{userId}/saves/{saveId}/chunks/{chunkId}` cannot be created or updated without atomic verification (`existsAfter`) of its parent `/users/{userId}/saves/{saveId}` document and strict owner/saveId binding.
- **No Public PII**: User profiles contain no public reads; all three collections are strictly owner-only with `email_verified == true`.
- **Temporal & Ownership Immutability**: `createdAt`, `uid`, `ownerId`, `slotId`, `saveId`, and `chunkIndex` are immutable after creation; `createdAt` (on create) and `updatedAt` (on create/update) must strictly equal `request.time`.

## 2. The "Dirty Dozen" Adversarial Payloads (Must All Return `PERMISSION_DENIED`)

1. **Unauthenticated Read/Write**: Read or write `/users/alice` when `request.auth == null`.
2. **Unverified Email Bypass**: Create `/users/alice` with `request.auth.uid == 'alice'` but `request.auth.token.email_verified == false`.
3. **Cross-User Profile Hijack**: Authenticated verified user `bob` attempts to read or write `/users/alice`.
4. **Shadow Field Injection (UserProfile)**: Create `/users/alice` with all valid fields plus ghost field `{ "isAdmin": true }`.
5. **Provider Allowlist Poisoning**: Create `/users/alice` with `providers: ["google.com", "fake-provider"]` or 6+ items.
6. **ID Poisoning Attack**: Create `/users/alice/saves/bad$id..with..1500chars` with invalid characters or length > 64.
7. **Orphaned Save Slot Write**: Create `/users/alice/saves/slot_1` when `/users/alice` does not exist (violates Master Gate).
8. **Identity Spoofing in Save Slot**: User `alice` creates `/users/alice/saves/slot_1` with `ownerId: "bob"`.
9. **Client Timestamp Forgery**: Create `/users/alice/saves/slot_1` with client-forged `createdAt` or `updatedAt` != `request.time`.
10. **Immutable Field Tampering on Update**: Update `/users/alice/saves/slot_1` attempting to alter `createdAt`, `ownerId`, or `slotId`.
11. **Value Poisoning / Oversized Payload**: Update `/users/alice/saves/slot_1` with `slotName` > 80 chars, `encoding: "raw-json"`, or `chunkCount: 99`, or create a chunk with `payload` > 500,000 bytes or `byteLength != payload.size()`.
12. **Orphaned Chunk Write / Unscoped List Scrape**: Create `/users/alice/saves/missing_slot/chunks/chunk_0` without parent save existing (fails `existsAfter`), or user `bob` attempts `list` on `/users/alice/saves`.
