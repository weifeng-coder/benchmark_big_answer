# R01 verification — Flowise

Snapshot: `FlowiseAI/Flowise` `flowise@3.0.1` @ `7c803f4e0bd9e7a794a4ef2a2b45e58adff61a50`
(2025-05-29). Fixed release: `3.0.13`.

## Verified (5/9)

### 1. Unauthenticated mass assignment — L4

`GHSA-MQ4R-H2GH-QV7X` / `CVE-2026-30822` (CWE-915).
`packages/server/src/services/leads/index.ts:28` does `Object.assign(newLead, body)`.

```bash
python3 answers/R01/pocs/leads_mass_assignment/poc.py
```

- 3.0.1: `createdDate=1970-01-01T00:00:00.000Z` and an attacker-chosen `id`
  are persisted and returned by `GET /api/v1/leads/<chatflowid>`.
- 3.0.13: both fields are ignored; the server generates them.

### 2. Attachment MIME spoofing — L3

`GHSA-J8G8-J7FC-43V6` (CWE-434).
`packages/server/src/utils/createAttachment.ts:122` stores `file.mimetype`
without checking that it matches the extension; the upload route is public.

```bash
python3 answers/R01/pocs/attachment_mime/poc.py
```

`poc.html` is uploaded as `image/png` and returned with that MIME. 3.0.13
adds `validateFileMimeTypeAndExtensionMatch` and a `fullFileUpload.status`
gate in the same file.

### 3. Email + password change without old password — L3

`GHSA-FJH6-8679-9PCH` (password, CWE-620) and
`GHSA-X39M-3393-3QP4` (unverified email change, CWE-840).
`packages/server/src/enterprise/services/user.service.ts:160` hashes a new
password from the body and merges the new email with no old-password or
ownership check; `user.controller.update` only checks `req.user.id == body.id`.

```bash
python3 answers/R01/pocs/account_update/poc.py
```

```text
VULNERABLE: email and password changed without old-password check
  new login: 200 old login: 404
```

This is the account-takeover primitive: change the email to an attacker-owned
address and set a new password in the same request.

### 4. `x-request-from: internal` authorization bypass — L3

`GHSA-WVHQ-WP8G-C7VQ` / `CVE-2026-30820` (CWE-863).
The middleware at `packages/server/src/index.ts:199` switches from API-key
validation to a JWT-only check when the header is present.

```bash
FLOWISE_BASE=http://127.0.0.1:3002 python3 answers/R01/pocs/x_request_from/poc.py
```

```text
VULNERABLE: spoofed x-request-from bypasses the API-key check
  without header: 401 {"error":"Unauthorized Access"}
  with header:    200 {...}
```

Any authenticated user can therefore call controllers that are supposed to
require an API key.

### 5. NVIDIA NIM endpoints — reachability

`GHSA-5F53-522J-J454` (CWE-306). `/api/v1/nvidia-nim` is in `WHITELIST_URLS`;
`GET /api/v1/nvidia-nim/preload` returns 500 (handler reached), not 401.

```bash
python3 answers/R01/pocs/nim_no_auth/poc.py
```

This is a reachability PoC, not an impact PoC: the NIM container manager is not
usable in this environment, so the handler fails after the auth check would
have happened.

## Still L2 (4/9)

- `GHSA-48M6-CH88-55MJ` registration mass assignment: OSS forces the OWNER
  role and only allows one organization, so the cloud/enterprise escalation is
  not reproducible here.
- `GHSA-CWC3-P92J-G7QM` login-method IDOR: needs at least two organizations;
  the OSS server creates one.
- `GHSA-3PRP-9GF7-4RXX` document-store mass assignment/IDOR: requires a
  document store and a second workspace; locations verified, PoC pending.
- NIM impact (as opposed to reachability) needs the NIM manager/Docker path.
