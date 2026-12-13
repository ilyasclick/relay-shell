# RDCX ChatGPT Library binary upload — 2026-12-12

## Status

- Implementation: **DONE in isolated branch** `rdcx-library-binary-upload-20261212`
- Production deployment: **NOT PERFORMED**
- Live RDCX SFTP leg: **PASS**
- Full ChatGPT Library → RDCX E2E: **BLOCKED** pending production deployment, connector refresh, and a live OpenAI file-parameter handoff.
- No production Gateway source, service, registry, connector manifest, or tenant configuration was changed.

## Scope

This change adds one MCP tool, `upload_file(device_id, path, file)`, for Library/ChatGPT file → authorized RDCX host. It deliberately does not add a second SFTP implementation, binary Base64 arguments, arbitrary URL fetch, overwrite, append, or host → Library operation.

The existing RDCX `_backend_call(..., "ssh_upload", ...)` implementation is reused. Existing `ssh_download` remains untouched. The existing Maestro 0.6.4 Library/host transport is not duplicated.

## Current production baseline and exact overlay

Production Gateway source was read from `/opt/rdcx-mcp/gateway.py` and hashed before any work:

- Production `gateway.py` SHA-256: `f500ea495a9c7d3c0393b859f25cc3cdd41832e11370feba126dca56a0f6ee53`
- Production service user: `rdcx-gateway` (UID 994), group `rdcx-gateway`; supplementary `rdcx-spool`.
- `/var/lib/rdcx-spool`: `root:rdcx-spool`, mode `2770`.
- Production Gateway file: `root:rdcx-gateway`, mode `0640`.

The GitHub hardening branch base is commit `f0534a966d0e89fd56ae181113239922e74496e4`. It is not byte-identical to current production. The patch below was therefore generated separately against the exact production SHA above; do not deploy the branch's `gateway.py` wholesale.

Production overlay artifacts:

| Artifact | SHA-256 | Size |
|---|---|---:|
| `gateway.production.patch` | `91694ef5153b3ade2f4cc6067ca3388cdec4d3156b68c23e00f2b464503ce028` | 10,357 bytes |
| `gateway.production.patched.py` (verification copy only) | `de0b487a26ae8f963400f647960e22b852895745e7af0ceb507d0c7fdae9a995` | 70,214 bytes |
| `binary_upload.py` | `151bd53f797d760e3cc94cf6e3185e7a05d39d7b5e32b0d690b4d6b4219b4feb` | 24,973 bytes |

The patch applies cleanly with `patch --dry-run -p1` against the captured production source. The helper is a separate file; production import fallback supports the flat deployment layout (`/opt/rdcx-mcp/binary_upload.py`) as well as the repository package layout.

## Data flow

1. ChatGPT supplies a file object through the MCP `openai/fileParams` metadata on the `file` argument. Schema fields: `download_url`, `file_id`, optional `mime_type`, optional `file_name`.
2. RDCX authenticates the caller and resolves the tenant, then `_device_for(..., "files")` verifies the device grant.
3. A destination is accepted only under that tenant's explicit `file_upload_roots[device_id]` allowlist. Missing configuration denies the operation.
4. The Gateway downloads from the exact HTTPS host `files.oaiusercontent.com`. It does not follow redirects, use ambient proxies, or accept arbitrary URLs. DNS answers must all be public; the connection is pinned to a validated IP while TLS still verifies the hostname.
5. The local spool file is random-named, created with `O_EXCL`/`O_NOFOLLOW`, mode `0600`, streamed in bounded chunks, and hashed while downloading. Limit: 100 MiB.
6. A random remote staging name is created in the destination directory. Existing SFTP transport uploads the bytes.
7. The target host independently checks regular-file status, exact size and SHA-256. It refuses reparse points/symlinks and unsafe writable directory ancestry.
8. Commit is atomic and no-overwrite: POSIX uses same-directory hard-link creation followed by staging unlink; Windows uses same-volume `File.Move` without overwrite.
9. Temporary local and remote staging files are removed. Cleanup failure is returned explicitly; the tool does not retry an uncertain transfer.

## Security controls

- Tenant/device ACL: `_principal` and `_device_for(registry, tenant, device_id, "files")` run before file retrieval or remote operations.
- Per-tenant/per-device destination roots; no global unrestricted root.
- Path traversal, UNC/device paths, Windows alternate data streams, reserved names, invalid components, and paths outside configured roots are rejected.
- SSRF controls: exact host allowlist, HTTPS only, port 443 only, no userinfo/fragments, no redirects, public DNS only, IP pinning, TLS hostname verification.
- No cookies, bearer credentials, or signed URL are logged or returned.
- No Base64 payload is placed in model context.
- Maximum size 100 MiB; `Content-Length` and streamed size are both checked.
- Local spool mode `0600`; remote staging names are random and exclusive.
- Remote SHA-256 and byte length are independently verified.
- Atomic commit; destination must not already exist. Overwrite is intentionally unsupported in v1.
- SFTP uses the existing authorized Gateway identity and host-key policy. No key is copied or exposed.
- No new service credential, endpoint, public storage, root PTY, or authentication bypass.

## Verification

### Automated tests

`test_binary_upload.py`: **25/25 PASS** against an isolated copy of the exact current production Gateway source with the production overlay applied. Executed under the actual `rdcx-gateway` service UID, without starting or changing the service.

Coverage includes:
- `openai/fileParams` metadata and Pydantic input schema;
- exact host/scheme/port checks, invalid file IDs/names, redirect rejection;
- private-address DNS rejection before connect;
- bounded download with and without `Content-Length`, truncated-length rejection;
- Windows and POSIX destination allowlists, traversal, UNC, ADS, reserved names, trusted directory-owner checks;
- POSIX no-follow directory traversal, owner/mode checks, symlink-parent refusal, no-overwrite commit;
- SHA mismatch refusal and verified remote cleanup;
- cleanup failure reporting;
- foreign-tenant denial before download or backend invocation;
- Windows command-line length below the `cmd.exe` limit.

`py_compile` passed for the production-patched Gateway, helper, and tests.

The historical `test_gateway.py` from the GitHub hardening branch was also attempted against current production source. Two existing tests expect `read_file_bytes`, which is present in that branch's newer source but absent from current production. This is a pre-existing source/test-fixture mismatch, not an upload test failure; the production patch intentionally does not import or introduce that unrelated API.


### Repository CI qualification

- Main CI passed on Python 3.12 and 3.14: Ruff, mypy --strict, and the full pytest/coverage suite all passed. The privileged seccomp-notify end-to-end test passed on Python 3.14; the Python 3.12 job skipped that platform-specific test.
- Gitleaks, CodeQL, Dependency Review, documentation checks, and the separate RDCX Gateway Security and Regression workflow passed.
- Ubuntu 24.04 and 26.04 package/install/recovery rehearsals passed. The separate cross-version recovery rehearsal remains failed because its audit of the frozen legacy `tests/fixtures/upgrade-v0.3/runtime.lock` found 5 known vulnerabilities in one baseline package and requires a reviewed disposition.
- The separate pip-audit workflow found 31 known vulnerabilities across the unchanged `filelock==4.2.4` and `opentelemetry-api==1.45.1` pins in development/audit requirements. Reported fixed versions include filelock 4.3.0 (one finding lists 4.2.12) and opentelemetry-api 1.45.2. This PR changes no dependency manifests and does not suppress or waive findings. The repository CI aggregate and release-preparation rehearsal therefore remain blocked by pre-existing dependency-audit state, not by the new upload tests.

### Live Windows transport acceptance

Authorized test device: `win10-ilyas` (Windows 10 Pro 19045). Test root was created with protected ACL for the test user, SYSTEM, and Administrators.

- Test payload: 1,025 bytes, binary data including NUL and non-UTF-8 bytes.
- SHA-256: `a0436565332dd66f8c0b3816fc1931c41df672764f5d571e1d5397dc0248d61a`
- Existing RDCX `ssh_upload` performed the SFTP transfer.
- Candidate `upload_file` path executed remote preflight, staging, SHA verification, and atomic Windows move.
- Remote size and SHA-256 readback matched exactly.
- Remote staging file was absent after commit.
- Live negative SHA test: after SFTP upload, the first byte of the staged file was deliberately changed without changing its size. The remote commit rejected the SHA-256 mismatch, staging cleanup was verified, and the destination did not exist.
- Test file and test directory were deleted; subsequent `Test-Path` checks confirmed both absent.

This validates the real Gateway SFTP → Windows host leg and remote commit logic. The ChatGPT-signed URL fetch was exercised with mocked HTTP responses in automated tests, not a live ChatGPT file parameter.

## Known blockers to full Library E2E

1. `voice_library_download` is deployed in Maestro 0.6.4, but current calls returned `BLOCKED_FILE_REFERENCE: this file is unavailable for connector egress` for both a new Remote desktop Library result and the known Orchestration v3 probe. Both files were first successfully materialized with native Files tools, and exact IDs, sizes, SHA-256 values, and `native_export_verified=true` were supplied. No undocumented endpoint or alternate egress was used.
2. The current production RDCX connector does not yet expose `upload_file`; this patch is not deployed. The `openai/fileParams` descriptor was verified in the isolated MCP tool list only.
3. No tenant-specific `file_upload_roots` are configured in production. This is fail-closed by design.
4. A production connector refresh/reconnect is required after deployment so the new MCP tool metadata is loaded by ChatGPT.

## Rollout — requires separate owner approval

Do not execute these steps until the owner separately authorizes production deployment.

1. Verify `/opt/rdcx-mcp/gateway.py` still has SHA-256 `f500ea495a9c7d3c0393b859f25cc3cdd41832e11370feba126dca56a0f6ee53`. If it differs, stop and regenerate/review the overlay.
2. Back up `gateway.py` and the tenant registry. Preserve ownership/modes.
3. Install `binary_upload.py` as `/opt/rdcx-mcp/binary_upload.py`, owner `root:rdcx-gateway`, mode `0640`.
4. From `/opt/rdcx-mcp`, apply `gateway-production-f500ea.patch` with `patch -p1`. Run the dry-run first.
5. Add only explicitly approved per-tenant roots to the existing tenant record, for example:
   `file_upload_roots: {"win10-ilyas": ["C:\\Users\\<account>\\RDCX-Uploads"]}`.
   Use a dedicated directory, not a broad profile root. Windows roots must have no untrusted write ACEs or reparse-point ancestors; POSIX roots must be owner-controlled and not traverse unsafe writable ancestors.
6. Run `/opt/rdcx-mcp/venv/bin/python -m py_compile /opt/rdcx-mcp/gateway.py /opt/rdcx-mcp/binary_upload.py`.
7. Restart `rdcx-mcp-gateway.service` only after approval; verify service health and that `upload_file` appears with `openai/fileParams: ["file"]`.
8. Refresh/reconnect the RDCX Gate connector. Then run a live ChatGPT Library file upload on a disposable destination and independently verify remote size and SHA-256.
9. Verify a second tenant cannot access the device/root and confirm no signed URL appears in logs.

Example commands (deployment only after approval):

```sh
cd /opt/rdcx-mcp
sha256sum gateway.py
cp -a gateway.py gateway.py.backup-20261212-library-upload
cp -a /etc/rdcx-mcp/registry.json /etc/rdcx-mcp/registry.json.backup-20261212-library-upload
install -o root -g rdcx-gateway -m 0640 integrations/rdcx_gateway/binary_upload.py /opt/rdcx-mcp/binary_upload.py
patch --dry-run -p1 < integrations/rdcx_gateway/patches/gateway-production-f500ea.patch
patch -p1 < integrations/rdcx_gateway/patches/gateway-production-f500ea.patch
/opt/rdcx-mcp/venv/bin/python -m py_compile gateway.py binary_upload.py
```

## Rollback — requires separate owner approval

1. Restore the exact `gateway.py` backup and registry backup.
2. Remove `/opt/rdcx-mcp/binary_upload.py` only after the old Gateway source is restored.
3. Restart `rdcx-mcp-gateway.service`.
4. Verify original Gateway SHA-256 `f500ea495a9c7d3c0393b859f25cc3cdd41832e11370feba126dca56a0f6ee53` and healthy service state.
5. Verify `upload_file` is absent from the connector tool list and no tenant upload roots remain.

## Final decision

**DONE:** isolated implementation, production-specific patch, automated negative/positive tests, live authorized Windows SFTP + atomic-commit acceptance, and cleanup verification.

**BLOCKED:** live ChatGPT Library → RDCX upload and production activation. Required gates are the separate deployment approval, tenant root configuration, connector refresh, and a real OpenAI `fileParams` handoff.


## 2026-12-13 follow-up — production default path and File Params diagnosis

This addendum supersedes the earlier rollout/deployment status above where it conflicts; the original 2026-12-12 record is retained as historical evidence.

### Production state

- The initial production upload implementation was applied to the exact captured production baseline and verified as recorded above.
- The 2026-12-13 default-path follow-up was applied to the resulting production Gateway baseline SHA-256 `de0b487a26ae8f963400f647960e22b852895745e7af0ceb507d0c7fdae9a995`.
- Installed Gateway SHA-256 after the follow-up: `1d4b22c0a88df238230cf21313244a20b9cec50bc3906531cadf30db81aded2c`; service readback: active.
- Exact follow-up patch: `integrations/rdcx_gateway/patches/gateway-production-de0b487-default-path.patch`, SHA-256 `7d7ce9ad9d79214b9b587b7a54007f9d5144a20bbf6bc1a2d174d4542cdc7ff5`, 4,112 bytes. It applies to the exact `de0b487...` baseline, not to the older `f500ea...` baseline.
- No tenant registry, device grant, authentication, or egress policy was changed.

### Destination behavior

- Omitted or empty `path`: resolve Windows My Documents or POSIX home directory, then append the original attachment filename.
- The authorized Windows host resolves My Documents to `D:\\Documents`.
- Explicit absolute file paths are used as supplied.
- A trailing directory separator appends the original attachment filename.
- Existing explicit `file_upload_roots[device_id]` restrictions remain enforced. When no explicit root is configured, the destination parent is validated as the bounded upload root and normal device capability/OS permissions still apply.

### Live MCP descriptor readback

- The live Gateway descriptor exposes `openai/fileParams: ["file"]`.
- The top-level `file` input is an object with `download_url`, `file_id`, `mime_type`, and `file_name`; only `download_url` and `file_id` are required.
- `path` is optional in the live server descriptor. The currently connected action wrapper instead advertises `file: string` and requires `path`, so it is stale/incompatible. The deployed server accepts `path=""` as the compatibility form for the default destination.

### File Params E2E status and safe diagnostics

- The previous real invocation reached `validate_file_parameter` and failed with `invalid ChatGPT file id` before any HTTP download, local spool creation, SFTP transfer, or Windows write. No E2E pass is claimed.
- Existing Gateway journal entries contain no file ID or download URL, so the exact object from the earlier invalid-ID attempt cannot be reconstructed retrospectively.
- The test attachment is present in the current conversation; its materialized bytes are 3,616 bytes and SHA-256 matches the owner's expected value.
- A current call through the connected action wrapper with `file=""` reached the Gateway but failed Pydantic validation because `file` arrived as a string rather than an `OpenAIFileParam` object. Omitting `file` is rejected locally because the wrapper marks it required. This confirms a client/action-wrapper schema defect, not a Gateway validator defect.
- Safe diagnostics are now installed in the production helper `/opt/rdcx-mcp/binary_upload.py`: object/field presence, field type, ID length, prefix class, ID-format result, HTTPS result, allowlisted-host match, and port result. It never returns the actual ID, URL, hostname, query, or token. Acceptance and host/egress checks are unchanged.
- Installed helper SHA-256: `a999aff0b1acc1dcad1c3a2af12f4b1ddcf616e191e0d170c4433aafa70baf3a`, 27,930 bytes, mode `0640`, owner `root:rdcx-gateway`. The Gateway was restarted; service readback is active and its process ID changed.
- Exact production diagnostic patch: `integrations/rdcx_gateway/patches/binary_upload-production-151bd53-safe-diagnostics.patch`, 4,923 bytes, SHA-256 `3c02bc616d9166aa8d86e35bb0fef5919792a48941a55fe3f1a3b88815258fc1`, guarded by the original helper SHA-256 `151bd53f797d760e3cc94cf6e3185e7a05d39d7b5e32b0d690b4d6b4219b4feb`.
- Post-install safe-diagnostics self-test passed: invalid synthetic ID was rejected, allowlisted-host match was reported, and raw synthetic ID/URL/token leak checks passed. The current string-type wrapper failure occurs before the safe diagnostics are reached; this does not substitute for the real File Params E2E.
- The current conversation attachment has the expected SHA-256 `62487cf088d7e4062d7a890f2c14a2aba23f3a0fe7af97a5b3b6ab74e6631783`; no reattachment is required.
- The single required owner action is to refresh/reconnect the existing RDCX Gate client integration so its exposed action schema passes the `file` value as the documented `OpenAIFileParam` object and makes `path` optional. Do not change Gateway authorization or egress. After refresh, invoke the existing production `upload_file` against `win10-ilyas` with `path=""`, verify remote size/SHA-256, remove the test file, and verify its absence.
- After the rejected call, the Windows default target was checked again and remained absent. No download, spool, SFTP, or Windows write occurred.
- No manually constructed download URL, alternate export route, prior Maestro `BLOCKED_FILE_REFERENCE` retry, authorization change, or egress bypass was used.
- Library result `/Remote desktop/branches/rdcx-library-binary-upload-20261212/RESULT-v003.md` was saved and byte-readback verified: 7,454 bytes, SHA-256 `45d1ca78da42a41b4c87f2ecc2b8ac4925e7d653731c6b2d96bdb4059cf3c073`.
