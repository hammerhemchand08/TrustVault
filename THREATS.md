# TrustVault threat model

TrustVault treats the browser, filenames, document IDs and form data as untrusted. SQLite and the process holding the audit key are trusted. Tests run against a disposable local database and synthetic files.

| Guarantee | Risk | Server control | Verification |
| --- | --- | --- | --- |
| G1 | An outsider guesses a document ID or goes directly to a file route | Every route loads the current user's server-side session and checks ownership or the active grant. The original BLOB is read only after that check. There is no public file directory. | `test_private_and_direct_access` |
| G2 | A previously valid link still works after revocation | No bearer share links are issued. View and download read the current SQLite grant, and the revoke, access and audit transactions are serialized. Sensitive responses use `Cache-Control: private, no-store`. | `test_view_role_and_immediate_revoke`, `test_concurrent_audit_appends_and_cached_link` |
| G3 | A viewer calls the attachment route directly | Download requires owner or download permission. Preview renders PNG pages server-side, including for TXT and PDF. | `test_view_role_and_immediate_revoke`, `test_image_round_trip_and_unsafe_upload`, `test_pdf_round_trip` |
| G4 | A recipient edits grants, deletes the document or reads its audit trail | Mutations require a current session, a CSRF token, and owner or administrator authorization. Audit has its own owner/admin check. Web signup always creates an ordinary user. | `test_owner_controls_and_csrf`, `test_audit_counts_and_tamper_detection` |
| G5 | An action modifies state without an audit record, or audit entries are silently changed | The effect and audit insert use one transaction. Database triggers reject update, delete and replacement. Each entry includes a sequence number, prior MAC and HMAC of the current fields. | `test_audit_counts_and_tamper_detection`, `test_audit_failure_rolls_back_share`, `test_concurrent_audit_appends_and_cached_link`, `test_session_rotation_and_login_audit` |

Passwords use per-account random salts and scrypt. Cookies hold opaque random tokens and the database stores their hashes. Sign-in rotates the session. Failed credential checks are recorded and repeated failures for the same username trigger a temporary throttle. Uploads have a size cap and allow only known preview formats. Previews and error text are generated or escaped server-side, and the attachment route serves the original as an attachment.

## Limits and operating assumptions

- Revocation prevents subsequent authorized fetches after commit. A response already authorized and in flight may complete. A person can save or photograph preview pixels or keep copies received before revocation.
- The audit chain identifies editing, replacement, reordering or removed middle entries when the key is protected. To detect suffix truncation or a database rollback, periodically save the output of `python run.py verify-audit` outside the app and compare at that checkpoint using `--expected-head`. Comparing to an older checkpoint after legitimate new events also yields a difference.
- SQLite is a single-host deployment. File rendering holds a write transaction while its audit entry is prepared. Bounded inputs limit this cost. The Poppler fallback runs each PDF command with a five-second deadline. At larger traffic levels, renderer isolation and independent resource limits would be needed.
- Logical deletion removes the original from the app and retains its metadata and audit trail. Files may still exist in prior backups or filesystem remnants. Storage encryption and backup retention are hosting responsibilities.
- The document audit page displays recorded document actions. Login and signup events are global because no document is involved. Denied document requests, rate-limited attempts and no-op revokes do not produce state changes or successful action records.

