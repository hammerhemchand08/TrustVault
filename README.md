# TrustVault

A Python document vault for the Snovasys Fresher Hiring Challenge, event 5. Accounts can upload private files, grant view or download access, revoke grants and inspect their document audit trail.

## Run on Windows

1. Extract the ZIP.
2. Double-click **Start-TrustVault.cmd** and open [TrustVault](http://127.0.0.1:8000) in Chrome.
3. Create two test accounts with different usernames. Use two Chrome profiles or an incognito window to keep their sessions separate.

The launcher uses Python 3.10 or later and checks for Pillow and a PDF renderer. It attempts to install the requirements if either is missing. PDF previews use pypdfium2 or the Poppler `pdfinfo` and `pdftoppm` tools when both are on PATH. UTF-8 TXT, PNG and JPEG remain available if the PDF dependency cannot be installed.

For a terminal start:

```powershell
python -m pip install -r requirements.txt
python run.py
```

Local data persists in `data/`. Keep the database and its audit key together for a local backup and keep both outside Git. Part of the data is sensitive even when a document is only shared with one recipient.

## Try the flow

1. As the owner, upload a TXT file. As the second account, confirm the document is absent from both lists and pasting its full URL fails.
2. As the owner, grant **View only**. Open the document from **Shared with you** in the second session. The original download endpoint is blocked at this permission level.
3. Change the grant to **View and download**, verify the attachment, and save its URL. Revoke the grant and open the saved URL again in the second session.
4. Return to the owner's account and open **Read audit trail**. The audit displays the document actions and the audit integrity status.
5. To test deletion, select the confirmation checkbox and click **Delete document**. Its audit remains accessible to the owner from the resulting page.

## Implementation and tests

```text
app.py              WSGI routes, sessions, authorization and document actions
storage.py          SQLite transactions, password verification and the audit chain
schema.sql          Database tables, constraints and append-only audit triggers
documents.py       Upload validation and previews
views.py, style.css HTML views and layout
test_trustvault.py  Independent clients and regression tests
```

```powershell
python -m unittest -v
python run.py verify-audit
python run.py verify-audit --expected-head "<checkpoint recorded for this database state>"
```

Install the dependencies before your final test run and confirm that the PDF test passes. The automated tests call the WSGI application directly. Use the browser demo on the deployed URL to verify live sessions, downloads and revocation from separate accounts.

To designate a test account as an app administrator locally, create the account first, then run `python run.py grant-admin username`. This grants management and audit privileges. Access to originals still follows ownership and explicit grants.

## Deploy one instance behind HTTPS

The included Dockerfile runs the app under Gunicorn and defaults to production cookie settings. Build the image with `docker build -t trustvault .`. On a container host, mount a writable persistent volume at `/data` for UID 10001, associate the public HTTPS domain with container port 8000, and set `TRUSTVAULT_AUDIT_KEY` as a private environment secret. Generate it once with `python -c "import secrets; print(secrets.token_hex(32))"`. Keep the key stable over redeploys, back up the SQLite database with its key, and run a single replica. Use `/health` for the health check. Container deployment requires the host's HTTPS ingress and a persistent volume. The local loopback server is for demos and development.

## Challenge submission

Keep the GitHub repository private until Friday, December 11 at 9:00 a.m. IST. That is Thursday, December 10 at 9:30 p.m. U.S. Central. The invitation says the form locks at the deadline, so enter the private repository URL while editing is open and change repository visibility only when the deadline has passed. Follow the organizer's directions if you need to confirm this timing. Test the actual public HTTPS deployment from a separate device or private browser window before handing in the form. The local project contains `THREATS.md` and `PROMPTS.md` for review and extension with your own deployment and test observations.

