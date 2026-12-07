# AI work log

This log records the AI-assisted local build. It describes decisions and observed issues from the implementation session. Candidate review, deployment and independent testing should be recorded when they actually happen.

## Initial request

Open the Snovasys event in Chrome, read the challenge, and build the Python project for local delivery. The project was implemented against event 5, TrustVault. The header's Problem statement link opened event 4, which described an unrelated seat-booking challenge. The event 5 page and its instructions supplied the requirements used here.

## Changes made while building

| Initial approach | What changed and why |
| --- | --- |
| Use Flask and Waitress | The Python package install failed because this environment could not resolve the package index. The local implementation switched to a small WSGI app with SQLite so that the core flows could be exercised with the installed Python. |
| Display TXT in the browser as escaped text | A preview would deliver the text itself to the viewer. The implementation was changed to render TXT pages as PNG on the server and return originals only from the separately authorized download route. |
| Use an append-only SQLite audit table | Blocking direct updates and deletes was insufficient to describe database tampering. The implementation added a replacement guard, a keyed hash chain, and the option to independently retain the chain head for rollback detection. |
| Treat a displayed link as a convenience | The server now reads the current grant for every preview and download and serializes the decision with revocation and audit writes. Tests reuse previously working URLs after revocation. |
| Leave PDF support dependent on pypdfium2 | During the follow-up audit the dependency was still unavailable locally. The implementation added a bounded Poppler fallback and fixed the Windows launcher so that an existing Pillow install no longer hides a missing PDF renderer. |

No live-site validation, repository publication or submission is represented here.

