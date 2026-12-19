# Data handling

Dấu Vết is intended for a single analyst on a trusted workstation. The local server listens on 127.0.0.1. It has no sign-in layer or database encryption. Keep it off public interfaces.

- The sample workflows and saved reports require no credentials. A live query discloses the approved indicator to the selected provider. Check paths, hostnames and internal suffixes before approval. Automated checks can miss sensitive content.
- Keep provider keys in a local `.env` or environment variables. Never include keys, raw logs, private alerts, real user details or local SQLite files in commits, screenshots or public issues.
- If a key has been disclosed, revoke it at the provider and replace the local value. Removing it from a file alone cannot invalidate a copy.
- Source evidence is stored under `local/`. Cached network results expire after six hours, hashes after 24 hours and no-match results after one hour. Unavailable results are excluded from the cache.
- Opening the database triggers cleanup of non-running batches and snapshot notes older than 30 days. Exports, backups and copied files require separate handling.
- Markdown exports omit local decisions by default. If you include them, review the text for personal or confidential information before sharing. The bundled evidence and results contain no analyst notes from the local database.
- For a sensitive issue, use a private reporting channel offered by the repository owner. Share a minimal example using reserved domains or documentation addresses and remove credentials.
