# Amnezia Web Panel Migration to SQLAlchemy — Preliminary Plan and Estimate

> **For Hermes:** If asked separately to implement this plan, break the epics into small TDD tasks. Use subagent-driven development if available.

**Goal:** Store panel state in a SQL database while allowing administrators to upload an official backup from an older version through the web interface, validate it, and restore it to the target database without reissuing VPN configurations.

**Architecture:** Separate logical state from storage transport and auxiliary files. First, preserve the current business logic contract with a repository that uses revisions and SQL transactions. If SQL queries over individual entities are needed, normalize the data in a separate phase. Use a versioned logical ZIP archive for transfers between database engines, not an engine-specific database dump.

**Proposed stack:** SQLAlchemy 2.x and Alembic. Use SQLite by default, then add and test MySQL, MariaDB, and PostgreSQL separately. Do not claim support for other database engines without CI coverage and a supported-version matrix.

## Current Implementation

- `app.py:830–930`: `load_data` and `save_data` work with the entire `data.json` file, fill in defaults, encrypt legacy SSH fields, and prevent stale snapshots from overwriting state after recovery. `app.py` has 367 lines containing calls to or definitions of `load_data` or `save_data`; this indicates coupling, not the number of changes required.
- `peer_recovery.py:289–367`: `RecoveryStore` reads and writes the same file directly, verifies snapshot hashes, and maintains an idempotency journal. Replacing the two main storage functions alone will not migrate the entire system.
- `panel_backup.py:123–156,279–350`: The `amnezia-panel-state-v1` format validates archive contents, sizes, and hashes, then stages a new state directory. Depending on the version, the ZIP can include SSH trust records, the encryption key, recovery and peer creation journals, WARP state, torrent plugin state, and event history.
- `app.py:17780–17943`: Legacy JSON export is disabled, but JSON import is still available. ZIP validation and staging are separate from regular online restore. Existing safeguards protect traffic accounting and peer state when the backup topology is incompatible. Preserve those safeguards.
- `panel_storage.py`, `docs/S3_STORAGE.md`: S3 mirrors a directory tree and does not automatically cover SQL state. `worker/events.py` is the Worker's separate event store on the node; it is not part of the panel's `data.json`.

## Estimate for One Developer, in Working Days

| Phase | Days |
|---|---:|
| Audit versions, write paths, identifiers, and archive fixtures | 3–5 |
| Build the SQL repository, revisions, and atomic writes; support SQLite and adapt critical code paths that bypass the main storage functions | 5–8 |
| Implement ZIP/JSON import, secure web upload, preview, confirmation, and rollback | 5–8 |
| Add MySQL, MariaDB, and PostgreSQL support, drivers, Alembic, and a CI matrix | 4–7 |
| Run regression tests, pilot the migration on a copy, and verify deployment and recovery scenarios | 5–8 |
| **Total: compatibility-focused SQL storage without full normalization** | **22–36** |
| Optional: normalize tables and move queries to individual entities | +10–16 |
| **Total with normalization** | **32–52** |

**Assumptions:** One active panel instance, official ZIP archives in known formats, and historical JSON backups from an agreed version range. Revisit the estimate after auditing S3 and installation variants, the number of archive formats, and the devices available for the pilot. Redesigning S3 mirroring, running multiple active replicas, and supporting additional database engines are out of scope. Keep existing S3 deployments on file-based storage until there is a separate solution. Normalizing the panel database does not move VPN node configurations into it.

## Implementation Sequence

1. **Define the import contract.** Create synthetic reference backups: a legacy JSON file, an early official ZIP (basic ZIP export was introduced by `v1.8.3`), a ZIP with encrypted SSH credentials and their key, and a current ZIP with WARP and plugin state. Set the minimum supported versions based on tested fixtures. Identify missing data, collisions, unknown and deprecated fields, and recovery record formats. Do not guess missing values.
2. **Define the storage boundary.** Trace ordinary writes, Telegram operations, traffic accounting, recovery, background jobs, and CLI tools. Introduce a repository for snapshots and revisions. Keep legacy file reading for imports; do not write to both backends. A database connection failure must not look like an empty panel. Keep existing UIDs, legacy `server_id` index mappings, and public APIs unless a change is necessary.
3. **Preserve critical guarantees.** Coordinate state writes, operation journals, and revisions. Decide where to persist SSH trust records, keys, existing journals, recovery snapshots, and auxiliary files: either move them into SQL or stage and publish them in coordination with SQL. Do not assume one transaction covers both the database and filesystem. Do not reuse stale PID or lease records, and do not run two panel instances against the same VPN nodes.
4. **Build the restore wizard.** An administrator uploads a ZIP or JSON file. The panel validates its format, contents, keys, references, and versions; shows a report without exposing secrets; asks for confirmation; writes to a separate target database or staged store; verifies the imported data by reading it back; and activates it in maintenance mode. Use a secure bootstrap flow for a fresh installation. Back up the current state before importing into an existing installation. Retrying an import must not duplicate records. An incompatible snapshot must not clear current safeguards or rewind live traffic counters through ordinary online import. If the import fails, the previous database and files remain active.
5. **Verify database engines and portability.** Keep Alembic schema migrations separate from data imports. Run CI against real SQLite, MySQL, MariaDB, and PostgreSQL instances. Cover Unicode, exact large counters, ordering, JSON extensions, constraints, isolation, concurrent writes, failures, and retries. Test exports and imports in both directions using a single logical format. Verify Docker with a persistent volume. Do not expose `DATABASE_URL` credentials or encryption keys in logs or unintended archives.
6. **Normalize only if needed.** Move servers, users, connections, settings, tokens, and accounting data into separate tables with indexes and typed columns. Keep unknown fields and plugin-specific data in a compatible payload. Move frequently used queries in stages, checking that results remain consistent and stale writes are rejected.

## Files and Acceptance Criteria

- **Likely files to change:** `app.py`, `peer_recovery.py`, `peer_create.py`, `credential_store.py`, `panel_backup.py`, `panel_storage.py`, `scripts/panel_backup.py`, `scripts/panel_recovery.py`, `templates/settings.html`, `requirements.txt`, `Dockerfile`, `docker-compose.yml`, `.github/workflows/test.yml`, `docs/PANEL_BACKUP.md`, and `docs/S3_STORAGE.md`. Confirm the list after the audit.
- **Regression coverage:** `tests/test_online_restore.py`, `tests/test_panel_backup.py`, `tests/test_panel_backup_browser.py`, `tests/test_app_credential_integration.py`, `tests/test_panel_storage.py`, `tests/test_panel_storage_app.py`, `tests/test_destructive_accounting_guards.py`, and the WARP and torrent plugin tests. Add storage and import tests and a CI matrix. Run the standard `python -m unittest discover -s tests -v` command in isolated copies and test imports on each database engine, not against the live `data.json`.
- **Before-and-after checks:** Compare IDs, ownership, connections, configurations, addresses, keys and their availability, settings, counters and baselines, SSH trust records, and journals. Test missing keys, corrupt archives, process interruption, database outages, stuck operations, unsupported downgrades, repeated imports, and protection against partial activation.
- **What “full restore” means:** Restore all durable data actually present in a supported archive. VPN node state, external TLS keys and `.env`, on-node Worker history, and counters that were never saved are recovered separately. If a legacy JSON backup contains encrypted credentials without the corresponding key, request the key or a different backup; do not report a successful full restore.
