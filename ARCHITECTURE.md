# Architecture

```text
EVE file → Python adapter ─┐
                           ├→ FastAPI intake → scoring + policies → SQLite
React client → Axios ──────┘                   ↑                    │
      ↑                                  approved refit ← labels    │
      └──────── WebSocket refresh notification after commit ────────┘
```

## Code map

- **frontend/src** contains the React and TypeScript operator interface, Tailwind build inputs, custom CSS, the 24-hour dial and a lazily loaded Vis Network graph. D3 counts alerts per machine. The logo is in frontend/public.
- **backend/main.py** handles Pydantic validation, JWT sessions, authorization, decision transitions, evidence generation and WebSocket updates. The first WebSocket message carries the token. Refresh notifications contain no event payload. The client re-fetches data over authenticated HTTP and polls every 30 seconds.
- **backend/store.py** owns the SQLAlchemy async engine and SQLite tables. Signals, operator versions, watchlist entries, training snapshots, signatures and decision logs persist in sentinel.sqlite. Each decision uses a conditional update and writes its audit record in the same transaction. A conflicting update returns 409.
- **backend/manage.py** provisions local users with bcrypt hashes and generates optional synthetic observations. **backend/sensor.py** converts line-oriented EVE alerts. **backend/scoring.py** fits and scores observations locally.

## Decision logic

The four features are priority, attempts, outbound KB and a new-device flag. A reproducible NumPy generator and pandas construct 900 synthetic examples. XGBoost learns a simulated binary label. Isolation Forest identifies unusual feature combinations. Risk is the rounded sum of 85 times the classifier output and 15 for an outlier. No calibration against real intrusion outcomes is claimed.

Incoming records start in Review when risk reaches 65, an enabled phrase matches or the source is on the active IP watchlist. Other records start Open. An analyst can escalate Open to Review. Review becomes Incident on confirmation or Dismissed on rejection. Only an Incident can be resolved. These actions affect the local case record. Firewall approvals and releases are tracked independently.

A confirmed incident supplies a positive label and a dismissal supplies a negative label. Refitting gives reviewed examples eight times the classifier weight of synthetic examples. Both algorithms are refit, and the training rows are stored as JSON for deterministic reconstruction at startup. Historical scores remain unchanged. Use separate databases for examples and real observations to avoid mixing their feedback.

## Additional modules

- backend/accounts.py handles viewer registration, versioned JWT refresh, master verification, role changes and recovery. Recovery codes are stored as digests, checked against account version and invalidated after use.
- backend/operations.py manages response proposals and signature reviews, CVE tracking, sandbox summaries, PDF output and PCAP USER0 records. Lab-only decisions never call the Windows adapter. Host firewall changes cannot be made transactional with SQLite. Inspect system state after any failed or interrupted change.
- backend/learning.py maintains operator-supplied coordinates, optional IP reputation queries, training preferences and per-band feedback. Confirming earns +1 and dismissing earns −1. Later reviews update the band value by 20% of the difference between the reward and the previous value. The result is advisory.
- frontend/src/Desk.tsx groups account and response workflows. Locations.tsx projects recorded coordinates with D3. Topology.tsx renders connections with Vis Network. main.tsx handles the review queue, status, tables, filtering and browser downloads.

- backend/feeds.py retrieves optional saved monitor entries and provider verdicts on request. The UI filters by provider or address and flags matching local observations.

## Operating boundaries

Run on a trusted local computer. The API returns up to 1,000 recent signals and 100 audit entries for the dashboard. Exports query full asset history. SQLite and JSON exports can contain sensitive operational data. There is no built-in retention schedule, encryption at rest or immutable audit store. Stop the server before copying the database. Use SENTINEL_DB to select a separate SQLite URL, for example `sqlite+aiosqlite:///lab.sqlite`. Provision accounts explicitly when using a custom database. Keep network exposure restricted to loopback.

## Settings

All of these are optional environment variables. Keep keys out of Git.

| Name | What it is for |
| --- | --- |
| SENTINEL_DB | Use another database file |
| SENTINEL_MASTER | First master password for managing people |
| SENTINEL_SENDER, RESEND_API_KEY | Password reset emails |
| SENTINEL_SENSOR_PASSWORD | Password for the Suricata reader, instead of typing it |
| SENTINEL_FIREWALL_SCOPE | Addresses Windows Firewall may block |
| ABUSEIPDB_API_KEY, VIRUSTOTAL_API_KEY, SHODAN_API_KEY | Outside warnings |

Read a Suricata log with `python -m backend.sensor NAME /var/log/suricata/eve.json`. Add a person or change a password with `python -m backend.manage NAME admin|analyst|viewer`.
