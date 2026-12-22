# Report-only retention checkpoint

This is incomplete and does not authorize deletion or establish capacity safety.
The current schema records event time, not a trusted server ingestion time. It
has no authenticated exact-version archive evidence. Never substitute event
age or an identifier for either. Cutoffs are provisional, not a retention policy.

For a disposable SQLite fixture, run:

```
python -m manyfaced.db.retention_report fixture.sqlite --as-of 2026-12-22T00:00:00Z --available-bytes 10 --required-reserve-bytes 20
```

The SQLite connection uses read-only mode. Only UTC-explicit event times are
classified; legacy timezone-less times are ambiguous. Missing or invalid event
times and missing trusted ingestion are counted; unknown archive-related counts
are null. The budget compares caller-supplied values only; it does not measure
72-hour peak growth, WAL, rollback, inode, or OS reserves. Reclaimable bytes are
unknown, not an estimate of disk recovered by DELETE.

`scripts/retention_report_postgres.sql` is a PostgreSQL 16 psql companion for
aggregate-only reporting inside a read-only transaction with a 30-second
statement timeout. Example for an explicitly designated disposable local DB:

```
psql -X -v ON_ERROR_STOP=1 -v as_of='2026-12-22 00:00:00+00' -d disposable -f scripts/retention_report_postgres.sql
```

Its accepted timestamp format is the application-generated UTC convention; other
formats are ambiguous. Its 72-hour cutoff is shown for reference only: **there
is no ingestion-time enforcement because there is no trusted ingestion source**.
All old events are held for missing ingestion; unknown archive counts are null.
The query may scan the whole table and time out; evaluate workload before any
future production use. PostgreSQL execution and concurrency impact were not
verified in this checkpoint. No schedules, production access or deletion are
part of this report.
