-- PostgreSQL 16, psql: supply -v as_of="2026-12-22 00:00:00+00".
-- Report only: current capture schema has no trusted ingestion timestamp and
-- no authenticated archive-version evidence. No record qualifies for deletion.
BEGIN TRANSACTION READ ONLY;
SET LOCAL statement_timeout = '30s';
SET LOCAL TIME ZONE 'UTC';
WITH cutoff AS (
    SELECT :'as_of'::timestamptz AS now_utc
), parsed AS (
    SELECT 1 AS present, CASE
        WHEN timestamp ~ '^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6}$'
         AND pg_input_is_valid(timestamp, 'timestamp without time zone')
        THEN timestamp::timestamp AT TIME ZONE 'UTC'
        ELSE NULL
    END AS event_time
    FROM public.honeypot_bears
)
SELECT cutoff.now_utc AS as_of_utc,
       cutoff.now_utc - INTERVAL '7 days' AS event_cutoff_exclusive_utc,
       cutoff.now_utc - INTERVAL '72 hours' AS ingestion_cutoff_exclusive_utc,
       COUNT(present) AS total_rows,
       COUNT(*) FILTER (WHERE present IS NOT NULL AND event_time IS NULL) AS missing_or_ambiguous_event,
       COUNT(*) FILTER (WHERE event_time >= cutoff.now_utc - INTERVAL '7 days') AS event_too_recent,
       COUNT(*) FILTER (WHERE event_time < cutoff.now_utc - INTERVAL '7 days') AS missing_trusted_ingestion,
       NULL::bigint AS ingestion_too_recent_unknown,
       NULL::bigint AS unverified_archive_version_unknown,
       NULL::bigint AS eligible_verified_unknown
FROM cutoff LEFT JOIN parsed ON TRUE
GROUP BY cutoff.now_utc;
ROLLBACK;
