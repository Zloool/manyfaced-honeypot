# Capacity monitoring: partial implementation, not operational

`scripts/host_capacity_snapshot.py` is a read-only, single host-filesystem sample.
Supply the actual host mount and positive byte and inode reserves. Exit 2 means
critical and 3 means unknown. A single sample is never reported healthy. Missing
inode support, collection failure, wrong mount and missing trend cannot justify
write-heavy operations. The mount and device checks do not establish the identity
of same-device bind mounts; operators must independently establish actual storage
mapping. This script does not inspect capture contents or initiate deletion.

The earlier `scripts/capacity_monitor.py` prototype remains unchanged. Neither
prototype is a durable monitoring service or a production alert. Before activation,
identify all PG data/WAL, container storage/log and archive mounts; specify measured
byte/inode reserves and warning horizons; add bounded recurring sampling, freshness
and dead-man checks, trend evaluation, pause/persistence/queue and backup signals,
and a tested authorized alert route with failure/retry. The alert route and an
independent scheduler are not established here. Never treat local JSON output as a
notification or as evidence of safe production headroom. Do not deploy or enable
until the recovery owner verifies the full operational design.
