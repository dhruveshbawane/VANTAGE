# Backup and recovery

| Copy | Where | Protects against | Does not protect against |
|---|---|---|---|
| Daily Elasticsearch snapshot, 7 kept | Same disk as the data | Deleted or damaged indices | Disk or server loss |
| `ops/backup/vantage-config-backup.sh` | Same disk | A bad configuration change | Disk or server loss |
| `ops/backup/vantage-offhost-backup.sh DIRECTORY` | Another disk or a network share, encrypted | Disk or server loss | Loss of the passphrase |

Only the third is disaster recovery. It is not automatic: it needs an external disk and a passphrase, and it refuses to write to the disk that holds VANTAGE. It includes keys and the private alias registry, so store the passphrase separately.

```bash
ops/backup/vantage-offhost-backup.sh /mnt/external
ops/backup/vantage-offhost-backup.sh --verify /mnt/external/vantage-DATE.tar.gz.gpg
```

## What was tested

- The first scheduled-policy snapshot finished with 128 of 128 shards.
- The off-host script wrote an encrypted archive to a separate file system, and every file in it could be read back.
- One index of 124,342 documents was restored from the daily snapshot under a temporary name. 200 sampled documents were identical to the live ones.
- **Not tested:** a full restore on a new server.

## Restore outline

1. Install Docker on a new host, decrypt the archive into the project folder and restore file ownership.
2. Restore the host firewall rules before the first start, including those for Docker's published ports ([configuration](configuration.md#firewall)).
3. Start the stack, register the snapshot repository with `ops/backup/vantage-snapshot.sh`, and restore the indices you need in Kibana under Stack Management, Snapshot and Restore.
4. Check that the ingest pipeline exists before any endpoint sends data; otherwise original values would be stored.
