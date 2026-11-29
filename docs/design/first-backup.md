# The first backup of a real unit

Issues #126 to #129 (R1 to R4 of the 2026-11-28 handoff). This covers what the daemon
does when it backs up a unit for which it has no `.DBH` header yet, and what a backup
may then be used for.

## Two kinds of backup

| | With a header | Headerless |
|---|---|---|
| File | `<id>.dbh` | `<id>.wire` |
| When | A header tail is available: from an earlier backup that has one, or from the simulator | The serial transport, and no backup with a header exists |
| `header` in `<id>.meta` | `present` (also what older metadata, which has no such field, reads as) | `none` |
| Can a write use it | Yes | Never |
| Can the switch to Production read its caller-ID digest | Yes | Yes |

The daemon never makes up a header. No placeholder, zeros or simulator header is ever
combined with tables read from a real unit. The header bytes for a real unit come from
outside the repository (an operator-supplied file, or a PBX upload command once it is
specified); neither is implemented here.

## The wire image

A headerless backup is exactly what was read:

1. The eight bytes `KXWIRE1\n`.
2. Every table in `kxtd1232::tables::TABLES` order. Each is one byte of table id, four
   bytes of length (little-endian), then the table's bytes as read.

`kxtd1232::wire_image` encodes and decodes it. Decoding refuses a wrong first eight
bytes, a table out of order, a table that is not its full length, an image that ends
early, and bytes after the last table.

## The manifest

Every backup's `<id>.meta` lists each table in table order with its id, its length and
the SHA-256 of its bytes, next to the SHA-256 of the whole file. Before a headerless
backup is saved, the image is decoded again and its tables are checked against the
manifest. Metadata written before this field existed has an empty list.

## A table of the wrong length

A table that is missing, or is not `TableSpec::wire_bytes()` long, fails the backup.
The error names the table, the length expected and the length found. Nothing is
filled in with zeros, for either kind of backup.

## Retries

The read goes through `kxtd1232::attempts::read_tables`: up to three whole attempts,
with 2 s and then 5 s between them, each a fresh sign-on. A transient failure (a
time-out, a garbled reply, a read NAK with code 02) uses up an attempt. A definitive
failure (wrong password, another terminal connected, any sign-on failure after XON)
ends the backup at once, so a password is never sent twice. Each failed attempt is
logged with its number, where it failed and why.

## Files

The temporary file, the backup and its metadata are created with mode 0600, written,
synced, and (where one file replaces another) renamed, after which the directory is
synced. The mode does not depend on the process umask. If anything fails after the
temporary file exists, the file is removed before the job reports the error. Journal
replay at the next start remains the backstop for a crash.

The off-site copy keeps the backup's file name, so a `.wire` backup is copied as
`.wire`.

## What a headerless backup blocks

`BackupStore::require_backup_for_write` needs a backup that has a header. When the
only backups are headerless it refuses on every profile, and `run_apply` checks it
before it looks at the plan. `header_tail_from_backup` and `pre_write_header_tail`
skip headerless backups however recent they are.

The caller-ID digest is computed from tables 0x24 and 0x25 only, so the switch to
Production may read it from a headerless Production backup.

## How long a full backup takes

At the default timing the client waits `quiet_ms` (500 ms) after every reply and
`presend_quiet_ms` (100 ms) before every request, so a full read of all 75 tables
takes a few minutes on a real line. The tests that run a whole backup over a
pseudo-terminal shorten both.
