# The first backup of a real unit

Issues #126 to #129 (R1 to R4 of the 2026-11-28 handoff), and #155 for the file a backup
is saved as. This covers what the daemon does when it backs up a unit, what it saves,
and what a backup may then be used for.

## The file a backup is saved as

Every backup the daemon saves is a `.dbh` file, `<id>.dbh`: a 256-byte header, and then
every table. `kxtd1232::dbh_header` generates the header from a label and the table
layout (#155). No byte of it comes from the unit, from the line, from the simulator or
from an earlier backup. So the same tables make the same file wherever they were read,
and the first backup of a unit is a `.dbh` like any other: nothing has to be there
before it. The label is the caller's note, or a default one where there is none (see
"The note and the label" below).

The metadata records the kind of file as `header`:

| `header` in `<id>.meta` | File | What saved it |
|---|---|---|
| `generated` | `<id>.dbh` | Every save since headers were generated |
| `simulator` | `<id>.dbh` | An older daemon, on the simulator. Metadata from before the field existed reads as this |
| `none` | `<id>.wire` | An older daemon, on the serial line, where it had no header to give |
| `unit` | `<id>.dbh` | No daemon. The kind was kept for a `.dbh` under a unit's own header, and nothing ever supplied one |

- A generated header says nothing about the line or the unit. `line` says where the
  tables were read.
- Beside `generated` the metadata records `generator`: which version of the generator
  made the header of the stored file. It is in the metadata only. It is not in the
  file and not in the id, and a backup does not count by it.
- A save has no way to ask for another kind of file. The image it is given is made in
  one place, from the tables alone, and is always a generated `.dbh`.
- Files of the three older kinds are still read, and still count as they did. When
  their tables are saved again, the record moves to a generated `.dbh` (see "One id
  names one image" below). Nothing else turns one kind of file into another.

The daemon copies no header. The copying that an older daemon did, from an earlier
backup or from the simulator, is gone, and `crates/kxprovd/tests/no_embedded_header.rs`
holds the sources to that.

## The note and the label

The first 30 bytes of a generated header are the file's label. A caller of `backup_now`
may send a `note` to be that label: `params.note` on the daemon's socket, and `note` on
the MCP tool. No command of `kxprov` and no page of the web UI takes a backup, so none
takes a note.

- **A note is not for secrets.** It is stored in the clear, in the file and in the
  off-site copy of the file, and anyone who may list backups is told it. The MCP tool
  says so where a caller reads what the tool does.
- **A note is at most 30 bytes of printable ASCII**, `0x20` to `0x7E`. In the file it
  is padded with spaces to 30 bytes, so spaces at its end are not kept. Spaces at its
  start are.
- **No note gives the default label**, `KX-PROVISION BACKUP`. A note that is left out,
  empty or all spaces is no note. A file never gets a blank label because a field was
  sent empty.
- **A note that is not a label is refused, and no backup is taken.** The error code is
  `bad_note`. The note is checked before a job is queued, so nothing is read from the
  unit and nothing is written. It is refused whole: it is never cut short, and no byte
  of it is dropped or replaced. A note longer than 30 bytes is refused for its length
  even where it is all spaces. The message says which rule was broken and never
  repeats the note.
- **The note is looked at only once the caller may take a backup.** A caller that may
  not is refused as it was before, whatever its note.
- **A note never changes a backup's id.** The id is cut from the tables alone, so the
  same tables under two notes are one backup. The hash of the file, `sha256`, is of
  the label too, and differs.
- **A stored file is not written again for a note.** A save does not write over a
  generated file that is already stored (see "One id names one image" below), so a
  backup of tables that are stored already keeps the label it has. The later note is
  dropped. It is recorded nowhere.
- **What is told of a backup is the label its stored file holds.** `backup_now` and
  `list_backups` give `label`, with the padding taken off. It is always read from the
  bytes of the file, and never taken from a request. `list_backups` reads it from each
  file as it reads and checks the file to count the backup. `backup_now` gives the
  label of the file the save wrote or, where a stored file stood, of that file as the
  save read and checked it. No record of a label is kept beside the file. So a caller
  that sent a note compares it with `label` in the reply: where they differ, the
  stored file stood and the note was not applied.
- **No label is told of a file whose header the daemon did not generate.** `label` is
  absent for a `simulator`, `unit` or `none` backup: nothing is said of what another
  header starts with. When such a record moves to a generated `.dbh`, the new file
  has the label of the save that moved it.

A request with no note is sent as it was before there were notes. A daemon from before
there were notes ignores a note it is sent, takes the backup under the label it always
used, and gives no `label` in its reply, so nothing says the note was applied.

## The wire image

A `.wire` file is what an older daemon saved on the serial line. It is exactly what was
read:

1. The eight bytes `KXWIRE1\n`.
2. Every table in `kxtd1232::tables::TABLES` order. Each is one byte of table id, four
   bytes of length (little-endian), then the table's bytes as read.

`kxtd1232::wire_image` encodes and decodes it. Decoding refuses a wrong first eight
bytes, a table out of order, a table that is not its full length, an image that ends
early, and bytes after the last table. The digest of a backup's tables is the SHA-256
of this image, whatever kind of file the backup is saved as.

## The manifest

Every backup's `<id>.meta` lists each table in table order with its id, its length and
the SHA-256 of its bytes, next to the SHA-256 of the whole file. Before a backup is
saved, the image is decoded again and its tables are checked against the manifest.
Metadata written before this field existed has an empty list.

## A table of the wrong length

A table that is missing, or is not `TableSpec::wire_bytes()` long, fails the backup.
The error names the table, the length expected and the length found. Nothing is
filled in with zeros.

## Retries

The read goes through `kxtd1232::attempts::read_tables`: up to three whole attempts,
with 2 s and then 5 s between them, each a fresh sign-on. A transient failure (a
time-out, a garbled reply, a read NAK with code 02) uses up an attempt. A definitive
failure (wrong password, another terminal connected, any sign-on failure after XON)
ends the backup at once, so a password is never sent twice. Each failed attempt is
logged with its number, where it failed and why. The error for a read that gave up
keeps the error that ended the last attempt as its source.

## Files

The temporary file, the backup and its metadata are created with mode 0600, written,
synced, and (where one file replaces another) renamed, after which the directory is
synced. The mode does not depend on the process umask. For these files a directory
sync that fails is an error, because the job is about to report the backup as saved.
The one exception is a filesystem that answers a directory sync with `EINVAL` because
it has none to do. If anything fails after the temporary file exists, the file is
removed before the job reports the error. Only a file the failing step itself created
is ever removed. Journal replay at the next start remains the backstop for a crash.

A write can fail after its file is already in place, because the directory sync comes
after the rename or the create. So a failed job leaves nothing of its own behind
whichever step failed:

- The temporary file is removed again if its directory cannot be synced.
- A first save that fails takes back both its metadata and its image, in a fixed
  order: the metadata is removed, the directory is synced, and only then is the image
  removed. That holds when the image could not be made durable, when the metadata
  could not be written, and when the metadata was in place but could not be made
  durable. If the metadata cannot be removed, or the directory cannot be synced after
  it, the image is kept and a warning names the backup: metadata that may come back
  after a crash must find its image.

A backup's id is cut from its tables alone. It is the first 16 hex digits of the
digest of the tables: the SHA-256 of their canonical wire image, which the metadata
records as `tables_sha256`. The kind of file that holds the tables plays no part, and
neither does anything in a header. The whole-file SHA-256 is recorded beside it, as
`sha256`, and both are checked.

One id names one image. A second backup of an unchanged unit has the same id, and when
a backup of those tables is already stored and counts, it is the same backup. The save
writes the metadata again with its own save added to the record. What becomes of the
stored file depends on its kind:

- **A stored generated `.dbh` stands as it is.** It is not written again, and the
  record goes on describing it.
- **A stored `.wire` gives way to the generated `.dbh`.** The `.dbh` is written and
  made durable first. Only then is the metadata written, which moves the record to the
  `.dbh` and keeps every save on record. The save neither rewrites nor removes the
  `.wire`: it stays beside the `.dbh` until the backup is pruned. A save that is cut
  short between the two writes leaves the backup counting by its `.wire`, and the next
  save of the same tables finishes the move without writing the `.dbh` a second time.
  Once the record has moved, it describes the `.dbh`, so the `.dbh` is the file to
  check: `kxprov backup verify` on the `.wire` that was left then fails, because the
  metadata beside it is no longer its own (see "Checking a backup" below).
- **A stored `.dbh` of an older kind is replaced by the generated one**, which has the
  same name. If that save is cut short after the file is in place and before the
  metadata is, the record describes a file that is no longer there. It does not count,
  and the next save begins the record again with itself alone: a record never counts
  by a file it does not describe. Only a `.dbh` saved after ids were cut from tables
  and before headers were generated can be under such an id, and only the simulator
  saved those.

A record's `header`, `generator`, `bytes`, `sha256` and `path` describe the stored
file. Its `line`, `operational_mode`, `profile`, `created_at_ms` and `saves` describe
the saves. So a file of an older kind can be on record with the line of a later save,
and what kind of file it is says nothing about that save.

A failed save removes nothing that an earlier save committed. If the generated file of
a move cannot be written, what the save itself put beside a `.wire` is removed again
and the backup is as it was.

A save looks at what is already under its id before it writes:

- If the backup that counts under the id holds other tables, the first 16 digits are
  the same and the backups are not. The save is refused (`IdInUse`). So is a save that
  finds, at its image's path, a file of other tables whose digest starts with that id.
- If the backup that counts under the id is one whose tables cannot be made out, it is
  not known whether it is the same backup or another. The save is refused and nothing
  is written (`SavedBackupUndecodable`), and the refusal gives the reason the image did
  not decode. Only a simulator image from before tables were listed counts without
  being decoded, and its id would also have to be the start of this digest.
- If the record, or the image it names, cannot be read for a reason that says nothing
  of what they hold, the save is refused and nothing is written
  (`SavedBackupUnread`). The record may name an image of another kind, so this holds
  whether or not anything is at the save's own image path. An image that is simply not
  there is no such reason: the record then does not count. That is believed only while
  the directory, too, has nothing at the place the record names. A read that says the
  image is not there while a file is at that place is a read that failed, and the save
  is refused like any other.
- A record that does not count gives nothing to the save, which begins the record
  again. A file at the image's path that is neither this image nor another backup's (a
  damaged copy, or other bytes that hold the same tables with no record that counts
  behind them) is replaced.

Metadata written before `tables_sha256` was recorded has none. Its id is the start of
`sha256`, the file's own hash, and it is read by that rule and keeps counting. The two
rules are never mixed for one backup. For a `.wire` the two digests are the same
number, so no `.wire` backup changed its id, and a save of the same tables finds it
and moves it to a generated `.dbh` as above. A `.dbh` from before was named by its
file's hash, whatever header its metadata records. A new backup of the same tables
gets the id cut from the tables, and is a second backup beside it. Only the simulator
ever saved such a `.dbh`.

The off-site copy keeps the backup's file name, which is `<id>.dbh` for every backup
saved now. What is copied is the file the record names, so a save that moves a record
copies the generated `.dbh`.

## What counts as a backup

Metadata alone is not a backup. The daemon counts one only while all of this holds:

- Its metadata file is a regular file of at most 1 MiB, it parses, and it is named
  `<id>.meta` for the id it records.
- The id in the metadata is 16 hex digits, in lower case, and is the start of the
  digest it is cut from: `tables_sha256` where the metadata records one, and `sha256`
  in metadata written before it did.
- Its image is in this directory under the name the store gives it, `<id>.dbh` or
  `<id>.wire` by its kind, and the path the metadata records is that same place.
- The image is a regular file exactly as long as a backup of its kind, and hashes to
  that SHA-256. A `.wire` is shorter than a `.dbh`, so wire bytes under a `.dbh` name,
  or the reverse, do not count, whatever metadata is written to match them.
- Where the metadata records `tables_sha256`, the tables in the image hash to it.
- A record whose `header` is `generated` records its `line` and its `tables_sha256`, as
  every save of one does. A generated header says nothing of the line, and no
  generated file was ever named by its own hash, so there is nothing to fall back on.
- A `.dbh` recorded as `simulator` with the line `serial`, or as `unit` with the line
  `simulator`, counts only where it records `tables_sha256`. A save of the same tables
  on the other line wrote such a record, once ids were cut from tables. Without
  `tables_sha256` no daemon wrote it.
- Its image holds the tables the metadata lists (the manifest check that a save makes).
  One kind of backup is let off: a `.dbh` with the simulator's header that was saved
  before tables were listed, which is checked for its length alone. Its metadata lists
  no tables and records no line, because the line was recorded only later. A `.dbh`
  recorded as a unit's, a `.wire`, or metadata that records a line does not count if it
  lists no tables.
- Neither the metadata file nor the image is a link. A link is not followed, wherever
  it leads, and does not count.

So where an image is does not depend on what a metadata file says. The id and the kind
of image decide it, and the store reads, prunes and copies off-site only from that
place. Metadata that records any other path, inside the directory or outside it, does
not count, even if a file that hashes rightly is there. A data directory that was moved
therefore counts nothing its metadata still records under the old location, until a
new backup is taken.

Metadata that fails any of these is not listed. It supplies no caller-ID digest, does
not stand as the backup a write needs, and takes no place when the oldest backups are
pruned. An older backup that does count is used in its
place. Each time the directory is listed, metadata that does not count is logged with
its name and the reason. It is left where it is: nothing removes it, not even pruning,
and it counts again if its image is put back. So clearing out what does not count is
done by hand, and until it is done each listing logs it again. `kxprov backup verify`
checks a file and the metadata beside it offline, with the same rule for what an id
is.

The image is read once for each listing, and never past the length of a backup of its
kind.

Pruning removes a backup's metadata first, syncs the directory, and removes the image
only once the metadata is gone for good. A prune that stops halfway, or a crash in the
middle of one, leaves no metadata without its image. Every image file named for the
id goes, `<id>.dbh` and `<id>.wire` alike. So a `.wire` that a save left beside the
generated `.dbh`, whole or damaged, is removed with the backup whose id it has.

## What the write gate asks of a backup

`BackupStore::require_backup_for_write` finds the backup that stands behind a write: the
newest one that counts, was taken on the line the write goes to, and was taken under
the profile the daemon is on. Only the prod profile needs one. The apply job asks the
gate before it opens the apply in the journal. It takes no backup itself.

- **Headers play no part.** No write sends a header: an apply sends table words and
  reads each one back. So a stored `.wire` backup stands for a write exactly as a
  `.dbh` does, whatever header the `.dbh` is under.
  What shows that a backup matches the unit is its tables: the manifest check, the
  image that still hashes to its id, and the read-back of every word a write touches.
- **The line is recorded.** A backup's metadata says which line its tables were read
  from: `line` is `simulator` or `serial`. Metadata written before the field existed
  says it through its header. Only the simulator ever saved a backup with the
  simulator's header, and only the serial line saved one with no header or with the
  unit's own. A generated header says nothing of the line, and a record of a generated
  file always has `line`. `list_backups` gives each backup's line.
- **A backup never stands for the other line.** A backup taken on the simulator does
  not count for a write to the unit (`NoSerialBackup`), and a backup of a unit does not
  count for a write to the simulator (`NoSimulatorBackup`). With no backup at all the
  refusal is `NoBackupForWrite`.
- **The profile is recorded.** A backup's metadata says which profile the daemon was on
  when the backup was taken: `profile` is `sim`, `test` or `prod`. A backup taken only
  under other profiles never counts for a write on prod (`NoProdProfileBackup`), so a
  backup from before a switch to prod is not enough, and one has to be taken on prod.
  There is no flag that lets one through. The profile is the one the daemon is on when
  the backup job starts, before the line is opened: a switch of profile while the unit
  is being read does not make it a backup of the profile switched to.
- **Older metadata goes by its directory.** Metadata written before `profile` existed
  is taken to be of the profile whose data directory it is in. An older backup in the
  prod data directory counts for prod, and one in the test or sim data directory does
  not.
- **Each profile has its own data directory.** The rule for older metadata holds only
  while no two profiles share a directory, so a setup where they do is refused. When a
  config is loaded, and again at every start, the data directories of all three
  profiles under the provision root are looked at with every link followed. Two that
  are one directory are refused (`SharedDataDir`), and so is one whose link leads
  nowhere or back to itself (`DataDirUnresolved`). A `data_dir` in the config takes the
  provision root's place and each profile keeps its own name under it, so only a link
  can make two profiles' directories one.
- **Each profile has its own backups directory.** The same check looks at `backups` in
  each profile's data directory. It may be a link, to a larger disk for one. Two
  profiles whose `backups` lead to one directory are refused (`SharedBackupsDir`): a
  backup of an unchanged unit has the same file names whichever profile takes it, so
  two daemons that save into one directory write over each other's metadata. A
  `backups` link that leads nowhere or back to itself is refused too
  (`BackupsDirUnresolved`). The backups directories are compared with each other and
  not with the data directories: a `backups` that leads somewhere that is no profile's
  backups directory shares no store and is not refused.
- **Every save of an image is on record.** A second backup of an unchanged unit has the
  same id, because the id is cut from the digest of its tables, and its save writes the
  metadata again. The line, the mode, the profile and the time are facts about a save,
  not about the image, and one field of each cannot say what the image was saved as
  before its latest save. So the metadata keeps `saves`: each way the image was saved
  (line, mode and profile), once, with the time it last happened, the latest save
  last. `created_at_ms`, `operational_mode`, `line` and `profile` stay, and are those
  of the latest save: the list, pruning and what is shown go by them, and so does an
  earlier daemon. The write gate and the switch to Production go by `saves`.
- **A backup taken on prod stands for prod after it is taken again elsewhere** (#170).
  The write gate asks one thing of the saves: is there one under the write's profile
  on the write's line. So a backup taken on prod and then again on test or sim still
  stands for a write on prod. That is safe because one id is one image: every save of
  it was of the same bytes. One taken only under test or sim still does not count,
  and one taken under prod only on the other line does not count either. What the
  latest save was plays no part: a later save on the other line takes nothing from a
  save on this one, as a later save under test takes nothing from one under prod. Of
  the backups that qualify, the one most lately saved on the write's line stands. The
  restore point in the write log is named for the profile and the line the gate went
  by.
- **A restore point is known by the digest of its tables.** For the backup the gate
  accepted, the write log records the id, the hash of the file and `tables_sha256`. A
  backup named for a restore, and the backup taken after one, are compared with it by
  `tables_sha256`, whole. That digest stays the same when the record moves to a
  generated `.dbh`, so a backup is still the restore point its applies recorded after
  its file has changed. A log entry from before the digest was kept has the hash of
  the file alone. It compares equal to a backup of that same file, and to a backup
  whose `tables_sha256` is that hash, which is so for a backup that was a `.wire` when
  the entry was written. Where neither holds, the two are not known to be the same
  backup, and they are taken to differ.
- **Nothing is taken from a backup that does not count.** A save of an image that is
  already there keeps the saves of the backup it writes over only if that backup
  counts. Metadata that does not parse, records another path or another digest, or
  whose image is not the one that was saved, was not a backup, and what it says of
  earlier saves is not believed: the record begins again with this save. So it does
  when there is no metadata at all.
- **A backup that cannot be read is not written over.** If the metadata that is there
  cannot be read for a reason that says nothing of what it holds (an I/O error, a
  permission), or its image is not read a second time (it cannot be read, or is no
  longer there or no longer a file of its length, though the save has just found it),
  the save is refused with `SavedBackupUnread` and writes nothing. The refusal says
  which of the two files was not read and why, and names no path. In the daemon its
  cause is a type, `UnreadBackup`: the file, and the refusal of its read, which
  holds the I/O error where there was one. It is reached by matching and is not a
  `source()`: the sentence already says the cause, and a cause is said once when
  an error's sources are walked. A client sees the same sentence as the failed
  job's message and gets no code for it. The file may well be a backup that
  counts, and a save that went on would write over the record of its saves, which is
  how a Production save is lost. Taking the backup again once the file can be read
  keeps every save.
- **Metadata from before `saves` stands for one save**, the one its own fields
  describe: on the line its header says, in the mode it records if it records one, and
  under the profile it records or, failing that, the profile of its directory. When
  its image is saved again, that one save is written down with the new one.
- **`list_backups` gives each backup's profiles.** `profiles` holds every profile the
  backup was taken under, the latest first, so the list says why prod accepts a backup
  or refuses it.
- **Off the prod profile no backup is needed** (v2.9), whatever the directory holds. A
  directory of another line's backups refuses no more than an empty one. The gate still names the newest backup of the write's line and profile
  when there is one.
- **The journal names the backup the gate accepted.** `ApplyStart` records that
  backup's id, and not the newest in the directory, so a newer backup of the other line
  or of another profile is never the one named. The id is empty when the gate named no
  backup, which happens only off the prod profile.

What the profile rule does not hold against: someone with root on the host who copies a
file into the prod data directory or edits a `profile` field. Backups are files only
root can write, and no check the daemon makes on its own disk holds against root.

An apply does not take a backup of its own in the same session; that stays open as #159.
Since the #197 decision (`docs/plan.md`, "Decision: live writes on the test bed"), no write needs `live_writes_approved` or a backup: an apply names the latest backup that counts on its profile and line, if any, and goes ahead without one. `require_backup_for_write` keeps the rule above for callers that still ask for a backup.

## An apply that sent nothing keeps its approval

On the prod profile an apply runs on an approval, which is spent when the request is
accepted. If the job then ends before its first write frame, the approval is given
back and the same plan can be applied again without a second approval. That covers a
refusal at the job's own gates (LOCKED, the backup gate), a
journal that cannot be written, and every step of the apply before the first write
frame: the plan, the check of the unit against the plan, opening the line, signing on.

From the first write frame on, the approval stays spent, whether or not the frame
reached the unit. If an approval cannot be given back, the job's message says so.

If a refusal before the first write frame cannot itself be closed in the journal, the
approval still goes back, because nothing was sent. The apply stays open in the
journal, so the next start locks, and the job's message is the journal's.

Since pruning keeps the newest backups whatever they are, simulator backups taken in a
directory of real ones can in time push the real ones out (#137), so the simulator is
better given a data directory of its own.

The caller-ID digest is of the wire bytes of tables 0x24 and 0x25 only, not of the
whole file, so it is the same for every kind of file that holds the same tables, and
the switch to Production may take it from a stored `.wire` Production backup as from a
`.dbh`. A caller-ID
table that is missing or short is an error, not a digest of what is left.

The digest has one source: the tables in the image (#162). A save works it out from the
image it is about to write and records it. A listing works it out again from the image
it has just checked, and a backup whose metadata records another digest does not count
(`DigestNotItsImage`), like one whose image no longer hashes to what its metadata
records. The switch to
Production asks for the digest of the latest Production backup taken on the daemon's own
line and gets the one worked out from that backup's image, never the recorded one. A
save on the other line is passed over, however new it is: its tables were not read
from what this daemon talks to. Metadata that records no digest, from before the field
existed, is not refused for that.

The latest Production backup is the one that was last saved in Production mode on the
line, by the time of that save (#177). It is not the backup that was last saved in any
mode. A backup of an unchanged unit taken in Testing mode is the same image as the
Production backup before it, and writes its metadata again. That save does not take the
Production backup away: its Production save is still on record, so the switch back to
Production still has what to compare the unit with. Nor does it make the backup a newer
Production backup than it was. Take a Production backup A, then a Production backup B of
a changed unit, then in Testing mode put the unit back to A's content and back it up.
The last Production state of the unit is B, and B is what the switch compares with,
though A was saved later. A later save of A in Production mode does make A the latest.

The lookup gives no digest only when there is no Production backup of the line, and the
switch is then refused with `NoDigest`. If the backup directory cannot be read, or the
latest Production backup's image does not decode, the lookup gives that error and the
switch is refused with it, as a backup error (block reason "backup read failed during
transition verify"). An older backup does not answer for a latest one that counts and
has no digest to give. A backup that does not count is another matter: it is dropped
like any backup that fails a check, and an older Production backup of the line may then
answer.

The lookup goes by the mode a backup was saved in, not by the profile it was saved
under. The profile is the write gate's question. The mode and the time of a save are
not in the image, and are believed as the metadata records them.

## Checking a backup: `kxprov backup verify`

`kxprov backup verify <file> [--against <file>] [--strict] [--require-meta]` checks a
backup offline. It reads files only: it opens no transport and no socket.

- It accepts a `.wire` image or a `.dbh` file, told apart by content: a file that
  starts as a wire image does is one, and anything else has to be exactly the length
  of a `.dbh`. A file that is neither is refused as neither, with its length.
- It reads regular files only, and no more of one than a backup can hold: a
  directory, a FIFO or a device is refused before it is opened, and a file longer
  than the longer kind of backup is refused after one byte past that length. The
  same goes for a metadata file, up to 1 MiB. The file is checked again once it is
  open, and it is opened without waiting, so nothing swapped in between is read.
- For a `.dbh` it skips the 256-byte header unread, takes each table in file order,
  swaps the bytes of each word back to wire order, and requires the second half of
  every table from 0x40 up to be all 0xFF. That blank half is what this tool writes.
  It is an observation about the format, not a rule of it, so a file from elsewhere
  might hold something there. Such a file is refused, and the message says it lacks
  the blank second half this tool writes, not that it is damaged.
- It requires all 75 tables, each at its full wire length, and nothing after the last.
- The daemon names a backup by its id, the first 16 hex digits of the digest of its
  tables. A file with such a name must be that backup: the name has to start the
  digest of the tables it holds or, for a `.dbh` saved before ids were cut from the
  tables, its own SHA-256. A file whose name starts neither has been changed or
  renamed and is refused, with or without metadata beside it. A file with any other
  name is not held to its name.
- It prints one line per table (`0x24 <length> <sha256>`), then the file's kind,
  length and SHA-256, then `id <id> <digest>`: the id the daemon gives a backup of
  these tables, and the digest of the tables it is cut from. A `.wire` and a `.dbh` of
  the same tables print the same `id` line. It never prints a byte of a table's
  content.
- If a `.meta` file sits beside the backup, the whole-file hash and every listed table
  must match it. Beside an off-site copy the daemon writes `<id>.meta.json`, which
  holds the whole-file hash only; that is checked too. If both are there, both must
  agree with the file. A metadata file that does not agree is named in the error.
  One that is there and cannot be read (it is not text, not a regular file, too
  long, or a link whose target is gone) is an error as well. It is never taken for
  an absent one. A hash in the metadata is 64 hex digits in either case; anything
  else is an error that says which hash.
- If the metadata records `tables_sha256`, that has to be the digest of the tables in
  the file. A backup id the metadata gives has to start the digest the metadata says
  it is cut from: `tables_sha256` where it records one, and `sha256` where it does
  not. The two are never mixed. The `<id>.meta.json` beside an off-site copy carries
  `tables_sha256` when the backup records one.
- An id the metadata gives the backup (`id`, or `backup_id` beside a copy) has to be
  the file's name without its extension. Metadata for another backup is refused.
- After a backup has moved from a `.wire` to a generated `.dbh`, check the `.dbh`. The
  `.wire` stays beside it until the backup is pruned, under the same name, and the
  metadata now describes the `.dbh`. So `verify` on that `.wire` fails with "different
  whole-file sha256", though nothing is wrong with either file. The same goes for an
  off-site copy: the copy of the `.wire` stays beside the copy of the `.dbh`, and
  `<id>.meta.json` describes the `.dbh`.
- The outcome is one line: `meta absent`, `meta file-hash-only` (the hash matched and
  the metadata lists no tables) or `meta matches` (the hash and every table matched).
  With `--require-meta`, anything but `meta matches` is an error.
- Whenever there is metadata, a second line says which header it states the backup
  carries: `meta header generated`, `simulator`, `unit` or `none`, or
  `meta header unstated` for metadata that does not say (older metadata, and the one
  beside an off-site copy). The daemon reads metadata that does not say as
  `simulator`. A stated header has to go with the file: a `.dbh` always has a header
  and a `.wire` never does. If two metadata files each state a header, they have to
  state the same one. The command does not read the header to check whose it is, and
  does not make a generated header again to compare. It reports what the metadata
  says.
- The command checks that the metadata describes the file. It does not apply every
  rule by which the daemon counts a backup (see "What counts as a backup"). Whether a
  `generated` record has its `line` and `tables_sha256`, whether a header is recorded
  on the other line with no `tables_sha256`, and whether the path the metadata records
  is the image's place are the daemon's to say. It says so in its log each time it
  lists the directory. So metadata that passes here can still be metadata the daemon
  does not count.
- A comparison is by table id. A table that only one of two lists has, or that
  either list has twice, counts as differing.
- A table that is all zeros is a warning, or an error with `--strict`. On a real unit
  such a warning has to be explained, not passed over. Which tables can be all zeros
  there is Reverse Engineer's to say, and whether Stage 1 runs with `--strict` is for
  its runbook.
- With `--against`, the second file gets the same checks and the two table lists are
  compared. Exit 0 if they are identical; otherwise the differing table ids are
  listed and the exit code is 1. A `.dbh` and a `.wire` backup of the same tables
  compare as identical.

`kxtd1232::dbh_image` holds where the tables sit in a `.DBH` file, for the generator
in `kxtd1232::dbh_header`, for the daemon's reading of a stored file and for this
command.

## A verified full backup

A full backup counts as verified only when all of these hold. A is the backup, as the
daemon saved it.

1. `kxprov backup verify --require-meta` passes on A. `--require-meta` is what makes
   the per-table list the daemon recorded at the time of the read count: without
   it, a backup with no metadata beside it passes on what the file itself holds.
   Keep the `id` line it prints: the id, and the digest of the tables it is cut from.
2. A second `backup_now`, taken straight afterwards, returns the same `tables_sha256`
   as that line. The daemon works the digest out from every read in full, so equal
   digests mean two separate full reads of the unit hold the same tables, byte for
   byte. It returns the same `id` and the same `sha256` too: it is the same backup,
   and the file saved first stands, with the label it was saved under whatever note
   the second one is asked for with.
3. `kxprov backup verify --require-meta` on A, run again after step 2, prints the same
   `file` and `id` lines and `meta matches`. The second save writes A's metadata again,
   so this checks the record that is kept.

Compare the full digest, which the reply gives. The id is only its first 16 hex
digits. The daemon also returns the same id and digest when the backup stored under
that id no longer counted, because its image was gone or was not the one saved: it
then saves the image again and begins the record anew, and the first read's record is
gone.

If the second `tables_sha256` differs, the second backup is another backup, B, under
another id, and `kxprov backup verify A --against B` names the tables that differ. Any differing
table must be explained and accepted by Architect before the backup counts as
verified.

`verify` checks one file at a time. It cannot find metadata whose image is missing;
the daemon has to (#142).

## How long a full backup takes

At the default timing the client waits `quiet_ms` (500 ms) after every reply and
`presend_quiet_ms` (100 ms) before every request, so a full read of all 75 tables
takes a few minutes on a real line. The tests that run a whole backup over a
pseudo-terminal shorten both.
