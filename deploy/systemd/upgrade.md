# Upgrading kxprovd on a host

## Writes no longer wait on a switch, a backup or an approval (#197)

- An apply and a restore run on the serial line.
- No write is refused because `gates.live_writes_approved` is false. The key still loads, so a config file that sets it needs no change, but since #224 nothing shows it: `status` and `apply_status` no longer carry it, and the refusal codes `live_writes_off` and `live_writes_not_approved` are gone. Deploy the daemon, the gateway and the web together.
- No write is refused for want of a backup. An apply names the latest backup that counts as its B0 when there is one. With none, the rollback from the plan's base bytes is the only net, and the apply cannot be restored from the write log afterwards.
- No apply waits for an approval on any profile, and since #224 there are no approvals at all:
  - `submit_approval` is gone from the socket, the gateway and the MCP tools. A request for it is answered as any unknown method is, and `apply_status` no longer carries `approval`.
  - The approval book (`approvals.json`) is left where it is and read by nothing. It may be deleted.
  - `tokens.json` may still name `approver_token_id`, and its tokens may still give `approve`. Both are read and ignored, so the file loads as it is. The file is written back without them the next time `kxprov token` changes it.
  - The gateway's MCP token file may still give a token the role `approver`. Such a token now only reads, and the file no longer needs exactly one approver.
  - **Deploy the gateway and the daemon together, from the same build.** An older gateway cannot read the new `apply_status`, because it needs `approval`: the gateway's own read of the status fails, and its apply page cannot show the plan. A newer gateway fails loudly on an older daemon's `b0_expected` refusal, and on an older daemon's whoami that reports `approve`.
  - **Rolling back past #224's approval removal needs the `tokens.json` from before the upgrade.** Once `kxprov token` has rewritten the file, it no longer names `approver_token_id`, which an older daemon requires. Keep a copy of the file before upgrading.
  - The approval refusal codes (`approval_not_found`, `approval_consumed`, `approval_expired`, `approval_profile_mismatch`, `approver_must_differ`, `approval_rate_limited`, `typed_prefix`) and the job code `approval` are gone. An apply audit that recorded `approval` still reads.
- The web apply page asks for nothing but the signed-in session: no second password, no typed hash and no approval box. The gateway's own token applies a plan the gateway made without a step-up grant. It still cannot apply a plan another token made.
- What still stops a write: LOCKED, on prod a switch to Production that did not match, the plan's own checks, and the live diff check. Each write is still logged, read back and, after a failure past the first frame, rolled back. A failed rollback still locks the daemon.
- Deploy the daemon, the gateway and the web together. The status answer no longer carries `gates.sim_only`.
- Some lines further down still describe the old step-up and approval steps, as history. #224 tracks bringing them in line.

## Check the config before the restart

`kxprovd --check-config` loads the config exactly as a start would and says whether it
loads. It reads files and does nothing else: it makes no directory, binds no socket and
opens no device. Run it with the new binary, before the service is restarted.

1. Install the new binary. Do not restart the service.
2. Run the check as the user the service runs as, and tell it what the service is told:
   - Pass the same `--config <path>` that the unit's `ExecStart` passes.
   - If the service gets `KXPROV_DAEMON_CONFIG` from its `EnvironmentFile`, give the
     check the same value.
3. Read the result.
   - A line on stderr that starts `kxprovd: warning:` means that `--config` and
     `KXPROV_DAEMON_CONFIG` name different files. It names both and says which one is
     read: the `--config` one. It comes before anything else the check prints, and it
     does not change the exit status. Do not restart until the unit's `--config` names
     the file you mean. "Which config file is read" below says how.
   - Exit status 0 and `config ok: <path> (from <source>)`: the config loads. Confirm
     that the path is the file you meant, and that the source is the one you expect.
   - Exit status 1 and a line on stderr that starts `kxprovd: config check failed:`: it
     does not load. The line names the file and the rule it breaks. It never shows what
     a secret file holds.
   - `password differs from what a version that trimmed it loaded: yes`: see the next
     section. Do not restart until this is settled.
4. Restart the service.

The check reads the config file, the password file and the sign-on file. If the config
names the gateway by user name (`gateway_user`) and not by number, it also looks that
user up in the system's user database, as a start does. It reads and changes nothing
else.

## The password file, from the version with #148 on

The password file holds the password and at most one line end. Versions before #148
trimmed the file. This one takes off only that line end.

- A tab, a second line end or anything else that is not printable ASCII stops the
  daemon at startup. Nothing is sent to the unit.
- A space at either edge of the password used to be taken off. It is now part of the
  password and is sent. If the file has one that the password does not, every sign-on
  sends a wrong password to the unit.

The check's last line says which case the file is in, without showing any of it:

- `no`: this version loads the same password the old one did.
- `yes`: the file has a space at an edge of the password. Unless the password really
  has that space, remove it from the file.

Fix the file on the host. Do not copy it anywhere, and do not print what it holds.

## Exit statuses

| Status | Meaning |
|---|---|
| 0 | `--check-config`: the config loads |
| 1 | `--check-config`: it does not; or a start failed for a reason other than the config |
| 2 | An argument the daemon does not know, or `--config` without a path |
| 78 | A start refused its config |

`kxprovd.service` does not restart on 2 or 78 (`RestartPreventExitStatus=2 78`):
starting again changes neither the arguments nor what the files hold.

## Which config file is read

In this order:

1. the path given with `--config <path>`;
2. the path in `KXPROV_DAEMON_CONFIG`;
3. `/etc/kx-provision/kxprovd.json`.

A start and `--check-config` use the same order. If `--config` and the variable are
both set and name different files, `--config` is the one read, and one warning says so
and names both.

**From the version with #151 on, `--config` is read.** Before it, the daemon ignored
its arguments and read the variable's path, or the default when the variable was not
set. So what a host reads after the upgrade depends on what its unit passes and on what
its `EnvironmentFile` sets.

The unit file here passes `--config /etc/kx-provision/kxprovd.json` and loads
`/etc/kx-provision/daemon.env`. For a host that uses it:

- If `daemon.env` does not set `KXPROV_DAEMON_CONFIG`, or sets it to that same path
  spelled the same way, the host reads the same file as before. The two paths are
  compared as they are written: another way to the same file, such as a link to it,
  gets the warning although the file read is the same.
- If `daemon.env` sets `KXPROV_DAEMON_CONFIG` to another file, the host read that file
  before, and from this version on it reads the `--config` file. The check shows this
  state: it prints the warning, and its `config ok:` line ends `(from --config)`.

In the second case, do one of these before the restart, then run the check again:

- Make the unit's `--config` name the file you mean, with a drop-in that clears
  `ExecStart` and sets it again:

  ```ini
  [Service]
  ExecStart=
  ExecStart=/usr/bin/kxprovd --config <path>
  ```

- Or take `KXPROV_DAEMON_CONFIG` out of `daemon.env`, if the `--config` file is the
  one you mean.

A host whose own `ExecStart` passes another path with `--config` starts reading that
path. Run the check there first and confirm the path on its `config ok:` line.

## LOCKED, from the version with #156 and #118 on

LOCKED means read-only on every profile. A locked daemon refuses every apply, whether
its profile is `sim`, `test` or `prod`. `kxprov unlock`, as root, clears it.

- **A daemon that starts after an apply was cut short is locked.** If it cannot record
  that lock so that it survives a crash, it does not start: it exits with a message
  that LOCKED could not be recorded, and leaves its journal as it was. Put right what
  stops the write (a full or read-only disk, or a directory where `locked.json` should
  be) and start it again; the next start records the lock.
- **A lock file that cannot be read is a lock.** `locked.json` in the data directory
  has to be a regular file that holds a lock state. A link, a directory, a FIFO or a
  file that does not parse all count as locked, and the daemon logs why once.
  `kxprov unlock` writes a good file over it. A directory in its place has to be
  removed by hand first.
- **A failed apply locks only if a write may have been sent.** An apply that is refused
  before its first write (no backup, a plan that does not match, a failed sign-on) is
  reported and leaves the daemon unlocked. A failure from the first write on locks.
- **A file `backups/locked.json` can be deleted.** Earlier versions wrote the lock for
  a cut-short apply there by mistake. Nothing reads it.

## Backups and profiles, from the version with the profile rule on

- **A write on prod needs a backup taken on prod.** Each new backup records the profile
  the daemon was on. A backup taken on `test` or `sim` does not count for a write on
  `prod`, and there is no option that makes it count. After a switch to prod, take a
  backup before the first apply.
- **Backups from earlier versions go by their directory.** They record no profile, so
  one counts for prod only if it is in the prod profile's data directory. Nothing has
  to be done to them.
- **Each profile needs a data directory of its own.** The daemon does not start, and
  `kxprovd --check-config` fails, if two of `sim`, `test` and `prod` under the
  provision root are the same directory once links are followed, or if one of them is
  a link that leads nowhere. The message names the two profiles and the directory. Give
  each profile its own directory and start again.
- **An apply that sent nothing keeps its approval.** If an approved apply is refused
  before its first write, the same approval lets it through once the cause is put
  right. An apply that fails after a write was sent has to be approved again. If a
  refused apply was opened in the journal and cannot then be closed there, the approval
  still comes back, and the daemon is LOCKED at its next start. If the apply could not
  be opened in the journal at all, the approval comes back and nothing is left open.
- **A backup's metadata keeps every save of it.** A backup of an unchanged unit has the
  same id as the one before it, and its save writes the metadata again. Earlier
  versions kept only the mode, the profile and the time of the latest save. This one
  also keeps a new field, `saves`, with each way the image was saved and when. Two
  things follow.
  - *A backup taken on prod and again on test or sim still counts for prod.* An
    earlier version made it the later profile's backup only, and prod then asked for a
    backup of its own again.
  - *A backup taken in Testing mode no longer bars the way back to Production.* In an
    earlier version, a Testing-mode backup of a unit that had not changed since its
    last Production backup turned that backup into a Testing one. The switch back to
    Production was then refused with `transition_no_backup`, and nothing short of
    editing the metadata put it right. Now the Production save stays on record.
  A backup that an earlier version already wrote over in this way has lost what it
  was before, and the upgrade does not bring that back. For a write on prod, take a
  backup on prod once. A daemon that is already refused the switch to Production this
  way stays refused: its Production backup's metadata has to be put right by hand.
  Other backups from earlier versions need nothing done to them. An earlier daemon
  that reads the new metadata ignores `saves` and goes by the latest save alone, which
  only makes it refuse more.
- **A backup's id is cut from its tables.** The id is the first 16 hex digits of the
  digest of the backup's tables, which new metadata records as `tables_sha256`. The
  whole-file hash stays in `sha256`. Three things follow.
  - *Backups already saved keep counting, under the ids they have.* Their metadata
    records no `tables_sha256`, and they are read as they were written. Nothing has to
    be done to them.
  - *A `.wire` backup keeps its id.* For a `.wire` the two digests are the same number,
    so a new backup of an unchanged unit adds to the record that is there.
  - *A new backup of tables that are stored as a `.dbh` gets a new id.* A `.dbh` from
    an earlier version was named by its file's hash, whatever header its metadata
    records. The first backup of the same tables after the upgrade is saved beside it,
    under the id cut from the tables. Both count. Only the simulator ever saved such a
    `.dbh`.
  `list_backups` and `backup_now` give `tables_sha256` beside `sha256`, and
  `kxprov backup verify` prints the id and the digest on a line of their own. An older
  client ignores the new field.
- **Every backup is saved as a `.dbh`, under a header the daemon generates.** Earlier
  versions saved a `.wire` on the serial line, because they had no header to give, and
  a `.dbh` with a copied header on the simulator. This one generates the header, so
  the first backup of a unit is a `.dbh` too. Its metadata says `"header": "generated"`
  and, in `generator`, which version of the generator made it. Four things follow.
  - *Backups already saved keep counting.* A `.wire` and a `.dbh` from an earlier
    version are read as they were written. Nothing has to be done to them.
  - *The next backup of an unchanged unit moves its record to a `.dbh`.* The id stays
    the same, and every save on record is kept, so a backup that was taken on prod
    still stands for a write on prod. The `.wire` file stays beside the new `.dbh`
    until that backup is pruned, and is removed with it. From then on the metadata
    describes the `.dbh`, so check the `.dbh`: `kxprov backup verify` on the `.wire`
    that was left fails with "different whole-file sha256". The off-site copy keeps
    the `.wire` too, beside the copy of the `.dbh`, and its `<id>.meta.json` describes
    the `.dbh`. Nothing prunes the off-site copies, so that `.wire` stays there.
  - *An earlier daemon does not count a backup this one saved.* It does not know the
    word `generated`, so it skips that backup's metadata as metadata that does not
    parse, and logs that each time it lists. That only makes it refuse more: after
    going back to an earlier version, take a backup again before a write on prod. A
    record that moved from a `.wire` is among those it skips, though the `.wire` is
    still there. The `kxprov` of an earlier version refuses such metadata as well, so
    check a backup with the `kxprov` of this version.
  - *The write log records the digest of a restore point's tables.* A restore, and the
    backup taken after one, are compared with the backup an apply recorded by that
    digest, which does not change when the record moves to a `.dbh`. An apply logged
    by an earlier version recorded the hash of its backup's file alone. For a `.wire`
    that hash is the digest of its tables, so such an apply can still be restored from
    its backup after the move. For a `.dbh` it is not, and once such a record has
    moved, a restore that names the apply is refused. Only a build from between the
    change above and this one saved a `.dbh` whose record can move, and only on the
    simulator.
  In `list_backups` and `backup_now`, `has_header` is true for every backup saved by
  this version.
- **`backup_now` takes a note, and a backup is told with its label.** A caller may
  send `note` in the `params` of `backup_now`, or as the `note` of the MCP tool: at
  most 30 bytes of printable ASCII, written into the file's header as its label. It is
  stored in the clear, in the file and in the off-site copy, so it is not for secrets.
  Three things follow.
  - *A request with no note is what it was.* It is sent as before, and the backup gets
    the label every backup had: `KX-PROVISION BACKUP`. Nothing has to change in a
    client that sends none.
  - *`list_backups` and `backup_now` give `label`.* It is the label the stored file
    holds, read from the file. It is absent for a backup saved before headers were
    generated. A backup of tables that are stored already keeps the file and the label
    it has, so a caller that sent a note compares it with `label` in the reply. An
    older client ignores the field.
  - *A note that is not a label is refused with the error code `bad_note`*, before
    anything is read from the unit. Through the gateway and the MCP tool the refusal
    says that no backup was taken.
  The gateway and the daemon are upgraded together. A gateway of this version in front
  of an earlier daemon would send a note the daemon ignores, and the reply would have
  no `label`, so nothing would say the note was applied.
- **`apply_status` tells where a plan stands and how its latest apply went.** It is a
  new request of the daemon's API, `apply_status` with the plan's whole id as
  `plan_id`, and any token with `read` may ask. The reply gives the plan (its id, its
  hash, its profile, when it runs out, when it was applied), the gates as an apply
  would meet them now and the first of them that would refuse, whether an approval is
  needed and where it stands, the backup an apply would record or why the backup gate
  would refuse, and the latest apply job of the plan: waiting, running or ended, how
  it ended and the backup it recorded. Asking reads nothing from the unit, queues no
  job and changes no file. The reply names no token, no session, no path, no frame
  and no byte of the change. Nothing in this version calls it yet: it is there for
  the web page that applies a plan. Two things follow.
  - *The daemon keeps one more file.* `apply-audit.jsonl`, in the profile's data
    directory beside `write-log.jsonl`, gets one line for the end of every apply job,
    with the job, the plan, how it ended and the code it reported. It is created by
    the first apply after the upgrade, with mode 0600, and it is appended to as the
    write log is. The daemon does not prune it, and reads at most 4 MiB of it, which
    is the ends of about sixteen thousand apply jobs. Past that the file is still
    appended to, and `apply_status` answers with the error code `apply_audit` until
    the file is moved aside. An apply job that ended before the upgrade has no line:
    the status tells it from the write log if it got as far as logging its intent,
    and tells no job for it otherwise.
  - *A record that cannot be read is an error, not an empty answer.* `apply_status`
    answers with the code `plan`, `approvals`, `write_log` or `apply_audit`, and the
    daemon logs the cause. The reply never carries it.
  - *A plan whose applies will not hold still gets no answer.* The daemon reads the
    queue and the two records one after another, and reads again if an apply job of the
    plan came, began or ended meanwhile. If that happens three times in a row it
    answers with the code `apply_status_busy` and tells no status, since one put
    together from those reads could be of no one moment. Nothing is wrong, and the
    caller asks again. The gateway knows the code, and passes it on as a refusal to
    ask again and not as a bad request: the web app answers 503 with `Retry-After: 1`,
    and an MCP tool answers an error whose data says `"retryable": true` and
    `"retry_after_secs": 1`. No page and no MCP tool asks for a plan's apply status
    yet; the page that applies a plan will be the first.
  - *The daemon is upgraded before the gateway.* An earlier daemon does not know the
    request and refuses it.
- **The daemon's records say who an apply was by, and some refusals have a code of
  their own.** Nobody can do anything with this version that they could not do before
  it. It prepares the apply from the web page. Five things follow.
  - *`tokens.json` may name the gateway's token.* The key is `gateway_token_id`, and it
    is optional. Nothing reads it yet: the apply from the web page will be asked under
    that token and no other. Without the key the daemon starts and runs as before, and
    logs one warning when it starts that a web apply is off (`no_gateway_token`). Name
    the token once, as root: `kxprov token set-gateway <id>`. The token must be in the
    file and not revoked, it must not be the approver, and it must hold neither `write`
    nor `approve`. A file that names any other token does not load, and on a reload it
    is not applied: requests under a bearer are refused until the file is put right,
    as for any tokens file that fails its checks. Revoking the gateway's token, or
    taking it out of the file, is always a valid file. The name then counts as no
    name, and the daemon says so in its log once. An earlier daemon ignores the key.
    An earlier `kxprov token rotate` writes the file back without it, which turns a
    web apply off and never on; run `set-gateway` again after it.
  - *The write log and the apply audit name tokens.* The intent of an apply in
    `write-log.jsonl` gains `by`, and `approved_by` where the profile asked for an
    approval. The end of an apply job in `apply-audit.jsonl` gains `by`. Each is
    written as `token:<id>`. Lines written before this have none and read as they did.
    Both files are the daemon's alone, mode 0600, and `apply_status` tells nothing of
    either field.
  - *A plan the daemon does not hold is `plan_not_found`.* `apply_plan`, `apply_status`
    and `submit_approval` answered a plan that was not there with the code `plan` and
    the message "plan not found". The code is now `plan_not_found`. `plan` is left for
    a plan the daemon holds and does not give: it does not read, it has run out, or
    its hash or its token is another. A client that told the two apart by the message
    goes by the code. The gateway of this version does. An earlier gateway in front of
    this daemon shows a plan that is not there as an error of the daemon until it is
    upgraded, so upgrade the daemon and then the gateway in one sitting.
  - *A request that is refused is answered under its own id.* A request that names a
    plan by something that is not a plan id (32 hex digits in lower case) is
    `invalid_plan_id`. `apply_status` answered so already. `apply_plan` looked for a
    file by that name and answered `plan`. Any other request that does not read, such
    as a method this daemon does not know or params that are not that method's, is
    `bad_request` under the id the request came with, where it was answered under the
    id `"0"`. Only a line with no id that can be read is still answered under `"0"`.
  - *The daemon's log names a web session by a hash, and takes less on trust.* For a
    request from the web page the gateway sends `web-session:` and the first 16 hex
    digits of a hash of the session id as its audit tag, never the session id itself.
    The daemon logs any audit tag with control characters and line ends taken out and
    cut to 128 bytes, and the line says `whole=false` where that changed it.
- **Each profile needs a backups directory of its own.** `backups` in a profile's data
  directory may be a link. The daemon does not start, and `kxprovd --check-config`
  fails, if two profiles' `backups` lead to the same directory, or if one is a link
  that leads nowhere. The message names the profiles and the directory.
- **`list_backups` gives each backup's line and profiles.** `line` is `simulator` or
  `serial`. `profiles` lists every profile the backup was taken under, the latest
  first. An older client ignores both.

## The web login password's file, from the version that checks it for a web apply on

The hash of the web login password is one file,
`/etc/kx-provision/secrets/admin-password.hash` (argon2id, a PHC string; the daemon
takes a hash of any other algorithm as no hash, so web apply is off with
`no_admin_hash` and no password counts as wrong). The gateway
checks a login against it. The gateway's login still takes an argon2i or argon2d hash,
so with such a file the login works and web apply stays off: write the hash as
argon2id. The daemon checks the password of a web apply against the
same file, which it only reads. Both open the file by its path at every check and keep
nothing of it, so a password that was changed is the password at the next login and
the next web apply, with no restart of either service.

Before this version the gateway was handed a copy of the file by systemd
(`LoadCredential=`). That copy is made when the unit starts, so a changed password
kept working at the gateway until it was restarted. The unit of this version has no
such line.

### At the upgrade

As root, before the new gateway is started:

1. **The file is `root:kxprov-gw`, mode `0640`.** Where it is `root:root 0600`, the new
   gateway cannot read it and does not start. Put it in place again with the hash it
   holds now, by the steps under "Changing the password" below. Those steps give it
   its owner and mode.
2. **The directory `/etc/kx-provision/secrets` is not world-readable**, and the
   gateway's group may enter it: `root:kxprov-gw`, mode `0750`.
3. **The group `kxprov-gw` holds the gateway's service user and no one else.** It is
   the group that `useradd --system kxprov-gw` made with the user. Tailscale Serve runs
   as root and needs no membership, though `kxprov-gw` is also the group of the Serve
   socket.
4. **Install the new `kxprov-gw.service`** and run `systemctl daemon-reload`.
   - Do not put a `LoadCredential=` line for the hash back, in the unit or in a drop-in.
   - Do not bind the file into the unit (`BindReadOnlyPaths=` or the like on the file
     itself). A bind of a file holds the file that was there when the unit started,
     and a file renamed over it is not seen: the stale copy again.
   - `ReadOnlyPaths=/etc/kx-provision` is what lets the gateway read the directory and
     not write it. Leave it as it is.

The daemon runs as root and reads the file as it is. Its config needs no new key:
`admin_password_hash_file` exists for tests and CI, and a daemon without it reads the
file above.

### Changing the password

Make the new hash outside this software, then replace the file. Never write into the
file in place: a login or a web apply that reads it then could meet half a hash.

As root:

```sh
new="$(mktemp /etc/kx-provision/secrets/.admin-password.hash.XXXXXX)"
chown root:kxprov-gw "$new"
chmod 0640 "$new"
cat /path/to/the/new/hash >"$new"
sync "$new"
mv -f "$new" /etc/kx-provision/secrets/admin-password.hash
sync /etc/kx-provision/secrets
```

- The new file is beside the old one, so the rename stays on one filesystem.
- It has its owner and mode before it has the name.
- The two `sync` lines put the file and then the directory on disk.
- A reader sees the old hash or the new one, and never a part of either or a file
  with another mode.

Nothing is restarted. The next login takes the new password and refuses the old one,
and so does the next web apply.

If the file is missing, is a link, is not `root`'s, has another mode or holds no hash,
every login is refused, and a web apply answers that it is not available and does not
count that as a wrong password. Neither service stops.

## Web apply, from the version that answers the step-up

With this version the daemon checks the web login password again for one act on one
plan (a *step-up*), and lets that one act through on the grant a right password gets.
The web's apply page (below) asks for it.

- **It is off until two things are in place.** `tokens.json` names the gateway's
  token (`kxprov token set-gateway <id>`), and the web login password's file is as the
  section above says. The daemon's answer to `status` has `web_apply`: `on`, or `off`
  with the first reason of `no_gateway_token`, `no_admin_hash` and `step_up_latched`,
  or `tokens_unavailable` where the tokens file cannot be read.
- **Only the gateway's token may ask, from the gateway's peer.** A step-up for an
  apply is only for a plan the gateway's token made. A step-up for an approval has no
  such rule. The plan, its hash and its profile are checked before the password is,
  and nothing refused there counts as a wrong password.
- **A grant is for one act, and for two minutes.** It is for the plan, hash, profile
  and web session it was asked for, and for an approval or an apply, not both. It is
  spent when the apply is queued, or when the approval is recorded. A grant used for
  anything else is taken away. Grants are held in memory only: a restart drops them,
  and so does any change of the gateway's token (revoked, gone, or another named). A
  grant is bound to the gateway's token it was given under, and is never used under
  another.
- **On prod the web approves with the first 8 hex digits of the plan's hash,** typed
  by the admin and compared by the daemon, in either case. A web approval is recorded
  under the gateway's token with `web_approver` (the session and the grant's id), and
  every web session counts towards the gateway's 5 approvals an hour and 20 a day.
- **The write log names a web apply** `web_admin:<16 hex digits of the
  session>#<grant id>`, in `by` and, for a web approval, in `approved_by`.
- **Wrong passwords are counted.** Five in 15 minutes from one session refuse that
  session for 15 minutes. Ten in an hour from all sessions refuse every step-up for an
  hour, and the log says so to Mitch at once. Thirty in a day set a latch, kept in
  `step-up-latch.json` in the data directory, that refuses every step-up until root
  lifts it: `kxprov step-up reset`. The reset forgets every count. A refusal says how
  long to wait (`retry_after_secs`) and never which limit it was.
- **Every step-up is audited** in `audit.jsonl` (`step_up_granted`, `step_up_refused`,
  `grant_refused`, `step_up_reset`, `grants_dropped`): the act, the plan, the session's
  16 hex digits, and the grant's id or the reason. Never the password, the grant or its
  hash. A refusal before the bearer is taken (not the gateway's peer, no bearer, or not
  the gateway's token) names the peer's uid (`peer_uid=`) and no session. Every refusal
  but a wrong password is audited at most once a minute for a session (or peer) and a
  reason, with a count of the refusals that were not. Past 8 sessions for one reason in
  a minute, the rest are counted together as `session=*`, so the gateway cannot fill
  the audit by naming a new session at every request; such an entry names no plan
  (`plan=*`). Wrong typed digits on one grant are coalesced the same way. A count is
  written by a later refusal: one still held when the refusals stop, or when the
  daemon stops, is not written.
- **The gateway is upgraded with the daemon or after it.** An earlier daemon answers
  every step-up `step_up_unavailable`, and an earlier gateway reads a step-up's
  `rate_limited` as an approval's limit.

### The apply page

With this version a plan made on the dashboard can be applied from the web.

- **Who runs it, from where.** An admin signed in to the web session, on an admin
  device, over the tailnet (`tailscale serve`) or the site LAN listener. The gateway
  reaches `kxprovd` only over its Unix socket, as the gateway role with the gateway
  bearer, and the daemon is the only writer. Bots still apply with their own MCP token
  and cannot use this page. Since #197 the page asks for nothing but the signed-in
  session: one Apply button, with no second password, no typed hash and no tick.
- **What turns it on.** `tokens.json` names the gateway's token
  (`kxprov token set-gateway <id>`). Since #197 nothing else does: the web login
  password's file, the step-up latch and `live_writes_approved` play no part. Merging or
  upgrading does not name the token.
- **Where the link shows.** The dashboard's plan panel links to the apply page when
  `status` says `web_apply` is `on`. Otherwise the panel says why applying from the
  page is off, and nothing links to it.
- **One plan for each session.** The page applies only the plan this browser session
  planned last. That plan stays held until the session ends or a new plan replaces it,
  also after it was applied: an applied plan only shows its status, and the daemon
  refuses to apply a plan twice. A plan made by `kxprov`, by MCP or by another session,
  a plan id typed in, and a plan that is no longer held all get the same "not found"
  page. A refusal that means the plan cannot be applied as it is (it ran out, the phone
  system changed since, or the daemon holds it otherwise) offers no form, only
  planning the change again.
- **On prod the order is fixed:** a step-up for the approval, the approval, a step-up
  for the apply, the apply. A refused approval stops there, and nothing is queued.
- **After the apply** the page shows the apply's state, and asks again every 2 seconds
  for up to 5 minutes while it is queued or running. An apply that ended says so once:
  applied, nothing sent, rolled back, or "what the unit holds is not known", which
  says not to apply again blindly. A refusal says what was refused and that nothing
  was written where that is so. No page that holds a plan is cached, and no page sends
  its address to another site (`Referrer-Policy: same-origin`).
- **The password is never shown or logged.** A wrong one gives a page of its own,
  not the page a stale form (CSRF) gives. An empty password, or typed digits that are
  not 8 hex digits, are refused by the page and cost no step-up.

## Passwords and codes (#235)

- **The plans directory becomes private.** At start the daemon sets `plans/` to mode
  0700, whatever it was. It also scrubs every plan of a password or code table that is
  applied or expired, and does so again every minute.
- **Read rows of passwords and codes** come as `{"index", "value": null, "redacted":
  true, "set"}`. Only the new kinds (`account_code`, `disa_code`, `password_system`,
  `password_user`, `password_cos`) answer this way, and an older gateway never asks for
  them. A newer gateway against an older daemon gets `bad_request` for them.
- **No password or code table is writable yet.** The system password stays unwritable
  even when 0x14 becomes editable: it signs the daemon on.
