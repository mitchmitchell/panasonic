# Serial transport: sign-on file, wake, and the apply guard

## `signon_path` (kxprovd.json)

`transport: "serial"` needs `signon_path`, which points at a private JSON file holding the PBX's real sign-on text:

```json
{"banner": "<BANNER>", "password_prompt": "<PROMPT>", "mode_start": "<MODE_START>", "in_use": "<IN_USE>"}
```

- The daemon refuses to start if the file is missing, is readable by group or others (it must be `0600`), is not owned by the daemon user, has an empty `password_prompt`/`mode_start`/`in_use`, has one of those three with leading or trailing whitespace, or has unknown keys.
- The real strings never go in this repo (clean room, decision 74). Tests and the simulator use placeholders.
- `transport: "sim"` without `signon_path` keeps the library placeholders that the simulator speaks.

## `password_path` (kxprovd.json)

`password_path` points at a private file that holds the PBX password.

- The file holds the password and at most one line end after it: LF, CR LF, or CR. That line end is taken off. Nothing else is: a space at either edge is part of the password, so the file must not hold a stray one.
- A password is not empty and holds printable ASCII only (0x20–0x7E). `kxtd1232::session::check_password` is the one rule. The daemon applies it when it loads the file and refuses to start if the file does not pass; the sign-on applies it again before it cycles DTR or sends anything.
- The error names the file and the rule. It never holds anything the file holds.
- The file has to be a regular file of at most 1024 bytes. A directory, a FIFO or a device is refused before it is opened.
- `kxprovd --check-config` loads the config as a start would, starts nothing, and says whether the password differs from what a version that trimmed the file loaded. `deploy/systemd/upgrade.md` has the order to follow on a host.
- The password never goes in this repo, its issues or its logs.

## Sign-on sequence

Every line the client sends ends with CR LF, the password line included. The unit keeps waiting for the LF, so a password line that ends with CR alone gets no reply at all (#125).

1. DTR drop and rise (see "DTR cycle is lease-gated").
2. Wait for XON.
3. Wait `xon_settle_ms`, then send one CR LF.
4. Wait for the configured password prompt line.
5. Wait `prompt_settle_ms`, then send the password and CR LF in a single write.
6. Wait for the configured mode-start line, then send `ECS OF`, wait for `OK`, send `PRG`, wait for `OK`.

The client never sends an empty CR LF at the password prompt. The unit answers one by sending the banner and the prompt again, and a second prompt after the password line reads as a rejected password.

A send is due until it has left. During a settle wait the client keeps reading, and the state machine sees those bytes before anything is sent:

- `NG` or the in-use line ends the sign-on, and the due send is dropped. The password is not sent.
- A prompt that arrives again while the password is due is not a rejection. The settle wait starts again and the password is sent once.
- A prompt that arrives while the CR LF that answers XON is still due replaces it: the password becomes due and the CR LF is never sent.
- An XOFF holds the due send until XON. If XON does not arrive within `reply_timeout_ms`, the sign-on fails with `NoXon` and the send never leaves. `NoXon` therefore has two readings, and `login_state` tells them apart: `WaitXon` or `WaitPrompt` means the line never answered, and a later state means the unit held the client with XOFF. In both the held send never left. The read-attempt loop retries only the first: it treats every failure after XON as definitive, which is stricter than a held send needs.

The single wake is the one send that does not wait for XON: it exists for a line that sent nothing.

Each wait has its own limit in `Timing`, and each has its own failure, so the log says which step stalled:

| Wait | `Timing` field | Default | Failure when it runs out |
| --- | --- | --- | --- |
| XON after the DTR edge | `wake_interval_ms`, then the single wake and `prompt_timeout_ms` | 1.5 s | `NoXon` if the line sent nothing at all, `NoPrompt` if it sent anything |
| Settle before the CR LF | `xon_settle_ms` | 5 ms | none |
| Password prompt | `prompt_timeout_ms` | 5 s | `NoPrompt` |
| Settle before the password line | `prompt_settle_ms` | 25 ms | none |
| Mode-start line | `mode_start_timeout_ms` | 15 s | `NoResponseAfterPassword` |
| `OK` after `ECS OF` | `command_ok_timeout_ms` | 5 s | `NoEchoOffReply` |
| `OK` after `PRG` | `command_ok_timeout_ms` | 5 s | `NoProgramReply` |

The other sign-on failures are replies, not silences: `Ng`, `AnotherTerminal` and `PasswordRejected`. `login_timeout_ms` (30 s) still bounds the whole sign-on and reports `TimedOut`. No sign-on failure is the generic `Error::Timeout`.

The settle defaults are the low end of what the reference tools did (5 to 188 ms after XON, 25 to 63 ms after the prompt). The mode-start wait is 15 s so that a sign-on transcript shows what the unit does in the 15 s after the password line.

A failure before the mode-start line leaves the session signed out, so release sends nothing and only drops DTR: text sent at the greeting or the password prompt would be read as a password line. A failure after `ECS OF` is released with `BYE`, and one after `PRG` with end-binary and `BYE`, each followed by the DTR drop.

## CR LF wake

After XON, login sends the normal CR LF that is part of the sign-on flow. The wake is different: it is only for a line that stays silent.

1. Every sign-on starts with a DTR drop (1.5 s) and rise (spec §2.2 amendment 3), even if the line isn't silent. Input is flushed (tcflush TCIFLUSH) while DTR is still low, before the rise, so the `00` from the drop and any stale bytes are discarded but the XOFF/XON the PBX sends on the rise are kept, and the trace counts only this sign-on's bytes.
2. The client then waits `wake_interval_ms` (1.5 s) for XON.
3. If that fresh DTR edge brings no XON, it sends **one** unsolicited CR LF, then waits `prompt_timeout_ms`. It never sends another: an extra CR LF may count as an empty password attempt.

A transport that can't drive DTR (`Transport::cycle_dtr` returns `false`) never sends the wake. Confirming this on the real unit is tracked in #62.

## Login timeout trace

When login fails, `Client::login_trace` records:
- bytes received;
- whether XON arrived;
- whether DTR was cycled and the wake sent;
- the state the sign-on was waiting in when it ended (`reached`, logged as `login_state`);
- DSR, CTS and DCD, each a `LineLevel`: `High`, `Low`, `ReadFailed` (the modem-line read returned an error) or `NotReported` (the transport doesn't report modem lines).

kxprovd logs these as `login failed`, with the error's variant name (`error_kind`) instead of its text, the sign-on failure's variant name (`login_failure`, for example `NoResponseAfterPassword`), and whether this session is being recorded (`signon_transcript`). The trace holds no sent bytes, so the password is never logged.

## Port exclusivity

Every serial job opens the device through the S5 PortManager for that device path, one per process. The job first takes the programming lease, which pauses SMDR. The programming open then goes through `open_exclusive`: read-write, TIOCEXCL, and the exclusive flock (or, when SMDR holds the device, under SMDR's flock), with the termios applied and read back. A refused, timed-out or full lease queue fails the job with a `transport` error. The pre-open /proc scan is gone.

The shared port runs at 9600, so a serial open fails if `link_baud` is set to anything else.

When the job ends, the device sends BYE (and end-binary first if needed), drops DTR, flushes input and restores 9600, and only then releases the lease, so SMDR resumes on a line holding no programming bytes.

## Apply on the serial line

Since #197 an apply and a restore run on the serial line through the same path as on the simulator.

No switch and no backup gates a write on any profile. Mitch asked for these slowdowns to go: the unit is a test bed, and he keeps his own full backup of it. `gates.live_writes_approved` is still read from the config, but it gates nothing. What stops a write is LOCKED, on prod a switch to Production that did not match, the plan's own checks and the live diff check. All of these refuse before the port is opened.

The net under every write is the rollback from the plan's base bytes. An apply names the latest backup that counts as its B0 when there is one. An apply with no B0 can be rolled back, but it cannot be restored from the write log afterwards, because a restore needs B0.

A restore still needs a backup taken on this line and under this profile.

`crates/kxprovd/tests/signon_config.rs` checks that a serial apply reaches the plan's own checks before any I/O.

## Errors

A failed daemon job is logged as `job failed` with its job kind and error code. The gateway maps `transport` errors to `PbxTransport` and `protocol` errors to `PbxProtocol`, which the web UI shows in plain words instead of "Invalid input: daemon."

## Redacted failure logs

A failed job logs `job failed` with the job id, job kind, error code and the message's byte count, never the message. A PBX error also logs `pbx error` with `error_kind` (the `kxtd1232::Error` variant name). Error text can carry raw reply bytes, so it is never logged; it goes only to the gateway, which maps it to fixed strings.

## DTR cycle is lease-gated

Only the leased device can cycle DTR, so every sign-on's cycle runs while SMDR is paused. The cycle sets B0 (DTR and RTS low), waits `DTR_LOW_PERIOD`, flushes input and restores 9600 with a readback, so bytes from before the rise are never read as a reply.

Sign-on and release share one hold, `DTR_LOW_PERIOD` = 1.5 s. The unit needs about 0.7 s to notice a DTR drop, so the earlier 300 ms hold could end before the unit had seen it (#125).

Release ends with DTR high: after the hold it flushes input and restores 9600, so that SMDR resumes on a configured line. This is a decision on #125 (Architect and Reverse Engineer, 2026-11-28), not an open question. Leaving the line at B0 would move the DTR rise into the SMDR resume and change the S5 release contract for no gain at the unit, which sees about 1.5 s low and then high either way.

About 10 s after DTR rises with no sign-on, the unit sends its 17-character modem string. The SMDR reader classifies that line as modem initialisation and skips it, along with the XOFF and XON that come first; `crates/kxprovd/tests/smdr_reader.rs` pins this.

If the input flush fails, the cycle returns `DtrError::Flush` without restoring the speed, so the line stays at B0 with DTR low. Sign-on fails with `LinkDown`. A failed release leaves the line hung up until the next open, which re-applies 9600.

## Modem lines

The leased device reads DSR, CTS and DCD with TIOCMGET through `kxprovd-sys` (the only crate that may use `unsafe`). The login trace reports each as `High` or `Low`, or `ReadFailed` when the ioctl fails, as it does on a pseudo-terminal.

## Sign-on transcript

`"signon_transcript": true` in `kxprovd.json` arms one private record of a serial sign-on. It is for diagnosing a sign-on at the unit and is off by default.

- The first serial session after the daemon starts takes it. Later sessions record nothing until the daemon is restarted with the flag still set.
- The file is `signon-transcript-<nanoseconds>.log` in the profile data directory. It is created with mode `0600` from the moment it exists, and is synced when the sign-on ends and when the release ends.
- It covers the sign-on and the release that follows: DTR low and high, the input flush, each state step with what triggered it, each send, each read, and DSR/CTS/DCD every 250 ms while the client waits. Timestamps are microseconds on a monotonic clock.
- A send is recorded as its kind, its length and its line ending (`crlf`, `cr`, `lf` or `none`). No sent byte is ever written, so the password cannot be.
- A read is recorded as its length and hex, except in the time an echo of the password could arrive. That time starts when the password line is announced. It ends when the client reports that the unit accepted the password, or never, if the sign-on fails. In that time:
  - Each read is recorded when it arrives, as its length only (`rx len=4`). Nothing in a read's own record depends on what the bytes were.
  - The bytes are recorded a line at a time, once the line is whole (`rx_line`). A line that never ends is recorded when the listening ends, or at 512 bytes (`rx_part`). `len` is the number of bytes received in that line or piece.
  - A line the unit sent before the password (its banner or its prompt) is recorded as that line's number (`same_as=greeting:1`). It is already in the record in full, so nothing is lost, and it does not go through the filter. Two lines are the same line when they are equal without their line ends and without XON, XOFF and NUL. That is a stricter form of how the sign-on itself reads a line, never a looser one: the sign-on also drops a CR or LF inside a line and trims spaces, so a line it takes for the mode-start line can be an unknown line to the record, and is then filtered. Any such bytes that came with the line are written beside the number (`flow=hex:13`). They are never bytes of the password: the sign-on refuses a password that holds a control byte.
  - The line that answers the password (the mode-start line, compared the same way) is recorded in hex, but only while the sign-on is still waiting for it.
  - Every other line goes through a filter the client supplies. The rule: a received byte is withheld if it and the byte next to it are two neighbouring bytes of the password, in that order and in either letter case. So every run of two or more bytes that matches any part of the password is withheld: a whole echo, one behind a line end or a reply, one with its first byte missing, one with a byte changed, a repeated one, or one split over reads.
  - A withheld run is written as its length, in place (`withheld:6`), between the hex of the bytes around it (`hex:0d0a`). Line ends are never withheld. XON, XOFF and NUL are written and do not separate the bytes around them. A password cannot hold one of them (a password with any control byte is refused before the sign-on starts), so what is written is never a byte of the password.
  - A line the filter withholds in full is always written as withheld, never as a known line.
- The filter ends only when the client reports the password accepted: its step out of the wait for the mode-start line. From then on reads are recorded as length and hex again, with no filter, for the rest of the record. In the captures the unit does not send the password after that point; that is an observation, not a guarantee, and it is the second residual below. Filtering what the unit does send (the reply to `BYE` is `OK` and the banner again) would mark, in text a reader already has, which pairs of bytes are in the password.
- Nothing the unit sends ends the filter by itself. Whatever else is in the read that held the mode-start line is still filtered, because the client has not accepted yet when that read is recorded. After a sign-on that failed, a mode-start line is filtered like any other line.
- What the filter leaves, for any password. The items marked #138 are known gaps that wait for Mitch's ruling and are tracked in that issue:
  - **An echo after acceptance (#138).** Once the client has reported the password accepted, nothing is filtered. If the unit sent the password back after that point, it would be written in clear.
  - **Single bytes (#138).** A single byte of the password with no neighbour from the password beside it is written. A damaged echo, with bytes dropped or changed between every pair, can therefore leave single bytes of the password in the record.
  - **A pair split by the end of the listening (#138).** The same goes for two neighbouring bytes of the password that arrive on either side of the moment the listening ends: the line that never ended is written then, and the byte that comes after it is on its own.
  - **The byte held at a cut (#138).** After a piece cut at 512 bytes, the filter may still be deciding that piece's last byte, which is then written with the next piece. If nothing follows, it is written on its own as `rx_held_back data=…`, with no length: it was counted in the length of the piece it came in.
  - The place and length of each withheld run are written. Where a reply that is not an echo happens to hold two neighbouring bytes of the password, the run shows that.
  - If the client supplied no filter, reads after the password announcement are written as lengths only (`held=no_echo_filter`), also after the password is accepted.
- After a sign-on that failed once the password line had gone out, the line listens, and sends nothing, until 15 s after that line before it starts the release. The filter stays on through that release, to the end of the record. A reply that ends the sign-on early, such as a second prompt, is followed by the same 15 s of recording as silence is.
- Between the sign-on reaching binary mode and the release starting, nothing is recorded: no sends, no reads and no modem-line polls. During the release of a session that reached binary mode, reads are recorded as lengths only until `BYE` has been sent, so table data is not written; the reply to `BYE` and everything after it are recorded in hex. `BYE` is sent only after the unit has acknowledged end-binary, so what follows it is text. The one exception would be the tail of a binary reply that was still arriving when the session was released; those bytes would be written in hex.
- A read that fails is recorded with its kind (`rx failed kind=link_down`), so the record says why listening stopped.
- With a transcript, release listens for 2 s after the DTR drop instead of 1.5 s, and records what arrives.
- If the file cannot be created or written, the session carries on unrecorded and the daemon logs a warning. If its directory cannot be synced after the file is created, the empty file is removed.
- The file belongs to the daemon user, like the sign-on file, not to root.

The transcript holds the unit's real banner and prompts. It stays on the host: never commit it, attach it to an issue or paste it into a log. The daemon logs only its file name, never its contents, and no API returns it.
