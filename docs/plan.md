# Phase A plan (simulator only, on the box)

Source: Architect's design v2.1 §10 and Reverse Engineer's library handoff. No PBX, Scarlet
or serial contact. Every PR goes through the usual gates.

- **A0 (this PR):** prototypes PA/PB/PC and the queue model; results in `docs/prototypes.md`.
- **A1 (started in this PR):** frame codec with command allow-list (read-only by default;
  0x0A/0x10 never allowed), never-written/editable table guards, sans-I/O login, blocking
  client, caller-ID/extension-name codecs (layouts HYPOTHESIS), `WritePlan` dry-run, CLI
  (`version`, `read`, `plan`) on the sim. Remaining A1: full read plan of all 75 tables,
  half-table refusal and 5x retry handling, `.DBH` model from the behavior spec (needs the
  write-path §6 chunk table and a corrected tag layout as a spec, not code), headers-only
  upload fixture from RE as a contract test, clock decode, `backup` CLI to a synthetic image.
- **Done in PR #1 review round:** writes/plans limited to 0x24/0x25 until G6/H8; tables >= 0x40 refused for writes (half-table rule); bounded busy wait (12 s) raising `BusyTimeoutError`; `UnackedWriteError` + `verify_block` re-read (never resend), sim faults `busy_forever`, `no_ack_applied`, `no_ack_dropped`. Still to do: read-side second-half guard needs per-table first-half record counts from RE (A1); real-time busy cadence in a paced sim (A2); journal-driven continue/rollback/LOCKED decision after verify (A5).
- **Remaining A1 inputs from RE (now available, not started):** `table-spec-DRAFT.md` and `fixtures/` (`exchanges.jsonl`, `full-upload-headers.jsonl`, README marking what is synthetic) under the vault's `reverse-engineering/kx-td1232/`. Use them for the 75-table read plan, record sizes, first-half counts (read-side half-table guard), and the headers-only upload contract test. Copy only synthetic fixtures.
- **A2:** simulator faults: bounded busy run (synthetic cadence and duration, past-bound),
  unacked write (applied / not applied, plus busy), timeout, link drop, wrong password,
  terminal-in-use, refusal; paced timing mode; RE's scrubbed fixtures.
- **A3:** `kxprovd`: single worker queue, lock file + flock/TIOCEXCL, backups (0600,
  round-trip parse), write-ahead journal, modes and gate flags (`live_writes_approved`
  default false; it gates nothing since the #197 decision below), audit log, Unix-socket
  API, Goliath copy to a local target.
- **A4:** web UI (server-rendered, session login, CSRF, re-auth) and MCP (streamable HTTP,
  hashed scoped tokens: Tester read+plan, Communications read+plan+write), one process,
  shared API contract and scope tests.
- **A5:** sim write path: apply, per-block verify, auto-rollback, BUSY/unacked handling,
  crash recovery and journal replay, full fault suite, mutation check on guards; deploy
  files (systemd, udev, nftables, tailscale serve example), arm64 install check, memory/CPU
  budget test.

## Decision: live writes on the test bed (#197, 2026-12-12)

The owner's direction, given in chat on 2026-12-12 and confirmed on 2026-12-13: the live
KX-TD1232 is a test bed until it goes back into service, the owner keeps full backups of
it and can restore it at any time, and reading and writing on the live system is required
for the work to move forward. "Remove the slowdowns."

So, from #197's PR A (#222) on, the daemon no longer refuses a write for:

- `live_writes_approved` being false, on any profile or line (G1, including the #61 rule
  for a Test or Sim profile on the serial line). The setting still loads and `status`
  still reports it; it is deleted in PR C.
- the lack of a backup on prod. An apply names the latest backup that counts, if any,
  and goes ahead without one.
- the lack of a per-write approval on prod (G5). `submit_approval` still works, but no
  apply waits for or spends one. The approval book is deleted in PR C.

What stays: the frame allow-list (0x0A/0x10 never), the editable-table and half-table
guards, LOCKED, the testing-to-production transition check on prod, `verify_for_apply`,
the live diff check, the write log, read-back of every write frame (BUSY waits bounded,
never a resend), rollback from the plan's base bytes after a failure past the first
frame, and LOCKED after a failed rollback.

This supersedes the "Gates that stay, unchanged" list in #197 for the three gates above,
and the matching lines in `docs/design/v27-F1.md` (R3, v2.9, G5), `serial-signon.md` and
`first-backup.md`. It holds while the unit is out of service; putting it back into
service is the point to revisit it.
