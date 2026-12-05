# Clean-room rules for this repo

- Never commit real captures, `EMPTY.DBH` or any unit backup. Fixtures are synthetic (see
  `crates/kxtd1232/tests/fixtures/README.md`). Table contents are a unit's data, and never
  go into the repo, fixtures, issues or PR text.
- **The `.DBH` header is generated.** `kxtd1232::dbh_header` builds all 256 bytes from a
  label, the format stamp and the table layout. It copies none of them from a unit, from a
  file of the vendor's tool or from an earlier backup. Mitch allowed the format stamp and
  the table layout in this repo on 2026-11-29. The Executive Assistant relayed his words,
  and they are recorded on issue 155, in the comment of that date and in the Architect's
  ruling. That replaces the rule of Oct 22 (design v2.4 §15), which kept header bytes
  0x1E-0xFF out of code and fixtures.
- The daemon saves every backup under the generated header and copies no header bytes:
  none from an earlier backup, none from the simulator and none from the line.
  `crates/kxprovd/tests/no_embedded_header.rs` holds its sources and the simulator's to
  that, and keeps the format stamp in `kxtd1232::dbh_header` alone.
- A SHA-256 of a generated header or file may be pinned in a test. The bytes of a real
  header, and any comparison with one, stay outside the repo.
- `crates/kxtd1232/tests/no_vendor_header.rs` enforces what a test can. It fails on binary
  files, DBH images, runs of 64 or more varying byte literals, or hex strings of 128 or
  more digits.
