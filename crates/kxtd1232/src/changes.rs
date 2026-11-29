//! Change lists: edits made outside this crate, for example by a settings editor working
//! on a backup image. Each [`Change`] says "these bytes of this table were `before` and
//! should become `after`", addressed by byte offset into the table's wire image.
//!
//! A change list is untrusted input. [`ChangeList::new`] checks its shape against the table
//! spec. [`ChangeList::patches`] then checks every `before` against the table image just
//! read from the unit, so an edit made on a stale backup is refused instead of being
//! applied on top of someone else's change.
//!
//! Nothing here widens what may be written. The patches go to [`crate::build_plan`], which
//! applies the write guards (never-written, half-table rule, allow-list) as for any edit.

use crate::error::ChangeError;
use crate::plan::Patch;
use crate::tables;

/// One edit: `before.len()` bytes at `offset` of `table`'s wire image, in wire byte order.
/// `before` is what the editor saw there and `after` is what it wants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub table: u8,
    pub offset: usize,
    pub before: Vec<u8>,
    pub after: Vec<u8>,
}

/// A validated set of changes: every span lies inside its table and no two overlap.
/// Because spans cannot overlap, a list is never larger than the tables it edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeList {
    /// Sorted by `(table, offset)`.
    changes: Vec<Change>,
}

impl ChangeList {
    /// Validate `changes`. Per-change errors name the position in the list as given.
    pub fn new(mut changes: Vec<Change>) -> Result<Self, ChangeError> {
        if changes.is_empty() {
            return Err(ChangeError::Empty);
        }
        for (at, c) in changes.iter().enumerate() {
            let spec =
                tables::spec(c.table).ok_or(ChangeError::UnknownTable { at, table: c.table })?;
            if c.before.len() != c.after.len() {
                return Err(ChangeError::LengthMismatch {
                    at,
                    before: c.before.len(),
                    after: c.after.len(),
                });
            }
            if c.before.is_empty() {
                return Err(ChangeError::EmptySpan { at });
            }
            let size = spec.wire_bytes();
            match c.offset.checked_add(c.before.len()) {
                Some(end) if end <= size => {}
                _ => {
                    return Err(ChangeError::SpanOutsideTable {
                        at,
                        table: c.table,
                        size,
                    })
                }
            }
            if c.before == c.after {
                return Err(ChangeError::NoChange { at });
            }
        }
        changes.sort_by_key(|c| (c.table, c.offset));
        for pair in changes.windows(2) {
            if let [a, b] = pair {
                // No overflow: both ends were checked against the table size above.
                if a.table == b.table && a.offset + a.before.len() > b.offset {
                    return Err(ChangeError::Overlap {
                        table: b.table,
                        offset: b.offset,
                    });
                }
            }
        }
        Ok(Self { changes })
    }

    /// The changes, sorted by `(table, offset)`.
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    /// Ids of the tables this list edits, ascending, each once.
    pub fn tables(&self) -> Vec<u8> {
        let mut out: Vec<u8> = self.changes.iter().map(|c| c.table).collect();
        out.dedup();
        out
    }

    /// Patches for `table`, after checking each change's `before` against `base`, the
    /// table's full wire image as just read. A table this list does not edit gives no
    /// patches. The first span that no longer matches gives [`ChangeError::Stale`].
    pub fn patches(&self, table: u8, base: &[u8]) -> Result<Vec<Patch>, ChangeError> {
        let mut mine = self.changes.iter().filter(|c| c.table == table).peekable();
        if mine.peek().is_none() {
            return Ok(Vec::new());
        }
        // `new` checked every span against the spec; `base` must be that size too.
        let expected = tables::spec(table).map_or(0, tables::TableSpec::wire_bytes);
        if base.len() != expected {
            return Err(ChangeError::BaseSize {
                table,
                expected,
                got: base.len(),
            });
        }
        let mut out = Vec::new();
        for c in mine {
            let end = c.offset + c.before.len();
            if base.get(c.offset..end) != Some(c.before.as_slice()) {
                return Err(ChangeError::Stale {
                    table,
                    offset: c.offset,
                });
            }
            out.push(Patch {
                table,
                offset: c.offset,
                data: c.after.clone(),
            });
        }
        Ok(out)
    }
}
