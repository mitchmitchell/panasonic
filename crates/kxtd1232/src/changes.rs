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

impl Change {
    fn end(&self) -> Option<usize> {
        self.offset.checked_add(self.before.len())
    }

    fn runs_into(&self, later: &Change) -> bool {
        self.table == later.table && self.end().is_none_or(|end| end > later.offset)
    }
}

/// A validated set of changes: every span lies inside its table and no two overlap.
/// Because spans cannot overlap, a list is never larger than the tables it edits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeList {
    sorted_by_table_then_offset: Vec<Change>,
}

impl ChangeList {
    /// Validate `changes`. Per-change errors name the position in the list as given.
    pub fn new(changes: Vec<Change>) -> Result<Self, ChangeError> {
        if changes.is_empty() {
            return Err(ChangeError::Empty);
        }
        for (at, change) in changes.iter().enumerate() {
            check_shape(at, change)?;
        }
        let mut positioned: Vec<(usize, Change)> = changes.into_iter().enumerate().collect();
        positioned.sort_by_key(|(_, c)| (c.table, c.offset));
        for pair in positioned.windows(2) {
            if let [(earlier_at, earlier), (later_at, later)] = pair {
                if earlier.runs_into(later) {
                    return Err(ChangeError::Overlap {
                        table: later.table,
                        first: *earlier_at.min(later_at),
                        second: *earlier_at.max(later_at),
                    });
                }
            }
        }
        Ok(Self {
            sorted_by_table_then_offset: positioned.into_iter().map(|(_, c)| c).collect(),
        })
    }

    /// The changes, sorted by `(table, offset)`.
    pub fn changes(&self) -> &[Change] {
        &self.sorted_by_table_then_offset
    }

    /// Ids of the tables this list edits, ascending, each once.
    pub fn tables(&self) -> Vec<u8> {
        let mut ids: Vec<u8> = self.changes().iter().map(|c| c.table).collect();
        ids.dedup();
        ids
    }

    /// Patches for `table`, after checking each change's `before` against `base`, the
    /// table's full wire image as just read. A table this list does not edit, in the spec
    /// or not, gives no patches and `base` is not looked at. Patches come in offset order.
    /// The first span that no longer matches gives [`ChangeError::Stale`].
    pub fn patches(&self, table: u8, base: &[u8]) -> Result<Vec<Patch>, ChangeError> {
        let Some(spec) = tables::spec(table) else {
            return Ok(Vec::new());
        };
        let mut for_table = self
            .changes()
            .iter()
            .filter(|c| c.table == table)
            .peekable();
        if for_table.peek().is_none() {
            return Ok(Vec::new());
        }
        if base.len() != spec.wire_bytes() {
            return Err(ChangeError::BaseSize {
                table,
                expected: spec.wire_bytes(),
                got: base.len(),
            });
        }
        for_table
            .map(|change| {
                let seen_now = change.end().and_then(|end| base.get(change.offset..end));
                if seen_now == Some(change.before.as_slice()) {
                    Ok(Patch {
                        table,
                        offset: change.offset,
                        data: change.after.clone(),
                    })
                } else {
                    Err(ChangeError::Stale {
                        table,
                        offset: change.offset,
                    })
                }
            })
            .collect()
    }
}

fn check_shape(at: usize, change: &Change) -> Result<(), ChangeError> {
    let spec = tables::spec(change.table).ok_or(ChangeError::UnknownTable {
        at,
        table: change.table,
    })?;
    if change.before.len() != change.after.len() {
        return Err(ChangeError::LengthMismatch {
            at,
            before: change.before.len(),
            after: change.after.len(),
        });
    }
    if change.before.is_empty() {
        return Err(ChangeError::EmptySpan { at });
    }
    let size = spec.wire_bytes();
    if !change.end().is_some_and(|end| end <= size) {
        return Err(ChangeError::SpanOutsideTable {
            at,
            table: change.table,
            size,
        });
    }
    if change.before == change.after {
        return Err(ChangeError::NoChange { at });
    }
    Ok(())
}
