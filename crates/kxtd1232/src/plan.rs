//! WritePlan: a dry-run list of chunk writes computed from a base image and edits.
//! Unchanged bytes inside a chunk are re-sent exactly as read (design §3).

use crate::error::{Error, PlanError};
use crate::fields::FieldKind;
use crate::frame::MAX_WRITE_PAYLOAD;
use crate::tables;
use std::fmt;

/// Raw edit: bytes at `offset` within a table image.
///
/// Its `Debug`, like that of every plan type here, prints how many bytes it carries and
/// never the bytes: a plan for a secret table carries passwords and codes.
#[derive(Clone, PartialEq, Eq)]
pub struct Patch {
    pub table: u8,
    pub offset: usize,
    pub data: Vec<u8>,
}

/// Typed edit compiled to a raw [`Patch`]. Validates the index and the value.
pub fn field_patch(kind: FieldKind, index: u16, value: &str) -> Result<Patch, Error> {
    if !kind.is_writable() {
        return Err(crate::error::NotAllowed::FieldNotWritable(kind).into());
    }
    if index >= kind.records() {
        return Err(crate::error::NotAllowed::RecordOutOfRange {
            table: kind.table(),
            record: index,
            records: kind.records(),
        }
        .into());
    }
    Ok(Patch {
        table: kind.table(),
        offset: kind.image_offset(index),
        data: kind.encode(value)?,
    })
}

/// One write frame of a plan.
#[derive(Clone, PartialEq, Eq)]
pub struct ChunkWrite {
    pub table: u8,
    pub record: u16,
    pub word: u16,
    pub base: Vec<u8>,
    pub new: Vec<u8>,
}

/// Which chunks a plan includes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Granularity {
    /// Only frames whose bytes change.
    Chunk,
    /// Every frame of the table.
    Table,
}

#[derive(Clone, PartialEq, Eq)]
pub struct WritePlan {
    pub table: u8,
    pub record_size: usize,
    pub writes: Vec<ChunkWrite>,
}

impl WritePlan {
    pub fn changed_bytes(&self) -> usize {
        self.writes
            .iter()
            .map(|w| w.base.iter().zip(&w.new).filter(|(a, b)| a != b).count())
            .sum()
    }

    /// One line per change.
    ///
    /// For a table that is not secret, one line per changed byte: `T25 +0x0010: 00 -> 41`.
    /// For a secret table ([`tables::is_secret_table`]), one line per changed field,
    /// with no bytes: `account code 12: changed`. A changed byte that belongs to no
    /// known field is named by its offset alone: `T14 +0x0004: changed`.
    pub fn diff(&self) -> Vec<String> {
        if tables::is_secret_table(self.table) {
            return self.secret_diff();
        }
        let mut out = Vec::new();
        for w in &self.writes {
            for (i, (a, b)) in w.base.iter().zip(&w.new).enumerate() {
                if a != b {
                    let off = w.record as usize * self.record_size + 2 * w.word as usize + i;
                    out.push(format!(
                        "T{:02X} +{off:#06x}: {a:02X} -> {b:02X}",
                        self.table
                    ));
                }
            }
        }
        out
    }
}

impl WritePlan {
    /// Image offsets of the bytes that change.
    fn changed_offsets(&self) -> Vec<usize> {
        let mut out = Vec::new();
        for w in &self.writes {
            let start = w.record as usize * self.record_size + 2 * w.word as usize;
            for (i, (a, b)) in w.base.iter().zip(&w.new).enumerate() {
                if a != b {
                    out.push(start + i);
                }
            }
        }
        out
    }

    fn secret_diff(&self) -> Vec<String> {
        let changed = self.changed_offsets();
        let kinds: Vec<FieldKind> = FieldKind::ALL
            .into_iter()
            .filter(|k| k.table() == self.table)
            .collect();
        let mut out = Vec::new();
        let mut named = vec![false; changed.len()];
        for kind in &kinds {
            for slot in 0..kind.records() {
                let from = kind.image_offset(slot);
                let to = from + kind.field_len();
                let mut hit = false;
                for (n, off) in changed.iter().enumerate() {
                    if (from..to).contains(off) {
                        hit = true;
                        named[n] = true;
                    }
                }
                if hit {
                    out.push(format!("{}: changed", kind.slot_label(slot)));
                }
            }
        }
        for (off, named) in changed.iter().zip(named) {
            if !named {
                out.push(format!("T{:02X} +{off:#06x}: changed", self.table));
            }
        }
        out
    }
}

impl fmt::Debug for Patch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Patch")
            .field("table", &self.table)
            .field("offset", &self.offset)
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ChunkWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChunkWrite")
            .field("table", &self.table)
            .field("record", &self.record)
            .field("word", &self.word)
            .field("len", &self.new.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for WritePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritePlan")
            .field("table", &self.table)
            .field("record_size", &self.record_size)
            .field("writes", &self.writes)
            .finish()
    }
}

/// Build a plan for `table` from the full table image `base`. Chunking follows the spec
/// (same frames as reads and the full upload). Every chunk is checked at build time:
/// write allow-list, record range and payload size (<= 200 bytes, even).
pub fn build_plan(
    table: u8,
    base: &[u8],
    patches: &[Patch],
    granularity: Granularity,
) -> Result<WritePlan, Error> {
    let spec = tables::check_writable_table(table)?;
    if base.len() != spec.wire_bytes() {
        return Err(Error::Plan(PlanError::BaseSize {
            table,
            expected: spec.wire_bytes(),
            got: base.len(),
        }));
    }
    let mut new = base.to_vec();
    for p in patches {
        if p.table != table {
            return Err(Error::Plan(PlanError::WrongTable {
                plan: table,
                patch: p.table,
            }));
        }
        let end = p.offset.checked_add(p.data.len()).unwrap_or(usize::MAX);
        if end > base.len() {
            return Err(Error::Plan(PlanError::PatchOutsideImage));
        }
        new[p.offset..end].copy_from_slice(&p.data);
    }
    let rs = spec.record_bytes as usize;
    let mut plan = WritePlan {
        table,
        record_size: rs,
        writes: Vec::new(),
    };
    for (record, word, nwords) in spec.frames() {
        let start = record as usize * rs + 2 * word as usize;
        let end = start + 2 * nwords as usize;
        let len = end - start;
        if len == 0 || len > MAX_WRITE_PAYLOAD || len % 2 != 0 {
            return Err(Error::Plan(PlanError::BadChunk(len)));
        }
        tables::check_writable(table, record, word, len)?;
        if granularity == Granularity::Table || base[start..end] != new[start..end] {
            plan.writes.push(ChunkWrite {
                table,
                record,
                word,
                base: base[start..end].to_vec(),
                new: new[start..end].to_vec(),
            });
        }
    }
    Ok(plan)
}
