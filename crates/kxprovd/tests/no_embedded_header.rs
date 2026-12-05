//! The daemon copies no header bytes. Every `.dbh` it saves is under the header that
//! `kxtd1232::dbh_header` generates from a label and the table layout (issue 155), so
//! nothing here takes a header, or the part of one after its label, from a stored
//! `.dbh`, from the simulator or from the line. The format stamp is written in that one
//! module and nowhere else in the sources of any crate.
//!
//! This guards the sources: no block of bytes pasted in, none of the names the copying
//! went by, and no second place that spells the stamp.

use std::path::{Path, PathBuf};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

fn rs_files_under(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for ent in std::fs::read_dir(dir)? {
        let path = ent?.path();
        if path.is_dir() {
            rs_files_under(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The sources of the crate in `crates/<name>`: every `.rs` file under its `src`.
fn sources_of(name: &str) -> Result<Vec<PathBuf>, TestError> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(name)
        .join("src");
    let mut files = Vec::new();
    rs_files_under(&src, &mut files)?;
    if files.is_empty() {
        return Err(format!("no sources found under {}", src.display()).into());
    }
    Ok(files)
}

/// A `[u8; N] = [0x.., ...]` literal of 80 bytes or more.
fn has_large_byte_array_literal(source: &str) -> bool {
    const MIN_COMMA_BYTES: usize = 80;
    source.split("[u8;").any(|chunk| {
        chunk
            .split_once("] = [")
            .and_then(|(_, body)| body.split_once(']'))
            .is_some_and(|(inner, _)| inner.matches(',').count() >= MIN_COMMA_BYTES)
    })
}

/// The names the copying of a header went by, in the daemon and in the simulator. A
/// header was copied as its "tail": the bytes after the label.
const NAMES_OF_THE_COPYING: &[&str] = &[
    "header_tail",
    "HeaderTail",
    "HEADER_TAIL",
    "HeaderSource",
    "fn assemble(",
    "assemble_with_tail",
    "dir_length(",
];

/// The stamp, spelled here in two pieces so that this file would not be found by a
/// search for it.
fn the_format_stamp() -> String {
    ["3.1", "1K"].concat()
}

const WHERE_THE_STAMP_IS_WRITTEN: &str = "kxtd1232/src/dbh_header.rs";

#[test]
fn the_daemon_and_the_simulator_copy_no_header() -> TestResult {
    for name in ["kxprovd", "kxtd1232-sim"] {
        for path in sources_of(name)? {
            let text = std::fs::read_to_string(&path)?;
            assert!(
                !has_large_byte_array_literal(&text),
                "suspected embedded byte block in {}",
                path.display()
            );
            for needle in NAMES_OF_THE_COPYING {
                assert!(
                    !text.contains(needle),
                    "{needle:?} in {}: a header is generated, never copied",
                    path.display()
                );
            }
        }
    }
    Ok(())
}

#[test]
fn the_format_stamp_is_written_in_the_generator_and_nowhere_else() -> TestResult {
    let stamp = the_format_stamp();
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut written_in = Vec::new();
    for ent in std::fs::read_dir(&crates)? {
        let src = ent?.path().join("src");
        if !src.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        rs_files_under(&src, &mut files)?;
        for path in files {
            if std::fs::read_to_string(&path)?.contains(&stamp) {
                written_in.push(path);
            }
        }
    }
    let [only] = written_in.as_slice() else {
        return Err(format!("the stamp is written in {written_in:?}").into());
    };
    assert!(
        only.ends_with(WHERE_THE_STAMP_IS_WRITTEN),
        "{}",
        only.display()
    );
    Ok(())
}

#[test]
fn the_guard_finds_what_it_looks_for() {
    let pasted = format!("const BLOCK: [u8; 90] = [{}];", "0x00, ".repeat(90));
    assert!(has_large_byte_array_literal(&pasted));
    assert!(!has_large_byte_array_literal(
        "const SHORT: [u8; 4] = [1, 2, 3, 4];"
    ));
    assert!(!has_large_byte_array_literal("let filled = [0x5A; 226];"));
}
