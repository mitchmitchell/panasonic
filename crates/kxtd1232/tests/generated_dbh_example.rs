//! The `generated_dbh` example, run as the program it is: what it writes, what it
//! prints and what it refuses.
//!
//! Cargo builds the example for `cargo test -p kxtd1232`. A run of this target alone,
//! with `--test generated_dbh_example`, does not build it again, so run the whole
//! package after a change to the example.

use kxtd1232::dbh_header::{file, Label};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const FILE_LEN: usize = 60_692;

fn example() -> Result<PathBuf, TestError> {
    let mut dir = std::env::current_exe()?;
    dir.pop();
    if dir.ends_with("deps") {
        dir.pop();
    }
    let example = dir
        .join("examples")
        .join(format!("generated_dbh{}", std::env::consts::EXE_SUFFIX));
    if example.is_file() {
        Ok(example)
    } else {
        Err(format!(
            "the example is not built at {}: run `cargo test -p kxtd1232`",
            example.display()
        )
        .into())
    }
}

fn run(args: &[&Path]) -> Result<Output, TestError> {
    Ok(Command::new(example()?).args(args).output()?)
}

fn empty_directory_for(test: &str) -> Result<PathBuf, TestError> {
    let dir = std::env::temp_dir().join(format!(
        "generated_dbh_example_{}_{test}",
        std::process::id()
    ));
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(gone) if gone.kind() == std::io::ErrorKind::NotFound => {}
        Err(other) => return Err(other.into()),
    }
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn made_by_the_library(label: &Label) -> Result<Vec<u8>, TestError> {
    let synthetic = kxtd1232_sim::synthetic_db();
    Ok(file(label, |id| synthetic.get(&id).map(Vec::as_slice))?)
}

#[test]
fn the_example_writes_the_file_of_the_default_label_and_says_what_it_wrote() -> TestResult {
    let dir = empty_directory_for("default")?;
    let path = dir.join("default.dbh");
    let expected = made_by_the_library(&Label::default())?;
    assert_eq!(expected.len(), FILE_LEN);

    let out = run(&[&path])?;
    assert!(out.status.success(), "{out:?}");
    assert!(
        std::fs::read(&path)? == expected,
        "the file is not the one the library makes for the default label"
    );
    let said = String::from_utf8(out.stdout)?;
    assert!(said.contains(&format!("wrote {FILE_LEN} bytes")), "{said}");
    assert!(
        said.contains(&hex::encode(Sha256::digest(&expected))),
        "{said}"
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn the_example_does_not_write_over_a_file_that_is_there() -> TestResult {
    let dir = empty_directory_for("kept")?;
    let path = dir.join("kept.dbh");
    std::fs::write(&path, b"mine")?;

    let out = run(&[&path])?;
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(std::fs::read(&path)?, b"mine");
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn the_example_puts_the_label_in_the_header_and_refuses_one_that_is_not_a_label() -> TestResult {
    let dir = empty_directory_for("labelled")?;
    let path = dir.join("labelled.dbh");

    let out = run(&[&path, Path::new("a note")])?;
    assert!(out.status.success(), "{out:?}");
    let written = std::fs::read(&path)?;
    assert_eq!(
        written.get(..30),
        Some(format!("{:<30}", "a note").as_bytes())
    );
    assert!(
        written == made_by_the_library(&Label::new("a note")?)?,
        "the file is not the one the library makes for that label"
    );

    let refused = dir.join("refused.dbh");
    let out = run(&[&refused, Path::new(&"x".repeat(31))])?;
    assert!(!out.status.success(), "{out:?}");
    assert!(!refused.exists(), "a refused label leaves no file");
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn the_example_wants_a_path_and_at_most_a_label() -> TestResult {
    let out = run(&[])?;
    assert!(!out.status.success(), "{out:?}");
    assert!(String::from_utf8(out.stderr)?.contains("usage"));

    let dir = empty_directory_for("extra")?;
    let path = dir.join("extra.dbh");
    let out = run(&[&path, Path::new("a"), Path::new("b")])?;
    assert!(!out.status.success(), "{out:?}");
    assert!(String::from_utf8(out.stderr)?.contains("usage"));
    assert!(
        !path.exists(),
        "nothing is written when the arguments are wrong"
    );
    std::fs::remove_dir_all(&dir)?;
    Ok(())
}
