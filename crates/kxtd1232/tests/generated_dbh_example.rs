//! The `generated_dbh` example, run as the program it is: what it writes, what it
//! prints and what it refuses.
//!
//! Cargo builds the example for `cargo test -p kxtd1232`. A run of this target alone,
//! with `--test generated_dbh_example`, does not build it again. So that an old build
//! is never taken for the example as it is now, every test here fails when the example
//! was built before its source was last changed.

use kxtd1232::dbh_header::{file, Label};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

type TestError = Box<dyn std::error::Error>;
type TestResult = Result<(), TestError>;

const FILE_LEN: usize = 60_692;
const SOURCE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/generated_dbh.rs");

/// Whether a build is older than its source. A build made at the same moment its
/// source was changed counts as new. That is by choice: on a file system that keeps
/// times to the second, a build that follows a change at once has the same time, and
/// it must not be refused.
fn built_before_its_source_was_last_changed(
    built: &Path,
    source: &Path,
) -> Result<bool, TestError> {
    Ok(std::fs::metadata(built)?.modified()? < std::fs::metadata(source)?.modified()?)
}

fn example() -> Result<PathBuf, TestError> {
    let mut dir = std::env::current_exe()?;
    dir.pop();
    if dir.ends_with("deps") {
        dir.pop();
    }
    let example = dir
        .join("examples")
        .join(format!("generated_dbh{}", std::env::consts::EXE_SUFFIX));
    if !example.is_file() {
        return Err(format!(
            "the example is not built at {}: run `cargo test -p kxtd1232`",
            example.display()
        )
        .into());
    }
    if built_before_its_source_was_last_changed(&example, Path::new(SOURCE))? {
        return Err(format!(
            "the example at {} was built before its source was last changed: run `cargo \
             test -p kxtd1232`",
            example.display()
        )
        .into());
    }
    Ok(example)
}

fn run(args: &[&OsStr]) -> Result<Output, TestError> {
    Ok(Command::new(example()?).args(args).output()?)
}

/// A directory that one test has to itself. It is removed when the test ends, whether
/// the test passed or not.
struct OwnDirectory(PathBuf);

impl OwnDirectory {
    fn of(test: &str) -> Result<Self, TestError> {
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
        Ok(Self(dir))
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for OwnDirectory {
    fn drop(&mut self) {
        if let Err(left) = std::fs::remove_dir_all(&self.0) {
            eprintln!("{} was left behind: {left}", self.0.display());
        }
    }
}

fn made_by_the_library(label: &Label) -> Result<Vec<u8>, TestError> {
    let synthetic = kxtd1232_sim::synthetic_db();
    Ok(file(label, |id| synthetic.get(&id).map(Vec::as_slice))?)
}

fn changed_at(path: &Path, when: SystemTime) -> TestResult {
    File::options().write(true).open(path)?.set_modified(when)?;
    Ok(())
}

#[test]
fn a_build_is_old_only_when_its_source_was_changed_after_it() -> TestResult {
    let dir = OwnDirectory::of("old_build")?;
    let (built, source) = (dir.file("built"), dir.file("source"));
    std::fs::write(&built, b"")?;
    std::fs::write(&source, b"")?;
    let when_built = SystemTime::now();
    let a_minute = Duration::from_secs(60);
    changed_at(&built, when_built)?;

    let later = when_built
        .checked_add(a_minute)
        .ok_or("no time a minute later")?;
    let earlier = when_built
        .checked_sub(a_minute)
        .ok_or("no time a minute earlier")?;
    changed_at(&source, later)?;
    assert!(built_before_its_source_was_last_changed(&built, &source)?);
    changed_at(&source, earlier)?;
    assert!(!built_before_its_source_was_last_changed(&built, &source)?);
    changed_at(&source, when_built)?;
    assert!(
        !built_before_its_source_was_last_changed(&built, &source)?,
        "built at the same moment is not old"
    );
    Ok(())
}

#[test]
fn the_example_writes_the_file_of_the_default_label_and_says_what_it_wrote() -> TestResult {
    let dir = OwnDirectory::of("default")?;
    let path = dir.file("default.dbh");
    let expected = made_by_the_library(&Label::default())?;
    assert_eq!(expected.len(), FILE_LEN);

    let out = run(&[path.as_os_str()])?;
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
    Ok(())
}

#[test]
fn the_example_does_not_write_over_a_file_that_is_there() -> TestResult {
    let dir = OwnDirectory::of("kept")?;
    let path = dir.file("kept.dbh");
    std::fs::write(&path, b"mine")?;

    let out = run(&[path.as_os_str()])?;
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(std::fs::read(&path)?, b"mine");
    Ok(())
}

#[test]
fn the_example_puts_the_label_in_the_header_and_refuses_one_that_is_not_a_label() -> TestResult {
    let dir = OwnDirectory::of("labelled")?;
    let path = dir.file("labelled.dbh");

    let out = run(&[path.as_os_str(), OsStr::new("a note")])?;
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

    let refused = dir.file("refused.dbh");
    let too_long = "x".repeat(31);
    let out = run(&[refused.as_os_str(), OsStr::new(&too_long)])?;
    assert!(!out.status.success(), "{out:?}");
    assert!(!refused.exists(), "a refused label leaves no file");
    Ok(())
}

#[test]
fn the_example_wants_a_path_and_at_most_a_label() -> TestResult {
    let out = run(&[])?;
    assert!(!out.status.success(), "{out:?}");
    assert!(String::from_utf8(out.stderr)?.contains("usage"));

    let dir = OwnDirectory::of("extra")?;
    let path = dir.file("extra.dbh");
    let out = run(&[path.as_os_str(), OsStr::new("a"), OsStr::new("b")])?;
    assert!(!out.status.success(), "{out:?}");
    assert!(String::from_utf8(out.stderr)?.contains("usage"));
    assert!(
        !path.exists(),
        "nothing is written when the arguments are wrong"
    );
    Ok(())
}
