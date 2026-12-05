//! Writes a `.DBH` file that the header generator makes from the simulator's synthetic
//! tables, so that it can be opened in the vendor's tool.
//!
//! ```text
//! cargo run -p kxtd1232 --example generated_dbh -- <file to write> [label]
//! ```
//!
//! With no label the file has the default one, and is then the file whose SHA-256 is
//! pinned in `tests/dbh_header.rs`. It holds no data from any unit. A file that is
//! already there is not written over. Write it outside the checkout: the clean-room
//! test refuses a `.DBH` file in the repo.

use kxtd1232::dbh_header::{file, Label, GENERATOR_VERSION};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::ExitCode;

const USAGE: &str = "usage: generated_dbh <file to write> [label]";

fn main() -> ExitCode {
    match run() {
        Ok(written) => {
            println!("{written}");
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<String, Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or(USAGE)?;
    let label = match args.next() {
        Some(note) => Label::new(note.to_str().ok_or("the label is not UTF-8")?)?,
        None => Label::default(),
    };
    if args.next().is_some() {
        return Err(USAGE.into());
    }

    let synthetic = kxtd1232_sim::synthetic_db();
    let made = file(&label, |id| synthetic.get(&id).map(Vec::as_slice))?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?
        .write_all(&made)?;
    Ok(format!(
        "wrote {} bytes, generator version {GENERATOR_VERSION}, sha256 {}",
        made.len(),
        hex::encode(Sha256::digest(&made))
    ))
}
