use kxtd1232::tables::TABLES;
use kxtd1232::wire_image::{
    decode, encode, encoded_len, full_table, TableImageError, WireImageError, MAGIC,
};
use std::collections::BTreeMap;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn tables() -> BTreeMap<u8, Vec<u8>> {
    TABLES
        .iter()
        .map(|spec| {
            let bytes = (0..spec.wire_bytes())
                .map(|i| spec.id.wrapping_add(i as u8))
                .collect();
            (spec.id, bytes)
        })
        .collect()
}

fn image(tables: &BTreeMap<u8, Vec<u8>>) -> Result<Vec<u8>, TableImageError> {
    encode(|id| tables.get(&id).map(Vec::as_slice))
}

fn first_and_last() -> Result<(u8, u8), &'static str> {
    match (TABLES.first(), TABLES.last()) {
        (Some(first), Some(last)) => Ok((first.id, last.id)),
        _ => Err("no tables"),
    }
}

#[test]
fn every_table_goes_in_and_comes_back_in_table_order() -> TestResult {
    let tables = tables();
    assert_eq!(tables.len(), 75);
    let image = image(&tables)?;
    assert!(image.starts_with(MAGIC));
    assert_eq!(image.len(), encoded_len());
    assert_eq!(decode(&image)?, tables);
    let (first, _) = first_and_last()?;
    assert_eq!(image.get(MAGIC.len()), Some(&first));
    Ok(())
}

#[test]
fn a_missing_table_is_an_error_that_names_it() -> TestResult {
    let (first, last) = first_and_last()?;
    for id in [first, 0x25, last] {
        let mut tables = tables();
        let expected = tables.remove(&id).ok_or("table")?.len();
        assert_eq!(
            image(&tables),
            Err(TableImageError {
                table: id,
                expected,
                got: None
            })
        );
    }
    Ok(())
}

#[test]
fn a_table_one_byte_short_or_long_is_an_error_that_names_it() -> TestResult {
    for (id, change) in [(0x24_u8, -1_i32), (0xC3, -1), (0x25, 1)] {
        let mut tables = tables();
        let table = tables.get_mut(&id).ok_or("table")?;
        let expected = table.len();
        if change < 0 {
            table.pop();
        } else {
            table.push(0);
        }
        let got = table.len();
        let error = image(&tables).err().ok_or("no error")?;
        assert_eq!(
            error,
            TableImageError {
                table: id,
                expected,
                got: Some(got)
            }
        );
        let text = error.to_string();
        assert!(text.contains(&format!("{id:#04x}")), "{text}");
        assert!(text.contains(&expected.to_string()) && text.contains(&got.to_string()));
    }
    Ok(())
}

#[test]
fn full_table_passes_only_the_full_wire_length() -> TestResult {
    let spec = TABLES.first().ok_or("no tables")?;
    let full = vec![0u8; spec.wire_bytes()];
    assert_eq!(full_table(spec, Some(&full)), Ok(full.as_slice()));
    assert!(full_table(spec, Some(&full[1..])).is_err());
    assert!(full_table(spec, None).is_err());
    Ok(())
}

#[test]
fn a_wrong_start_is_not_a_wire_image() -> TestResult {
    let mut image = image(&tables())?;
    image[0] ^= 0xFF;
    assert_eq!(decode(&image), Err(WireImageError::BadMagic));
    assert_eq!(decode(b""), Err(WireImageError::BadMagic));
    Ok(())
}

#[test]
fn an_image_cut_short_anywhere_is_refused() -> TestResult {
    let image = image(&tables())?;
    for cut in [
        MAGIC.len(),
        MAGIC.len() + 1,
        MAGIC.len() + 3,
        MAGIC.len() + 6,
        image.len() / 2,
        image.len() - 1,
    ] {
        assert!(
            matches!(decode(&image[..cut]), Err(WireImageError::Truncated { .. })),
            "cut at {cut}"
        );
    }
    Ok(())
}

#[test]
fn a_table_out_of_order_or_with_the_wrong_length_is_refused() -> TestResult {
    let (first, _) = first_and_last()?;
    let mut image = image(&tables())?;
    let id_at = MAGIC.len();
    image[id_at] = first.wrapping_add(1);
    assert_eq!(
        decode(&image),
        Err(WireImageError::UnexpectedTable {
            at: id_at,
            expected: first,
            got: first.wrapping_add(1)
        })
    );
    image[id_at] = first;
    image[id_at + 1] ^= 0x01;
    assert!(matches!(
        decode(&image),
        Err(WireImageError::Table(TableImageError { table, .. })) if table == first
    ));
    Ok(())
}

#[test]
fn bytes_after_the_last_table_are_refused() -> TestResult {
    let mut image = image(&tables())?;
    image.extend_from_slice(b"xy");
    assert_eq!(
        decode(&image),
        Err(WireImageError::TrailingBytes { extra: 2 })
    );
    Ok(())
}
