//! Closed suite dispatch for exploratory readers and creators.
mod generated;
pub use generated::*;

#[derive(Clone, Copy, Debug)]
pub struct Suite {
    pub family: &'static str,
    pub id: &'static str,
    pub code: Option<u16>,
    pub lifecycle: &'static str,
    pub rank: u8,
    pub operations: &'static [&'static str],
    pub header_bytes: Option<usize>,
}

#[derive(Clone, Copy)]
pub enum Selector<'a> {
    Id(&'a str),
    Code(u16),
}

pub fn admit(
    family: &str,
    selector: Selector<'_>,
    operation: &str,
    explicit_id: Option<&str>,
) -> Result<&'static Suite, &'static str> {
    if matches!(selector, Selector::Code(0x8000..=u16::MAX)) {
        return Err("disabled-by-policy");
    }
    let row = ROWS
        .iter()
        .find(|row| {
            row.family == family
                && match selector {
                    Selector::Id(id) => id == row.id,
                    Selector::Code(code) => row.code == Some(code),
                }
        })
        .ok_or("unknown")?;
    admit_operation(row, operation, explicit_id)?;
    Ok(row)
}

pub fn admit_operation(
    row: &Suite,
    operation: &str,
    explicit_id: Option<&str>,
) -> Result<(), &'static str> {
    if row.lifecycle == "reserved" {
        return Err("provider-unavailable");
    }
    if row.lifecycle == "experimental" && explicit_id != Some(row.id) {
        return Err("disabled-by-policy");
    }
    if !row.operations.contains(&operation) {
        return Err(if row.lifecycle == "retired" {
            "retired-for-operation"
        } else {
            "disabled-by-policy"
        });
    }
    Ok(())
}
