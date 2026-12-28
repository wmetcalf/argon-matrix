//! Replay a HAR or a JSON array of flat HTTP records. Only rule IDs leave the process.
use argon_matrix::http_contract::{capture::*, compile_policy, LIMIT};
use std::{
    env,
    io::{self, Read, Write},
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().collect();
    if args.len() != 3 || !matches!(args[2].as_str(), "--har" | "--catalog") {
        return Err("usage: argon-http POLICY.json --har|--catalog < input.json".into());
    }
    let (req, res) = compile_policy(&std::fs::read(&args[1])?)?;
    let mut input = String::new();
    io::stdin()
        .take((4 * LIMIT + 1) as u64)
        .read_to_string(&mut input)?;
    let value = parse_capture(&input)?;
    let catalog = args[2] == "--catalog";
    let rows = if catalog {
        &value
    } else {
        &value["log"]["entries"]
    }
    .as_array()
    .ok_or("expected an array of exchanges")?;
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut incomplete = false;
    let mut remaining = LIMIT;
    for (i, row) in rows.iter().enumerate() {
        let mapped;
        let entry = if catalog {
            mapped = catalog_entry(row);
            &mapped
        } else {
            row
        };
        let rec = scan_row(&req, &res, entry, i);
        incomplete |= rec["result"].get("incomplete").is_some();
        let line = rec.to_string();
        remaining = remaining
            .checked_sub(line.len() + 1)
            .ok_or("output exceeds 8 MiB")?;
        writeln!(out, "{line}")?;
    }
    out.flush()?;
    if incomplete {
        std::process::exit(2)
    }
    Ok(())
}
