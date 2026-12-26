//! Compare SQL scans with the same rules applied to concatenated BSON on stdin.
use argon_matrix::{Document, RuleSet};
use std::io::{self, Read};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rs = RuleSet::from_json(&std::fs::read_to_string(
        std::env::args().nth(1).ok_or("expected rules path")?,
    )?)?;
    let mut stream = io::stdin().lock();
    let mut prefix = [0; 4];
    while stream.read(&mut prefix[..1])? != 0 {
        stream.read_exact(&mut prefix[1..])?;
        let len = u32::from_le_bytes(prefix) as usize;
        if !(5..=16 * 1024 * 1024).contains(&len) {
            return Err("invalid BSON length".into());
        }
        let mut data = vec![0; len];
        data[..4].copy_from_slice(&prefix);
        stream.read_exact(&mut data[4..])?;
        let doc = Document::from_bson(&data)?;
        let (hits, d) = rs.scan_with_diagnostics(&doc);
        if d.any_capped() {
            return Err("incomplete BSON scan".into());
        }
        println!("{}", serde_json::to_string(&hits)?);
    }
    Ok(())
}
