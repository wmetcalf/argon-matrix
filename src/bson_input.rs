//! Read BSON directly. In particular a BSON string can contain NUL and a
//! binary value must remain an addressable byte buffer.
use crate::{Document, Node, Value};
use bson::{RawBsonRef as B, RawDocument};

impl Document {
    /// Decode one BSON document with JSON-compatible path and array naming.
    /// Returns an error instead of silently scanning a partial document.
    pub fn from_bson(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 16 * 1024 * 1024 {
            return Err("BSON input exceeds 16 MiB".into());
        }
        let root = RawDocument::from_bytes(bytes).map_err(|e| e.to_string())?;
        let mut state = Builder {
            nodes: Vec::new(),
            budget: 64 * 1024 * 1024,
        };
        state.visit(B::Document(root), String::new(), "", 0)?;
        Ok(Self::from_nodes(state.nodes))
    }
}
struct Builder {
    nodes: Vec<Node>,
    budget: usize,
}
impl Builder {
    fn visit(&mut self, v: B<'_>, path: String, name: &str, depth: usize) -> Result<(), String> {
        if depth > 100 {
            return Err("BSON nesting exceeds 100".into());
        }
        self.budget = self
            .budget
            .checked_sub(path.len() + name.len() + 128)
            .ok_or("BSON expansion limit exceeded")?;
        let value = match v {
            B::Document(d) => {
                for entry in d {
                    let (k, x) = entry.map_err(|e| e.to_string())?;
                    let p = if path.is_empty() {
                        k.to_owned()
                    } else {
                        format!("{path}.{k}")
                    };
                    self.visit(x, p, k, depth + 1)?;
                }
                return Ok(());
            }
            B::Array(a) => {
                // RawArray's iterator hides the wire keys. Check them before
                // constructing paths so skipped or repeated indices cannot be renumbered.
                let entries = RawDocument::from_bytes(a.as_bytes()).map_err(|e| e.to_string())?;
                for (i, entry) in entries.iter().enumerate() {
                    let (index, child) = entry.map_err(|e| e.to_string())?;
                    if index != i.to_string() {
                        return Err("noncanonical BSON array index".into());
                    }
                    self.visit(child, format!("{path}[{index}]"), name, depth + 1)?;
                }
                return Ok(());
            }
            B::String(s) | B::Symbol(s) | B::JavaScriptCode(s) => Value::Str(s.into()),
            B::Binary(b) => Value::Bytes(b.bytes.to_vec()),
            B::ObjectId(i) => Value::Str(i.to_hex()),
            B::Boolean(b) => Value::Bool(b),
            B::Int32(i) => Value::Int(i.into()),
            B::Int64(i) => Value::Int(i),
            B::Double(f) => Value::Float(f),
            B::DateTime(d) => Value::Int(d.timestamp_millis()),
            B::Decimal128(d) => Value::Str(d.to_string()),
            B::Null => Value::Null,
            _ => return Err("unsupported BSON scalar".into()),
        };
        self.nodes.push(Node {
            path,
            name: name.to_owned(),
            depth,
            value,
        });
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use bson::{doc, spec::BinarySubtype, Binary};
    #[test]
    fn preserves_bytes_names_and_nul() {
        let d = doc! {"items":[{"text":"a\0b","data":Binary{subtype:BinarySubtype::Generic,bytes:vec![0,255]}}],"ids":[9_i64]};
        let doc = Document::from_bson(&bson::to_vec(&d).unwrap()).unwrap();
        assert_eq!(doc.nodes[0].path, "items[0].text");
        assert_eq!(doc.nodes[0].value, Value::Str("a\0b".into()));
        assert_eq!(doc.nodes[1].value, Value::Bytes(vec![0, 255]));
        assert_eq!(doc.nodes[2].name, "ids");
        assert_eq!(doc.nodes[2].value, Value::Int(9));
    }
    #[test]
    fn rejects_noncanonical_array_indices() {
        // Array key "9" cannot be silently reinterpreted as "0".
        let mut bytes = bson::to_vec(&doc! {"a":["evil"]}).unwrap();
        let index = bytes.windows(3).position(|w| w == b"\x020\0").unwrap() + 1;
        bytes[index] = b'9';
        assert!(Document::from_bson(&bytes).is_err());
    }

    #[test]
    fn no_partial_results() {
        assert!(Document::from_bson(&[6, 0, 0, 0, 1, 0]).is_err());
        let mut d = doc! {};
        for _ in 0..101 {
            d = doc! {"x":d};
        }
        assert!(Document::from_bson(&bson::to_vec(&d).unwrap()).is_err());
    }
}
