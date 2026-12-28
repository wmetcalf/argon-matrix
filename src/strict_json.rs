//! Reject repeated JSON keys before projecting a policy or scoring context into a map.
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_any(Builder)
    }
}
struct Builder;
impl<'de> Visitor<'de> for Builder {
    type Value = Unique;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON without duplicate keys")
    }
    fn visit_unit<E>(self) -> Result<Unique, E> {
        Ok(Unique(Value::Null))
    }
    fn visit_bool<E>(self, x: bool) -> Result<Unique, E> {
        Ok(Unique(x.into()))
    }
    fn visit_i64<E>(self, x: i64) -> Result<Unique, E> {
        Ok(Unique(x.into()))
    }
    fn visit_u64<E>(self, x: u64) -> Result<Unique, E> {
        Ok(Unique(x.into()))
    }
    fn visit_f64<E>(self, x: f64) -> Result<Unique, E> {
        Ok(Unique(x.into()))
    }
    fn visit_str<E>(self, x: &str) -> Result<Unique, E> {
        Ok(Unique(x.into()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
        let mut a = vec![];
        while let Some(Unique(v)) = seq.next_element()? {
            a.push(v)
        }
        Ok(Unique(Value::Array(a)))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            out.insert(key, map.next_value::<Unique>()?.0);
        }
        Ok(Unique(Value::Object(out)))
    }
}

pub(crate) fn parse(json: &str) -> serde_json::Result<Value> {
    serde_json::from_str::<Unique>(json).map(|v| v.0)
}
