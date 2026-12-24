//! The shell's JSON bodies (`put`) and params (`exec`), parsed once. Lifted from entity-browser-rust's
//! shell model, the one copy there was.

use entity_entity::Entity;

/// A JSON text as an entity's `data`: **canonical ECF**, never `ciborium`'s writer order, since
/// these bytes are hashed.
pub fn to_ecf(text: &str) -> Result<Vec<u8>, String> {
    let json: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    Ok(entity_ecf::to_ecf(&to_cbor(&json)))
}

/// A JSON text as `exec`'s `system/params` entity.
pub fn params(text: &str) -> Result<Entity, String> {
    Entity::new("system/params", to_ecf(text)?).map_err(|e| e.to_string())
}

/// What `exec` sends when it is given no params: `system/empty`, a null.
pub fn empty_params() -> Entity {
    Entity::new("system/empty", entity_ecf::to_ecf(&entity_ecf::Value::Null))
        .expect("system/empty null is well-formed")
}

fn to_cbor(v: &serde_json::Value) -> ciborium::Value {
    use serde_json::Value as J;
    match v {
        J::Null => ciborium::Value::Null,
        J::Bool(b) => ciborium::Value::Bool(*b),
        J::Number(n) => {
            if let Some(i) = n.as_i64() {
                ciborium::Value::Integer(i.into())
            } else if let Some(u) = n.as_u64() {
                ciborium::Value::Integer(u.into())
            } else if let Some(f) = n.as_f64() {
                ciborium::Value::Float(f)
            } else {
                ciborium::Value::Null
            }
        }
        J::String(s) => ciborium::Value::Text(s.clone()),
        J::Array(a) => ciborium::Value::Array(a.iter().map(to_cbor).collect()),
        J::Object(o) => ciborium::Value::Map(
            o.iter()
                .map(|(k, v)| (ciborium::Value::Text(k.clone()), to_cbor(v)))
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_parse_objects_and_primitives_and_refuse_what_is_not_json() {
        let e = params(r#"{"foo":42,"bar":"baz"}"#).expect("an object");
        assert_eq!(e.entity_type, "system/params");
        for ok in [
            "true",
            "123",
            "[1,2,3]",
            "null",
            "18446744073709551615",
            "1.5",
        ] {
            assert!(params(ok).is_ok(), "{ok}");
        }
        assert!(params("not-json").is_err());
    }

    #[test]
    fn a_body_is_canonical_whatever_order_its_keys_were_typed_in() {
        assert_eq!(to_ecf(r#"{"b":1,"a":2}"#), to_ecf(r#"{"a":2,"b":1}"#));
    }
}
