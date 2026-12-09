//! Reading the core's JSON responses in views without panics: missing fields read as empty.

use serde_json::Value;

pub trait Read {
    fn s(&self, key: &str) -> String;
    fn n(&self, key: &str) -> i64;
    fn b(&self, key: &str) -> bool;
    fn list(&self, key: &str) -> &[Value];
    fn opt(&self, key: &str) -> Option<String>;
}

static EMPTY: Vec<Value> = Vec::new();

impl Read for Value {
    fn s(&self, key: &str) -> String {
        match self.get(key) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) | None => String::new(),
            Some(v) => v.to_string(),
        }
    }
    fn n(&self, key: &str) -> i64 {
        self.get(key).and_then(Value::as_i64).unwrap_or(0)
    }
    fn b(&self, key: &str) -> bool {
        self.get(key).and_then(Value::as_bool).unwrap_or(false)
    }
    fn list(&self, key: &str) -> &[Value] {
        self.get(key)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&EMPTY)
    }
    fn opt(&self, key: &str) -> Option<String> {
        let s = self.s(key);
        (!s.is_empty()).then_some(s)
    }
}

/// The items of a response that is a list itself.
pub fn items(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&EMPTY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenient() {
        let v = serde_json::json!({"a": "x", "n": 3, "t": true, "l": [1], "z": null, "o": 1.5});
        assert_eq!(v.s("a"), "x");
        assert_eq!(v.s("z"), "");
        assert_eq!(v.s("o"), "1.5");
        assert_eq!(v.n("n"), 3);
        assert!(v.b("t") && !v.b("missing"));
        assert_eq!(v.list("l").len(), 1);
        assert!(v.list("a").is_empty());
        assert_eq!(v.opt("missing"), None);
        assert!(items(&v).is_empty());
    }
}
