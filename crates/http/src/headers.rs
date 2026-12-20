//! An ordered list of header fields, compared case-insensitively by name.

use std::io;

#[derive(Debug, Clone, Default)]
pub struct Headers {
    fields: Vec<(String, String)>,
}

impl Headers {
    pub fn new() -> Headers {
        Headers { fields: Vec::new() }
    }

    /// Adds a field, keeping any others of the same name.
    pub fn append(&mut self, name: &str, value: &str) {
        self.fields.push((name.to_string(), value.to_string()));
    }

    /// Replaces every field of this name with one.
    pub fn set(&mut self, name: &str, value: &str) {
        self.remove(name);
        self.append(name, value);
    }

    pub fn remove(&mut self, name: &str) {
        self.fields.retain(|(n, _)| !same_name(n, name));
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        for (n, v) in &self.fields {
            if same_name(n, name) {
                return Some(v.as_str());
            }
        }
        None
    }

    pub fn get_all(&self, name: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for (n, v) in &self.fields {
            if same_name(n, name) {
                out.push(v.as_str());
            }
        }
        out
    }

    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, (String, String)> {
        self.fields.iter()
    }

    pub fn len(&self) -> usize {
        self.fields.len()
    }

    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

/// Case-insensitive name comparison, by `wire::response::same_name`.
fn same_name(a: &str, b: &str) -> bool {
    wire::response::same_name(a.as_bytes(), b.as_bytes())
}

/// A token, as RFC 9110 defines a field name.
pub fn is_token(text: &str) -> bool {
    wire::is_token(text.as_bytes())
}

/// Validate the field name and the bytes following the colon, including OWS.
pub fn check_field(name: &str, value: &str) -> io::Result<()> {
    if !is_token(name) {
        return Err(invalid(format!("bad header name {name:?}")));
    }
    if !wire::is_field_value(value.as_bytes()) {
        return Err(invalid(format!("bad value for header {name}")));
    }
    Ok(())
}

pub(crate) fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub(crate) fn bad_data(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
