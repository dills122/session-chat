//! The addresses of our own test servers, which `servers/up.sh` writes.

use crate::TestError;

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/target/servers.json");

/// One value by its name in that file, such as `relay_onion`.
pub fn read(name: &str) -> Result<String, TestError> {
    let text = std::fs::read_to_string(FILE)
        .map_err(|_| TestError::Protocol("start the test servers with servers/up.sh"))?;
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|servers| Some(servers.get(name)?.as_str()?.to_owned()))
        .ok_or(TestError::Protocol("servers.json does not have that value"))
}
