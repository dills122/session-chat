//! The addresses of our own test servers, which `servers/up.sh` writes.

use crate::{TestError, path::Address, smp::SmpServer};
use base64ct::{Base64Url, Encoding};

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

/// Our SimpleX server on this computer.
pub fn smp_loopback() -> Result<SmpServer, TestError> {
    let wrong = TestError::Protocol("servers.json has a wrong SimpleX address");
    let (host, port) = read("smp_loopback")?
        .rsplit_once(':')
        .map(|(host, port)| (host.to_owned(), port.parse()))
        .ok_or(wrong.clone())?;
    let port = port.map_err(|_| wrong)?;
    smp(Address { host, port })
}

/// The same server through Tor.
pub fn smp_onion() -> Result<SmpServer, TestError> {
    smp(Address {
        host: read("smp_onion")?,
        port: 5223,
    })
}

fn smp(address: Address) -> Result<SmpServer, TestError> {
    let identity = Base64Url::decode_vec(&read("smp_identity")?)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(TestError::Protocol("servers.json has a wrong identity"))?;
    Ok(SmpServer { address, identity })
}
