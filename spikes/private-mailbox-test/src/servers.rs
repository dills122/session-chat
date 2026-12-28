//! The addresses of our own test servers, which `servers/up.sh` writes.

use crate::{TestError, path::Address, smp::SmpServer};
use base64ct::{Base64Url, Encoding};
use nostr::types::RelayUrl;

/// The address that our relay believes it has: `relay_url` in `servers/relay.toml`.
/// Nobody connects to it.
const RELAY_LOGIN: &str = "ws://relay.example/";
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
    smp(loopback("smp_loopback")?)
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

/// Our Nostr relay on this computer.
pub fn relay_loopback() -> Result<Address, TestError> {
    loopback("relay_loopback")
}

/// The same relay through Tor.
pub fn relay_onion() -> Result<Address, TestError> {
    Ok(Address {
        host: read("relay_onion")?,
        port: 80,
    })
}

/// What the owner of a mailbox on our relay names in a login. A visitor has no use for
/// it, so it is never in a card.
pub fn relay_login() -> Result<RelayUrl, TestError> {
    RelayUrl::parse(RELAY_LOGIN)
        .map_err(|_| TestError::Protocol("our relay has a wrong login address"))
}

/// An address on this computer, by its name in the file.
fn loopback(name: &str) -> Result<Address, TestError> {
    let wrong = TestError::Protocol("servers.json has a wrong loopback address");
    let value = read(name)?;
    let (host, port) = value.rsplit_once(':').ok_or(wrong.clone())?;
    Ok(Address {
        host: host.to_owned(),
        port: port.parse().map_err(|_| wrong)?,
    })
}
