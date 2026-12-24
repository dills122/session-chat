#![forbid(unsafe_code)]

//! Bounded Iroh link and connected FastV1 envelope-delivery adapter.
//!
//! This crate carries already-canonical Session Chat frames between two
//! authenticated Iroh endpoints. The connected adapter implements bounded
//! delivery operations against an explicitly online, volatile mailbox peer.
//! It is not an offline mailbox and does not provide durable provider state.
//!
//! The endpoint/stream patterns follow Iroh 1.3.0's official examples:
//! <https://docs.rs/iroh/1.3.0/iroh/#examples>.

use std::{str::FromStr, time::Duration};

use iroh::{
    Endpoint, EndpointAddr, PublicKey,
    endpoint::{Connection, ReadExactError, RecvStream, SendStream, presets},
};
use thiserror::Error;
use tokio::time::{Instant, timeout_at};

mod adapter;

pub use adapter::{
    FastAcknowledgementCapability, FastDepositEndpoint, FastMailboxAuthorities, FastMailboxPolicy,
    FastOperatorPathModeV1, FastReceiveCapability, IrohFastDelivery, IrohFastMailboxService,
    MAX_FAST_BATCH_CANONICAL_BYTES, MAX_FAST_ENVELOPES_PER_MAILBOX, MAX_FAST_LIVE_MAILBOXES,
    MAX_FAST_MAILBOX_LIFETIME_SECONDS, MAX_FAST_OPERATOR_HANDOFF_BYTES,
    MAX_FAST_REQUESTS_PER_CONNECTION, MAX_FAST_RETAINED_BYTES_PER_MAILBOX,
};

/// ALPN dedicated to the first version of Session Chat's Fast online link.
pub const SESSION_CHAT_FAST_ALPN_V1: &[u8] = b"session-chat/fast-link/1";

/// Largest caller-owned duration accepted by one Fast link operation.
pub const MAX_FAST_OPERATION_DURATION: Duration = Duration::from_secs(5 * 60);

/// Largest frame the experimental Fast link will accept from any caller.
pub const MAX_FAST_FRAME_BYTES: usize = 256 * 1024;

const FRAME_LENGTH_BYTES: usize = 4;

/// Coarse, payload-free failure from the experimental Fast link.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum IrohFastError {
    /// A caller supplied a zero, excessive, or otherwise invalid bound.
    #[error("invalid Fast link bound")]
    InvalidBound,
    /// The local Iroh endpoint could not be created.
    #[error("Fast link endpoint unavailable")]
    EndpointUnavailable,
    /// Connection setup, acceptance, or shutdown failed.
    #[error("Fast link connection unavailable")]
    ConnectionUnavailable,
    /// The authenticated remote endpoint did not match the required peer.
    #[error("Fast link peer rejected")]
    PeerRejected,
    /// A frame was empty, malformed, truncated, or exceeded its bound.
    #[error("Fast link frame rejected")]
    FrameRejected,
    /// A bounded endpoint, connection, frame, or shutdown operation timed out.
    #[error("Fast link operation deadline exceeded")]
    DeadlineExceeded,
}

/// Public Iroh endpoint identifier used for authenticated Fast connections.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct FastEndpointId(PublicKey);

impl FastEndpointId {
    /// Decode the binary endpoint key in an operator handoff.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, IrohFastError> {
        PublicKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| IrohFastError::PeerRejected)
    }

    /// Public endpoint key for an operator handoff.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Parses the public endpoint identifier printed by a Fast host.
    pub fn parse(value: &str) -> Result<Self, IrohFastError> {
        if value.is_empty() || value.len() > 128 || !value.is_ascii() {
            return Err(IrohFastError::PeerRejected);
        }
        let public_key = PublicKey::from_str(value).map_err(|_| IrohFastError::PeerRejected)?;
        if public_key.to_string() != value {
            return Err(IrohFastError::PeerRejected);
        }
        Ok(Self(public_key))
    }

    /// Returns the public text form suitable for an explicit host/join command.
    #[must_use]
    pub fn as_text(self) -> String {
        self.0.to_string()
    }
}

/// Exact in-memory addressing information for direct-only tests.
#[derive(Clone)]
pub struct FastEndpointAddress(EndpointAddr);

impl FastEndpointAddress {
    /// Peer identity for checking a loopback handoff before connecting.
    #[must_use]
    pub fn id(&self) -> FastEndpointId {
        FastEndpointId(self.0.id)
    }
}

/// Coarse selected Iroh path class with no address or endpoint material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FastPathClass {
    /// Iroh has not selected an open path at the observation point.
    Undetermined,
    /// The selected path is a direct IP path.
    Direct,
    /// The selected path crosses an Iroh relay.
    Relay,
    /// The selected path uses a custom Iroh transport.
    Custom,
}

impl FastPathClass {
    /// Returns the stable evidence label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Undetermined => "undetermined",
            Self::Direct => "direct",
            Self::Relay => "relay",
            Self::Custom => "custom",
        }
    }
}

/// Address-free snapshot of the selected and available Iroh connection paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FastPathSnapshot {
    selected: FastPathClass,
    direct_available: bool,
    relay_available: bool,
    custom_available: bool,
}

impl FastPathSnapshot {
    /// Returns the selected path class at this observation point.
    #[must_use]
    pub const fn selected(self) -> FastPathClass {
        self.selected
    }

    /// Reports whether an open direct path was available.
    #[must_use]
    pub const fn direct_available(self) -> bool {
        self.direct_available
    }

    /// Reports whether an open relay path was available.
    #[must_use]
    pub const fn relay_available(self) -> bool {
        self.relay_available
    }

    /// Reports whether an open custom-transport path was available.
    #[must_use]
    pub const fn custom_available(self) -> bool {
        self.custom_available
    }
}

/// Bound Iroh endpoint before one connection is accepted or initiated.
pub struct IrohFastEndpoint {
    endpoint: Endpoint,
}

impl IrohFastEndpoint {
    /// Binds an explicit public Fast endpoint using Iroh's documented N0 preset.
    ///
    /// This may use address lookup, DNS, relays, NAT discovery, direct paths,
    /// and port mapping. Callers must disclose that observer set.
    pub async fn bind_public() -> Result<Self, IrohFastError> {
        let endpoint = Endpoint::builder(presets::N0)
            .alpns(vec![SESSION_CHAT_FAST_ALPN_V1.to_vec()])
            .bind()
            .await
            .map_err(|_| IrohFastError::EndpointUnavailable)?;
        Ok(Self { endpoint })
    }

    /// Binds an explicit public Fast endpoint with only N0 relay transport.
    ///
    /// Address lookup and DNS remain enabled, while direct IP sockets, NAT
    /// discovery, hole punching, and port mapping cannot carry application data.
    pub async fn bind_public_relay_only() -> Result<Self, IrohFastError> {
        let endpoint = Endpoint::builder(presets::N0)
            .clear_ip_transports()
            .alpns(vec![SESSION_CHAT_FAST_ALPN_V1.to_vec()])
            .bind()
            .await
            .map_err(|_| IrohFastError::EndpointUnavailable)?;
        Ok(Self { endpoint })
    }

    /// Binds a relay-free, lookup-free loopback endpoint for retained tests.
    pub async fn bind_loopback() -> Result<Self, IrohFastError> {
        let endpoint = iroh::endpoint::Builder::new(presets::Minimal)
            .bind_addr("127.0.0.1:0")
            .map_err(|_| IrohFastError::EndpointUnavailable)?
            .alpns(vec![SESSION_CHAT_FAST_ALPN_V1.to_vec()])
            .bind()
            .await
            .map_err(|_| IrohFastError::EndpointUnavailable)?;
        Ok(Self { endpoint })
    }

    /// Returns this endpoint's authenticated public identifier.
    #[must_use]
    pub fn id(&self) -> FastEndpointId {
        FastEndpointId(self.endpoint.id())
    }

    /// Captures exact current direct/relay addressing for an in-memory handoff.
    #[must_use]
    pub fn address(&self) -> FastEndpointAddress {
        FastEndpointAddress(self.endpoint.addr())
    }

    /// Waits for the public preset to establish an online path within a bound.
    pub async fn wait_online(&self, deadline: Duration) -> Result<(), IrohFastError> {
        let deadline = checked_deadline(deadline)?;
        timeout_at(deadline, self.endpoint.online())
            .await
            .map_err(|_| IrohFastError::DeadlineExceeded)?;
        Ok(())
    }

    /// Closes an unconnected endpoint within the supplied deadline.
    pub async fn close(self, deadline: Duration) -> Result<(), IrohFastError> {
        let deadline = checked_deadline(deadline)?;
        timeout_at(deadline, self.endpoint.close())
            .await
            .map_err(|_| IrohFastError::DeadlineExceeded)
    }

    /// Accepts one connection and optionally requires one authenticated peer ID.
    pub async fn accept(
        &self,
        expected_peer: Option<FastEndpointId>,
        deadline: Duration,
        maximum_frame_bytes: usize,
    ) -> Result<IrohFastLink, IrohFastError> {
        self.accept_candidate(expected_peer, deadline, deadline, maximum_frame_bytes)
            .await
    }

    /// Waits for a candidate under an overall bound, then separately bounds
    /// that peer's handshake and stream opening without consuming the listener.
    pub async fn accept_candidate(
        &self,
        expected_peer: Option<FastEndpointId>,
        wait_duration: Duration,
        peer_duration: Duration,
        maximum_frame_bytes: usize,
    ) -> Result<IrohFastLink, IrohFastError> {
        let deadline = validate_link_bounds(wait_duration, maximum_frame_bytes)?;
        checked_deadline(peer_duration)?;
        let incoming = timeout_at(deadline, self.endpoint.accept())
            .await
            .map_err(|_| IrohFastError::DeadlineExceeded)?
            .ok_or(IrohFastError::ConnectionUnavailable)?;
        let deadline = deadline.min(checked_deadline(peer_duration)?);
        let connection = timeout_at(deadline, incoming)
            .await
            .map_err(|_| IrohFastError::DeadlineExceeded)?
            .map_err(|_| IrohFastError::ConnectionUnavailable)?;
        if expected_peer.is_some_and(|expected| connection.remote_id() != expected.0) {
            connection.close(1_u8.into(), b"peer rejected");
            return Err(IrohFastError::PeerRejected);
        }
        let streams = timeout_at(deadline, connection.accept_bi())
            .await
            .map_err(|_| IrohFastError::DeadlineExceeded)
            .and_then(|result| result.map_err(|_| IrohFastError::ConnectionUnavailable));
        let (send, receive) = match streams {
            Ok(streams) => streams,
            Err(error) => {
                connection.close(1_u8.into(), b"candidate rejected");
                return Err(error);
            }
        };
        Ok(IrohFastLink::new(
            self.endpoint.clone(),
            connection,
            send,
            receive,
            maximum_frame_bytes,
        ))
    }

    /// Connects to a public endpoint ID using the configured address lookup.
    pub async fn connect_public(
        self,
        remote: FastEndpointId,
        deadline: Duration,
        maximum_frame_bytes: usize,
    ) -> Result<IrohFastLink, IrohFastError> {
        self.connect_address(
            FastEndpointAddress(EndpointAddr::new(remote.0)),
            deadline,
            maximum_frame_bytes,
        )
        .await
    }

    /// Connects to exact addressing information supplied in memory.
    pub async fn connect_address(
        self,
        remote: FastEndpointAddress,
        deadline: Duration,
        maximum_frame_bytes: usize,
    ) -> Result<IrohFastLink, IrohFastError> {
        let deadline = validate_link_bounds(deadline, maximum_frame_bytes)?;
        let connection = timeout_at(
            deadline,
            self.endpoint
                .connect(remote.0.clone(), SESSION_CHAT_FAST_ALPN_V1),
        )
        .await
        .map_err(|_| IrohFastError::DeadlineExceeded)?
        .map_err(|_| IrohFastError::ConnectionUnavailable)?;
        if connection.remote_id() != remote.0.id {
            connection.close(1_u8.into(), b"peer rejected");
            return Err(IrohFastError::PeerRejected);
        }
        let (send, receive) = timeout_at(deadline, connection.open_bi())
            .await
            .map_err(|_| IrohFastError::DeadlineExceeded)?
            .map_err(|_| IrohFastError::ConnectionUnavailable)?;
        Ok(IrohFastLink::new(
            self.endpoint,
            connection,
            send,
            receive,
            maximum_frame_bytes,
        ))
    }
}

/// One authenticated ordered online link with bounded application framing.
pub struct IrohFastLink {
    endpoint: Endpoint,
    connection: Connection,
    send: SendStream,
    receive: RecvStream,
    first_byte: Option<u8>,
    maximum_frame_bytes: usize,
    usable: bool,
}

impl IrohFastLink {
    fn new(
        endpoint: Endpoint,
        connection: Connection,
        send: SendStream,
        receive: RecvStream,
        maximum_frame_bytes: usize,
    ) -> Self {
        Self {
            endpoint,
            connection,
            send,
            receive,
            first_byte: None,
            maximum_frame_bytes,
            usable: true,
        }
    }

    /// Returns the authenticated remote endpoint ID.
    #[must_use]
    pub fn remote_id(&self) -> FastEndpointId {
        FastEndpointId(self.connection.remote_id())
    }

    /// Returns an address-free snapshot of open and selected Iroh paths.
    #[must_use]
    pub fn path_snapshot(&self) -> FastPathSnapshot {
        let paths = self.connection.paths();
        let mut snapshot = FastPathSnapshot {
            selected: FastPathClass::Undetermined,
            direct_available: false,
            relay_available: false,
            custom_available: false,
        };
        for path in paths.iter() {
            let class = if path.is_ip() {
                snapshot.direct_available = true;
                FastPathClass::Direct
            } else if path.is_relay() {
                snapshot.relay_available = true;
                FastPathClass::Relay
            } else {
                snapshot.custom_available = true;
                FastPathClass::Custom
            };
            if path.is_selected() {
                snapshot.selected = class;
            }
        }
        snapshot
    }

    /// Returns the immutable link-wide frame ceiling.
    #[must_use]
    pub const fn maximum_frame_bytes(&self) -> usize {
        self.maximum_frame_bytes
    }

    /// Writes one nonempty bounded frame within the supplied deadline.
    pub async fn send_frame(
        &mut self,
        bytes: &[u8],
        deadline: Duration,
    ) -> Result<(), IrohFastError> {
        self.require_usable()?;
        let deadline = checked_deadline(deadline)?;
        if bytes.is_empty() || bytes.len() > self.maximum_frame_bytes {
            return Err(IrohFastError::FrameRejected);
        }
        let length = u32::try_from(bytes.len()).map_err(|_| IrohFastError::FrameRejected)?;
        self.usable = false;
        let result = timeout_at(deadline, async {
            self.send
                .write_all(&length.to_be_bytes())
                .await
                .map_err(|_| IrohFastError::ConnectionUnavailable)?;
            self.send
                .write_all(bytes)
                .await
                .map_err(|_| IrohFastError::ConnectionUnavailable)
        })
        .await
        .map_err(|_| IrohFastError::DeadlineExceeded)?;
        if result.is_ok() {
            self.usable = true;
        }
        result
    }

    /// Waits for input without starting a non-cancellable frame read. Safe to
    /// race against local input. Once ready, call receive_frame to consume it.
    pub async fn wait_for_frame(&mut self, deadline: Duration) -> Result<(), IrohFastError> {
        self.require_usable()?;
        let deadline = checked_deadline(deadline)?;
        if self.first_byte.is_none() {
            let mut byte = [0];
            // RecvStream::read is cancellation safe, unlike read_exact.
            match timeout_at(deadline, self.receive.read(&mut byte)).await {
                Ok(Ok(Some(1))) => self.first_byte = Some(byte[0]),
                result => {
                    self.poison();
                    return Err(if result.is_err() {
                        IrohFastError::DeadlineExceeded
                    } else {
                        IrohFastError::ConnectionUnavailable
                    });
                }
            }
        }
        Ok(())
    }

    /// Reads one length-prefixed frame and rejects its length before allocation.
    pub async fn receive_frame(&mut self, deadline: Duration) -> Result<Vec<u8>, IrohFastError> {
        self.receive_frame_bounded(deadline, self.maximum_frame_bytes)
            .await
    }

    /// Reads one frame under a caller-supplied per-operation payload ceiling.
    ///
    /// The smaller ceiling is applied to the untrusted length prefix before
    /// allocation and can never widen the link-wide bound.
    pub async fn receive_frame_bounded(
        &mut self,
        deadline: Duration,
        maximum_bytes: usize,
    ) -> Result<Vec<u8>, IrohFastError> {
        self.require_usable()?;
        let deadline = checked_deadline(deadline)?;
        if maximum_bytes == 0 || maximum_bytes > self.maximum_frame_bytes {
            return Err(IrohFastError::InvalidBound);
        }
        self.usable = false;
        let result = timeout_at(deadline, async {
            let mut length = [0_u8; FRAME_LENGTH_BYTES];
            let offset = if let Some(byte) = self.first_byte.take() {
                length[0] = byte;
                1
            } else {
                0
            };
            self.receive
                .read_exact(&mut length[offset..])
                .await
                .map_err(|error| match error {
                    ReadExactError::FinishedEarly(0) if offset == 0 => {
                        IrohFastError::ConnectionUnavailable
                    }
                    ReadExactError::ReadError(_) => IrohFastError::ConnectionUnavailable,
                    ReadExactError::FinishedEarly(_) => IrohFastError::FrameRejected,
                })?;
            let length = usize::try_from(u32::from_be_bytes(length))
                .map_err(|_| IrohFastError::FrameRejected)?;
            if length == 0 || length > maximum_bytes {
                return Err(IrohFastError::FrameRejected);
            }
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(length)
                .map_err(|_| IrohFastError::FrameRejected)?;
            bytes.resize(length, 0);
            self.receive
                .read_exact(&mut bytes)
                .await
                .map_err(|_| IrohFastError::FrameRejected)?;
            Ok(bytes)
        })
        .await
        .map_err(|_| IrohFastError::DeadlineExceeded)?;
        if result.is_ok() {
            self.usable = true;
        }
        result
    }

    /// Confirms outbound receipt and clean inbound finish before bounded shutdown.
    pub async fn close(mut self, deadline: Duration) -> Result<(), IrohFastError> {
        let deadline = checked_deadline(deadline)?;
        if !self.usable || self.first_byte.is_some() {
            self.connection.close(1_u8.into(), b"link unusable");
            let _ = timeout_at(deadline, self.endpoint.close()).await;
            return Err(IrohFastError::ConnectionUnavailable);
        }
        self.send
            .finish()
            .map_err(|_| IrohFastError::ConnectionUnavailable)?;
        let peer_stop = timeout_at(deadline, self.send.stopped())
            .await
            .map_err(|_| IrohFastError::DeadlineExceeded)?
            .map_err(|_| IrohFastError::ConnectionUnavailable)?;
        if peer_stop.is_some() {
            return Err(IrohFastError::ConnectionUnavailable);
        }
        let trailing = timeout_at(deadline, self.receive.read_to_end(0))
            .await
            .map_err(|_| IrohFastError::DeadlineExceeded)?
            .map_err(|_| IrohFastError::ConnectionUnavailable)?;
        if !trailing.is_empty() {
            return Err(IrohFastError::FrameRejected);
        }
        self.connection.close(0_u8.into(), b"complete");
        timeout_at(deadline, self.endpoint.close())
            .await
            .map_err(|_| IrohFastError::DeadlineExceeded)?;
        Ok(())
    }

    /// Aborts the connection without claiming delivery or graceful receipt.
    pub async fn abort(mut self, deadline: Duration) -> Result<(), IrohFastError> {
        let deadline = checked_deadline(deadline)?;
        self.usable = false;
        self.connection.close(1_u8.into(), b"aborted");
        timeout_at(deadline, self.endpoint.close())
            .await
            .map_err(|_| IrohFastError::DeadlineExceeded)
    }

    /// Rejects only this connection, leaving the listening endpoint available.
    pub fn reject(mut self) {
        self.poison();
    }

    fn require_usable(&self) -> Result<(), IrohFastError> {
        if self.usable {
            Ok(())
        } else {
            Err(IrohFastError::ConnectionUnavailable)
        }
    }

    fn poison(&mut self) {
        self.usable = false;
        self.connection.close(1_u8.into(), b"protocol rejected");
    }
}

fn validate_link_bounds(
    deadline: Duration,
    maximum_frame_bytes: usize,
) -> Result<Instant, IrohFastError> {
    let deadline = checked_deadline(deadline)?;
    if maximum_frame_bytes == 0 || maximum_frame_bytes > MAX_FAST_FRAME_BYTES {
        return Err(IrohFastError::InvalidBound);
    }
    Ok(deadline)
}

fn checked_deadline(duration: Duration) -> Result<Instant, IrohFastError> {
    if duration.is_zero() || duration > MAX_FAST_OPERATION_DURATION {
        return Err(IrohFastError::InvalidBound);
    }
    Instant::now()
        .checked_add(duration)
        .ok_or(IrohFastError::InvalidBound)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_DEADLINE: Duration = Duration::from_secs(5);

    async fn connecting_links(
        maximum_frame_bytes: usize,
    ) -> (tokio::task::JoinHandle<IrohFastLink>, IrohFastLink) {
        let host = IrohFastEndpoint::bind_loopback().await.expect("bind host");
        let host_address = host.address();
        let join = IrohFastEndpoint::bind_loopback().await.expect("bind join");
        let host_task = tokio::spawn(async move {
            host.accept(None, TEST_DEADLINE, maximum_frame_bytes)
                .await
                .expect("accept joiner")
        });
        let join_link = join
            .connect_address(host_address, TEST_DEADLINE, maximum_frame_bytes)
            .await
            .expect("connect joiner");
        (host_task, join_link)
    }

    #[tokio::test]
    async fn readiness_can_be_cancelled_before_a_frame_and_preserves_the_prefix() {
        let (host, mut join) = connecting_links(16).await;
        join.send_frame(b"start", TEST_DEADLINE).await.unwrap();
        let mut host = host.await.unwrap();
        assert_eq!(host.receive_frame(TEST_DEADLINE).await.unwrap(), b"start");
        tokio::select! {
            biased;
            _ = host.wait_for_frame(TEST_DEADLINE) => panic!("unexpected frame"),
            () = std::future::ready(()) => {}
        }
        host.send_frame(b"hello", TEST_DEADLINE).await.unwrap();
        join.wait_for_frame(TEST_DEADLINE).await.unwrap();
        join.wait_for_frame(TEST_DEADLINE).await.unwrap();
        assert_eq!(join.receive_frame(TEST_DEADLINE).await.unwrap(), b"hello");
        join.send_frame(b"bye", TEST_DEADLINE).await.unwrap();
        host.wait_for_frame(TEST_DEADLINE).await.unwrap();
        assert!(host.close(TEST_DEADLINE).await.is_err());
        assert!(join.wait_for_frame(TEST_DEADLINE).await.is_err());
        assert!(join.send_frame(b"late", TEST_DEADLINE).await.is_err());
    }

    #[tokio::test]
    async fn peer_reset_is_not_reported_as_graceful_receipt() {
        let (host_task, mut join_link) = connecting_links(16).await;
        join_link
            .send
            .write_all(b"trigger")
            .await
            .expect("trigger lazy stream acceptance");
        let mut host_link = host_task.await.expect("host task");
        host_link
            .receive
            .stop(7_u8.into())
            .expect("stop peer receive stream");

        // QUIC reset delivery races the caller-owned shutdown deadline across
        // schedulers; either coarse error is fail-closed and must never be Ok.
        assert!(matches!(
            join_link.close(TEST_DEADLINE).await,
            Err(IrohFastError::ConnectionUnavailable | IrohFastError::DeadlineExceeded)
        ));
    }

    #[tokio::test]
    async fn remote_oversized_length_is_rejected_before_payload_allocation() {
        let (host_task, mut join_link) = connecting_links(4).await;
        join_link
            .send
            .write_all(&5_u32.to_be_bytes())
            .await
            .expect("write hostile length");
        let mut host_link = host_task.await.expect("host task");

        assert_eq!(
            host_link.receive_frame(TEST_DEADLINE).await,
            Err(IrohFastError::FrameRejected)
        );
        assert_eq!(
            host_link.receive_frame(TEST_DEADLINE).await,
            Err(IrohFastError::ConnectionUnavailable)
        );
    }

    #[test]
    fn configured_frame_bound_has_a_crate_wide_ceiling() {
        assert!(matches!(
            validate_link_bounds(TEST_DEADLINE, 0),
            Err(IrohFastError::InvalidBound)
        ));
        assert!(validate_link_bounds(TEST_DEADLINE, MAX_FAST_FRAME_BYTES).is_ok());
        assert!(matches!(
            validate_link_bounds(TEST_DEADLINE, MAX_FAST_FRAME_BYTES + 1),
            Err(IrohFastError::InvalidBound)
        ));
    }

    #[tokio::test]
    async fn partial_length_prefix_poisons_the_link_after_timeout() {
        let (host_task, mut join_link) = connecting_links(16).await;
        join_link
            .send
            .write_all(&4_u32.to_be_bytes()[..2])
            .await
            .expect("write partial length");
        let mut host_link = host_task.await.expect("host task");

        assert_eq!(
            host_link.receive_frame(Duration::from_millis(20)).await,
            Err(IrohFastError::DeadlineExceeded)
        );
        assert_eq!(
            host_link.receive_frame(TEST_DEADLINE).await,
            Err(IrohFastError::ConnectionUnavailable)
        );
        assert_eq!(
            host_link.close(TEST_DEADLINE).await,
            Err(IrohFastError::ConnectionUnavailable)
        );
    }

    #[tokio::test]
    async fn partial_payload_poisons_the_link_after_timeout() {
        let (host_task, mut join_link) = connecting_links(16).await;
        join_link
            .send
            .write_all(&4_u32.to_be_bytes())
            .await
            .expect("write length");
        join_link
            .send
            .write_all(&[1, 2])
            .await
            .expect("write partial payload");
        let mut host_link = host_task.await.expect("host task");

        assert_eq!(
            host_link.receive_frame(Duration::from_millis(20)).await,
            Err(IrohFastError::DeadlineExceeded)
        );
        assert_eq!(
            host_link.receive_frame(TEST_DEADLINE).await,
            Err(IrohFastError::ConnectionUnavailable)
        );
        assert_eq!(
            host_link.close(TEST_DEADLINE).await,
            Err(IrohFastError::ConnectionUnavailable)
        );
    }
}
