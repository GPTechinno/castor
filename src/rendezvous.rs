// SPDX-License-Identifier: MIT

//! Rendezvous for TCP hole punching between peers behind NATs.
//!
//! A peer registers opaque 32-byte slot ids with `punchreg`. Another peer asks
//! for one of them with `rendezvous`. The server then sends `punch` to both,
//! each carrying the other's address as seen on its connection, and both
//! connect to each other from the local port of that connection: a TCP
//! simultaneous open through endpoint-independent NAT mappings. The server
//! never carries their traffic and keeps no state per attempt.
//!
//! Slot ids are derived by the two peers from their own keys; the server never
//! sees a key, cannot tell which slots belong together, and cannot
//! authenticate anyone. Peers authenticate each other on the punched
//! connection. A slot unknown to a third party cannot be taken over by it.
//!
//! All four messages are BIP 324 long commands (no one-byte ids). Integers are
//! little-endian except ports. An endpoint is BIP 155's encoding: network id
//! (1 IPv4, 2 IPv6), CompactSize length, address, then a big-endian port. An
//! optional endpoint is a CompactSize count of 0 or 1 followed by it.
//!
//! | Command      | Payload                                                        |
//! | ------------ | -------------------------------------------------------------- |
//! | `punchreg`   | slots (CompactSize count, at most 16, of 32 bytes), local      |
//! | `rendezvous` | nonce u64, slot, local                                         |
//! | `punch`      | nonce u64, slot, role u8, peer endpoint, peer_local            |
//! | `punchfail`  | nonce u64, reason u8                                           |

use std::collections::HashMap;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::time::Duration;
use std::time::Instant;

use bitcoin::consensus::encode::Error;
use bitcoin::consensus::Decodable;
use bitcoin::consensus::Encodable;
use bitcoin::p2p::message::CommandString;
use bitcoin::VarInt;

/// Service bit of a node that coordinates hole punching: one of the bits
/// reserved for temporary experiments, until a BIP assigns one.
pub const NODE_RENDEZVOUS: u64 = 1 << 26;

/// Most slots one `punchreg` may register.
pub const MAX_SLOTS: usize = 16;

/// Minimum time between two registrations from one connection.
const REGISTER_INTERVAL: Duration = Duration::from_secs(30);
/// Requests a connection may send at once.
const RENDEZVOUS_BURST: u32 = 3;
/// Time for a connection to earn one more request, up to the burst.
const RENDEZVOUS_REFILL: Duration = Duration::from_secs(20);
/// Minimum time between two punches toward one registered slot.
const SLOT_PUNCH_INTERVAL: Duration = Duration::from_secs(10);
/// Connections tracked at most; above it, new ones are refused.
const MAX_CONNECTIONS: usize = 1_024;

pub const PUNCHREG: &str = "punchreg";
pub const RENDEZVOUS: &str = "rendezvous";
pub const PUNCH: &str = "punch";
pub const PUNCHFAIL: &str = "punchfail";

/// Opaque identifier a peer registers under.
pub type Slot = [u8; 32];

/// `punchreg`: register the slots this connection answers for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PunchReg {
    /// Replace the connection's earlier slots; empty unregisters.
    pub slots: Vec<Slot>,
    /// The registrant's own address and port of this connection.
    pub local: Option<SocketAddr>,
}

/// `rendezvous`: ask to be connected to the registrant of a slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Rendezvous {
    pub nonce: u64,
    pub slot: Slot,
    /// The requester's own address and port of this connection.
    pub local: Option<SocketAddr>,
}

/// Which side of the punched connection starts the BIP 324 handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PunchRole {
    /// The requester, which chose the registrant.
    Initiator = 0,
    /// The registrant.
    Responder = 1,
}

/// `punch`: connect now to `peer` from the local port of this connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Punch {
    pub nonce: u64,
    pub slot: Slot,
    pub role: PunchRole,
    /// The other side, as the server sees it.
    pub peer: SocketAddr,
    /// The other side's own address, sent only when both sides share their
    /// public address (behind the same NAT).
    pub peer_local: Option<SocketAddr>,
}

/// Why a `rendezvous` got no `punch`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FailReason {
    UnknownSlot = 1,
    RateLimited = 2,
    OwnSlot = 3,
}

/// `punchfail`: the answer to a `rendezvous` that cannot be served.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PunchFail {
    pub nonce: u64,
    pub reason: FailReason,
}

/// Prefixes `body` with the BIP 324 long-command header of `command`.
fn long_command(command: &'static str, body: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut buffer = vec![0];
    CommandString::try_from_static(command)
        .expect("rendezvous commands are valid")
        .consensus_encode(&mut buffer)
        .expect("writing to a vector cannot fail");
    body(&mut buffer);
    buffer
}

fn put<T: Encodable + ?Sized>(buffer: &mut Vec<u8>, value: &T) {
    value
        .consensus_encode(buffer)
        .expect("writing to a vector cannot fail");
}

fn put_endpoint(buffer: &mut Vec<u8>, endpoint: SocketAddr) {
    match normalize(endpoint.ip()) {
        IpAddr::V4(address) => {
            buffer.push(1);
            put(buffer, &VarInt(4));
            buffer.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            buffer.push(2);
            put(buffer, &VarInt(16));
            buffer.extend_from_slice(&address.octets());
        }
    }
    buffer.extend_from_slice(&endpoint.port().to_be_bytes());
}

fn put_optional_endpoint(buffer: &mut Vec<u8>, endpoint: Option<SocketAddr>) {
    match endpoint {
        Some(endpoint) => {
            put(buffer, &VarInt(1));
            put_endpoint(buffer, endpoint);
        }
        None => put(buffer, &VarInt(0)),
    }
}

fn get<T: Decodable>(reader: &mut &[u8]) -> Result<T, Error> {
    T::consensus_decode(reader)
}

fn get_endpoint(reader: &mut &[u8]) -> Result<SocketAddr, Error> {
    let network: u8 = get(reader)?;
    let length = get::<VarInt>(reader)?.0;
    let address = match (network, length) {
        (1, 4) => IpAddr::V4(Ipv4Addr::from(get::<[u8; 4]>(reader)?)),
        (2, 16) => IpAddr::V6(Ipv6Addr::from(get::<[u8; 16]>(reader)?)),
        (1 | 2, _) => return Err(Error::ParseFailed("wrong rendezvous address length")),
        _ => return Err(Error::ParseFailed("unsupported rendezvous address network")),
    };
    let port = u16::from_be_bytes(get(reader)?);
    if port == 0 {
        return Err(Error::ParseFailed("rendezvous endpoint without a port"));
    }
    Ok(SocketAddr::new(normalize(address), port))
}

fn get_optional_endpoint(reader: &mut &[u8]) -> Result<Option<SocketAddr>, Error> {
    match get::<VarInt>(reader)?.0 {
        0 => Ok(None),
        1 => get_endpoint(reader).map(Some),
        _ => Err(Error::ParseFailed("more than one rendezvous endpoint")),
    }
}

fn ensure_empty(reader: &[u8]) -> Result<(), Error> {
    if reader.is_empty() {
        Ok(())
    } else {
        Err(Error::ParseFailed(
            "trailing bytes after a rendezvous message",
        ))
    }
}

impl PunchReg {
    /// Encodes the message as a BIP 324 payload.
    pub fn encode(&self) -> Vec<u8> {
        long_command(PUNCHREG, |buffer| {
            put(buffer, &VarInt(self.slots.len() as u64));
            for slot in &self.slots {
                buffer.extend_from_slice(slot);
            }
            put_optional_endpoint(buffer, self.local);
        })
    }

    /// Decodes the payload following the command.
    pub fn decode(mut payload: &[u8]) -> Result<Self, Error> {
        let reader = &mut payload;
        let count = get::<VarInt>(reader)?.0;
        if count > MAX_SLOTS as u64 {
            return Err(Error::ParseFailed("too many rendezvous slots"));
        }
        let slots = (0..count)
            .map(|_| get::<Slot>(reader))
            .collect::<Result<Vec<_>, _>>()?;
        let local = get_optional_endpoint(reader)?;
        ensure_empty(reader)?;
        Ok(Self { slots, local })
    }
}

impl Rendezvous {
    /// Encodes the message as a BIP 324 payload.
    pub fn encode(&self) -> Vec<u8> {
        long_command(RENDEZVOUS, |buffer| {
            put(buffer, &self.nonce);
            buffer.extend_from_slice(&self.slot);
            put_optional_endpoint(buffer, self.local);
        })
    }

    /// Decodes the payload following the command.
    pub fn decode(mut payload: &[u8]) -> Result<Self, Error> {
        let reader = &mut payload;
        let nonce = get(reader)?;
        let slot = get(reader)?;
        let local = get_optional_endpoint(reader)?;
        ensure_empty(reader)?;
        Ok(Self { nonce, slot, local })
    }
}

impl Punch {
    /// Encodes the message as a BIP 324 payload.
    pub fn encode(&self) -> Vec<u8> {
        long_command(PUNCH, |buffer| {
            put(buffer, &self.nonce);
            buffer.extend_from_slice(&self.slot);
            buffer.push(self.role as u8);
            put_endpoint(buffer, self.peer);
            put_optional_endpoint(buffer, self.peer_local);
        })
    }

    /// Decodes the payload following the command, as a client does: the
    /// server only sends this message.
    #[cfg(test)]
    pub fn decode(mut payload: &[u8]) -> Result<Self, Error> {
        let reader = &mut payload;
        let nonce = get(reader)?;
        let slot = get(reader)?;
        let role = match get::<u8>(reader)? {
            0 => PunchRole::Initiator,
            1 => PunchRole::Responder,
            _ => return Err(Error::ParseFailed("unknown punch role")),
        };
        let peer = get_endpoint(reader)?;
        let peer_local = get_optional_endpoint(reader)?;
        ensure_empty(reader)?;
        Ok(Self {
            nonce,
            slot,
            role,
            peer,
            peer_local,
        })
    }
}

impl PunchFail {
    /// Encodes the message as a BIP 324 payload.
    pub fn encode(&self) -> Vec<u8> {
        long_command(PUNCHFAIL, |buffer| {
            put(buffer, &self.nonce);
            buffer.push(self.reason as u8);
        })
    }

    /// Decodes the payload following the command, as a client does: the
    /// server only sends this message.
    #[cfg(test)]
    pub fn decode(mut payload: &[u8]) -> Result<Self, Error> {
        let reader = &mut payload;
        let nonce = get(reader)?;
        let reason = match get::<u8>(reader)? {
            1 => FailReason::UnknownSlot,
            2 => FailReason::RateLimited,
            3 => FailReason::OwnSlot,
            _ => return Err(Error::ParseFailed("unknown punchfail reason")),
        };
        ensure_empty(reader)?;
        Ok(Self { nonce, reason })
    }
}

/// IPv4-mapped IPv6 addresses, as a dual-stack listener reports IPv4 peers,
/// back to IPv4.
fn normalize(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(address)),
        address => address,
    }
}

fn normalize_endpoint(endpoint: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize(endpoint.ip()), endpoint.port())
}

/// A connection, identified by the server's peer id and the worker owning it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Connection {
    pub peer_id: usize,
    pub worker: usize,
    /// The connection's remote address, as accepted.
    pub address: SocketAddr,
}

/// The registrant of a slot.
struct Registration {
    connection: Connection,
    local: Option<SocketAddr>,
    last_punch: Option<Instant>,
}

/// Rate-limit state of one connection that used the rendezvous.
struct ConnectionState {
    slots: Vec<Slot>,
    last_register: Option<Instant>,
    tokens: u32,
    refilled_at: Instant,
}

impl ConnectionState {
    fn new(now: Instant) -> Self {
        Self {
            slots: Vec::new(),
            last_register: None,
            tokens: RENDEZVOUS_BURST,
            refilled_at: now,
        }
    }

    /// Takes one request token, refilling earned ones first.
    fn take_token(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.refilled_at);
        let earned = (elapsed.as_secs() / RENDEZVOUS_REFILL.as_secs()) as u32;
        if earned > 0 {
            self.tokens = self.tokens.saturating_add(earned).min(RENDEZVOUS_BURST);
            self.refilled_at += RENDEZVOUS_REFILL * earned;
        }
        if self.tokens == RENDEZVOUS_BURST {
            self.refilled_at = now;
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// What became of a `punchreg`.
#[derive(Debug, Eq, PartialEq)]
pub enum Registered {
    /// The connection now answers for these many slots.
    Slots(usize),
    /// Sent too soon after the previous one, or too many connections; ignored.
    Ignored,
}

/// What to do about a `rendezvous`.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Eq, PartialEq)]
pub enum Pairing {
    /// Send `to_requester` to the requester and `to_registrant` to `registrant`.
    Punch {
        registrant: Connection,
        to_registrant: Punch,
        to_requester: Punch,
    },
    /// Answer the requester with this.
    Fail(PunchFail),
}

/// Slots and rate limits, shared by the workers.
///
/// Entries live as long as their connection: the owner must call
/// [`RendezvousTable::remove`] when a connection closes.
#[derive(Default)]
pub struct RendezvousTable {
    slots: HashMap<Slot, Registration>,
    connections: HashMap<usize, ConnectionState>,
}

impl RendezvousTable {
    fn state(&mut self, peer_id: usize, now: Instant) -> Option<&mut ConnectionState> {
        if !self.connections.contains_key(&peer_id) && self.connections.len() >= MAX_CONNECTIONS {
            return None;
        }
        Some(
            self.connections
                .entry(peer_id)
                .or_insert_with(|| ConnectionState::new(now)),
        )
    }

    /// Replaces the slots `connection` answers for. A slot another connection
    /// held moves to this one: the newer registration wins, as after a router
    /// restart gave the registrant a new address.
    pub fn register(
        &mut self,
        connection: Connection,
        request: PunchReg,
        now: Instant,
    ) -> Registered {
        let Some(state) = self.state(connection.peer_id, now) else {
            return Registered::Ignored;
        };
        if state
            .last_register
            .is_some_and(|last| now.saturating_duration_since(last) < REGISTER_INTERVAL)
        {
            return Registered::Ignored;
        }
        state.last_register = Some(now);
        let previous = std::mem::take(&mut state.slots);
        for slot in previous {
            if self
                .slots
                .get(&slot)
                .is_some_and(|registration| registration.connection.peer_id == connection.peer_id)
            {
                self.slots.remove(&slot);
            }
        }

        let mut slots = request.slots;
        slots.sort_unstable();
        slots.dedup();
        let connection = Connection {
            address: normalize_endpoint(connection.address),
            ..connection
        };
        for slot in &slots {
            let replaced = self.slots.insert(
                *slot,
                Registration {
                    connection,
                    local: request.local,
                    last_punch: None,
                },
            );
            if let Some(replaced) = replaced {
                if let Some(state) = self.connections.get_mut(&replaced.connection.peer_id) {
                    state.slots.retain(|held| held != slot);
                }
            }
        }
        let count = slots.len();
        if let Some(state) = self.connections.get_mut(&connection.peer_id) {
            state.slots = slots;
        }
        Registered::Slots(count)
    }

    /// Pairs a requester with the registrant of the slot it asks for.
    pub fn rendezvous(
        &mut self,
        requester: Connection,
        request: Rendezvous,
        now: Instant,
    ) -> Pairing {
        let fail = |reason| {
            Pairing::Fail(PunchFail {
                nonce: request.nonce,
                reason,
            })
        };
        let allowed = self
            .state(requester.peer_id, now)
            .is_some_and(|state| state.take_token(now));
        if !allowed {
            return fail(FailReason::RateLimited);
        }
        let Some(registration) = self.slots.get_mut(&request.slot) else {
            return fail(FailReason::UnknownSlot);
        };
        if registration.connection.peer_id == requester.peer_id {
            return fail(FailReason::OwnSlot);
        }
        if registration
            .last_punch
            .is_some_and(|last| now.saturating_duration_since(last) < SLOT_PUNCH_INTERVAL)
        {
            return fail(FailReason::RateLimited);
        }
        registration.last_punch = Some(now);

        let requester_address = normalize_endpoint(requester.address);
        let registrant_address = registration.connection.address;
        let same_public = requester_address.ip() == registrant_address.ip();
        let (requester_local, registrant_local) = match (request.local, registration.local) {
            (Some(requester_local), Some(registrant_local)) if same_public => {
                (Some(requester_local), Some(registrant_local))
            }
            _ => (None, None),
        };
        Pairing::Punch {
            registrant: registration.connection,
            to_registrant: Punch {
                nonce: request.nonce,
                slot: request.slot,
                role: PunchRole::Responder,
                peer: requester_address,
                peer_local: requester_local,
            },
            to_requester: Punch {
                nonce: request.nonce,
                slot: request.slot,
                role: PunchRole::Initiator,
                peer: registrant_address,
                peer_local: registrant_local,
            },
        }
    }

    /// Forgets a closed connection and the slots it held.
    pub fn remove(&mut self, peer_id: usize) {
        if let Some(state) = self.connections.remove(&peer_id) {
            for slot in state.slots {
                if self
                    .slots
                    .get(&slot)
                    .is_some_and(|registration| registration.connection.peer_id == peer_id)
                {
                    self.slots.remove(&slot);
                }
            }
        }
    }

    /// Number of registered slots.
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connection(peer_id: usize, address: &str) -> Connection {
        Connection {
            peer_id,
            worker: peer_id % 4,
            address: address.parse().unwrap(),
        }
    }

    fn payload(encoded: &[u8], command: &str) -> Vec<u8> {
        assert_eq!(encoded[0], 0);
        let name = &encoded[1..13];
        let length = name.iter().position(|&byte| byte == 0).unwrap_or(12);
        assert_eq!(&name[..length], command.as_bytes());
        assert!(name[length..].iter().all(|&byte| byte == 0));
        encoded[13..].to_vec()
    }

    #[test]
    fn messages_round_trip() {
        let registration = PunchReg {
            slots: vec![[1; 32], [2; 32]],
            local: Some("192.168.1.20:50123".parse().unwrap()),
        };
        let encoded = registration.encode();
        assert_eq!(
            PunchReg::decode(&payload(&encoded, PUNCHREG)).unwrap(),
            registration
        );

        let request = Rendezvous {
            nonce: 7,
            slot: [3; 32],
            local: None,
        };
        let encoded = request.encode();
        assert_eq!(
            Rendezvous::decode(&payload(&encoded, RENDEZVOUS)).unwrap(),
            request
        );

        let punch = Punch {
            nonce: 7,
            slot: [3; 32],
            role: PunchRole::Responder,
            peer: "[2001:db8::1]:8333".parse().unwrap(),
            peer_local: Some("10.0.0.2:40000".parse().unwrap()),
        };
        let encoded = punch.encode();
        assert_eq!(Punch::decode(&payload(&encoded, PUNCH)).unwrap(), punch);

        let fail = PunchFail {
            nonce: 9,
            reason: FailReason::OwnSlot,
        };
        let encoded = fail.encode();
        assert_eq!(
            PunchFail::decode(&payload(&encoded, PUNCHFAIL)).unwrap(),
            fail
        );
    }

    #[test]
    fn endpoints_use_bip155_encoding() {
        let punch = Punch {
            nonce: 1,
            slot: [0; 32],
            role: PunchRole::Initiator,
            peer: "203.0.113.24:8335".parse().unwrap(),
            peer_local: None,
        };
        let body = payload(&punch.encode(), PUNCH);
        assert_eq!(&body[41..], &[1, 4, 203, 0, 113, 24, 0x20, 0x8f, 0]);

        let mapped: SocketAddr = "[::ffff:203.0.113.24]:8335".parse().unwrap();
        let punch = Punch {
            peer: mapped,
            ..punch
        };
        let body = payload(&punch.encode(), PUNCH);
        assert_eq!(&body[41..], &[1, 4, 203, 0, 113, 24, 0x20, 0x8f, 0]);
    }

    #[test]
    fn malformed_messages_are_refused() {
        let too_many = PunchReg {
            slots: vec![[0; 32]; MAX_SLOTS + 1],
            local: None,
        };
        assert!(PunchReg::decode(&payload(&too_many.encode(), PUNCHREG)).is_err());

        let mut trailing = payload(
            &PunchReg {
                slots: vec![],
                local: None,
            }
            .encode(),
            PUNCHREG,
        );
        trailing.push(0);
        assert!(PunchReg::decode(&trailing).is_err());

        // Tor v3 network id, IPv4 with a 16-byte length, a zero port, two locals.
        assert!(PunchReg::decode(&[0, 1, 4, 32]).is_err());
        assert!(PunchReg::decode(&[0, 1, 1, 16, 0, 0, 0, 0]).is_err());
        assert!(PunchReg::decode(&[0, 1, 1, 4, 10, 0, 0, 1, 0, 0]).is_err());
        assert!(PunchReg::decode(&[0, 2]).is_err());
        assert!(PunchReg::decode(&[]).is_err());

        let mut bad_role = payload(
            &Punch {
                nonce: 1,
                slot: [0; 32],
                role: PunchRole::Initiator,
                peer: "203.0.113.24:8335".parse().unwrap(),
                peer_local: None,
            }
            .encode(),
            PUNCH,
        );
        bad_role[40] = 2;
        assert!(Punch::decode(&bad_role).is_err());
        assert!(PunchFail::decode(&[0, 0, 0, 0, 0, 0, 0, 0, 4]).is_err());
    }

    #[test]
    fn rendezvous_pairs_requester_with_registrant() {
        let mut table = RendezvousTable::default();
        let now = Instant::now();
        let registrant = connection(1, "[::ffff:198.51.100.7]:50001");
        let requester = connection(2, "203.0.113.24:60002");
        assert_eq!(
            table.register(
                registrant,
                PunchReg {
                    slots: vec![[5; 32], [5; 32]],
                    local: Some("192.168.1.20:50001".parse().unwrap()),
                },
                now,
            ),
            Registered::Slots(1)
        );
        let pairing = table.rendezvous(
            requester,
            Rendezvous {
                nonce: 42,
                slot: [5; 32],
                local: Some("192.168.0.30:60002".parse().unwrap()),
            },
            now,
        );
        let Pairing::Punch {
            registrant: found,
            to_registrant,
            to_requester,
        } = pairing
        else {
            panic!("expected a punch, got {pairing:?}");
        };
        assert_eq!(found.peer_id, 1);
        assert_eq!(found.worker, 1);
        assert_eq!(to_registrant.role, PunchRole::Responder);
        assert_eq!(to_registrant.peer, "203.0.113.24:60002".parse().unwrap());
        assert_eq!(to_requester.role, PunchRole::Initiator);
        assert_eq!(to_requester.peer, "198.51.100.7:50001".parse().unwrap());
        assert_eq!(to_registrant.nonce, 42);
        assert_eq!(to_requester.slot, [5; 32]);
        // Different public addresses: no local endpoints.
        assert_eq!(to_registrant.peer_local, None);
        assert_eq!(to_requester.peer_local, None);
    }

    #[test]
    fn same_public_address_shares_local_endpoints() {
        let mut table = RendezvousTable::default();
        let now = Instant::now();
        table.register(
            connection(1, "198.51.100.7:50001"),
            PunchReg {
                slots: vec![[5; 32]],
                local: Some("192.168.1.20:50001".parse().unwrap()),
            },
            now,
        );
        let Pairing::Punch {
            to_registrant,
            to_requester,
            ..
        } = table.rendezvous(
            connection(2, "198.51.100.7:50002"),
            Rendezvous {
                nonce: 1,
                slot: [5; 32],
                local: Some("192.168.1.21:41000".parse().unwrap()),
            },
            now,
        )
        else {
            panic!("expected a punch");
        };
        assert_eq!(
            to_registrant.peer_local,
            Some("192.168.1.21:41000".parse().unwrap())
        );
        assert_eq!(
            to_requester.peer_local,
            Some("192.168.1.20:50001".parse().unwrap())
        );

        // Only one side sent its local endpoint: neither gets one.
        let later = now + SLOT_PUNCH_INTERVAL;
        let Pairing::Punch { to_requester, .. } = table.rendezvous(
            connection(3, "198.51.100.7:50003"),
            Rendezvous {
                nonce: 2,
                slot: [5; 32],
                local: None,
            },
            later,
        ) else {
            panic!("expected a punch");
        };
        assert_eq!(to_requester.peer_local, None);
    }

    #[test]
    fn unknown_and_own_slots_fail() {
        let mut table = RendezvousTable::default();
        let now = Instant::now();
        let registrant = connection(1, "198.51.100.7:50001");
        table.register(
            registrant,
            PunchReg {
                slots: vec![[5; 32]],
                local: None,
            },
            now,
        );
        let ask = |slot| Rendezvous {
            nonce: 3,
            slot,
            local: None,
        };
        assert_eq!(
            table.rendezvous(connection(2, "203.0.113.24:1"), ask([6; 32]), now),
            Pairing::Fail(PunchFail {
                nonce: 3,
                reason: FailReason::UnknownSlot
            })
        );
        assert_eq!(
            table.rendezvous(registrant, ask([5; 32]), now),
            Pairing::Fail(PunchFail {
                nonce: 3,
                reason: FailReason::OwnSlot
            })
        );
    }

    #[test]
    fn requests_and_punches_are_rate_limited() {
        let mut table = RendezvousTable::default();
        let now = Instant::now();
        for (peer_id, slot) in [(1, [1; 32]), (2, [2; 32]), (3, [3; 32]), (4, [4; 32])] {
            table.register(
                connection(peer_id, &format!("198.51.100.{peer_id}:5000")),
                PunchReg {
                    slots: vec![slot],
                    local: None,
                },
                now,
            );
        }
        let requester = connection(9, "203.0.113.24:60000");
        let ask = |slot| Rendezvous {
            nonce: 0,
            slot,
            local: None,
        };
        let punched = |pairing: Pairing| matches!(pairing, Pairing::Punch { .. });
        // A burst of three, then one per refill period.
        assert!(punched(table.rendezvous(requester, ask([1; 32]), now)));
        assert!(punched(table.rendezvous(requester, ask([2; 32]), now)));
        assert!(punched(table.rendezvous(requester, ask([3; 32]), now)));
        assert!(!punched(table.rendezvous(requester, ask([4; 32]), now)));
        assert!(punched(table.rendezvous(
            requester,
            ask([4; 32]),
            now + RENDEZVOUS_REFILL
        )));

        // One punch per slot per interval, whoever asks.
        let other = connection(10, "203.0.113.25:60000");
        let soon = now + RENDEZVOUS_REFILL + Duration::from_secs(1);
        assert_eq!(
            table.rendezvous(other, ask([4; 32]), soon),
            Pairing::Fail(PunchFail {
                nonce: 0,
                reason: FailReason::RateLimited
            })
        );
        assert!(punched(table.rendezvous(
            other,
            ask([4; 32]),
            now + RENDEZVOUS_REFILL + SLOT_PUNCH_INTERVAL
        )));
    }

    #[test]
    fn registrations_are_rate_limited_and_replaced() {
        let mut table = RendezvousTable::default();
        let now = Instant::now();
        let registrant = connection(1, "198.51.100.7:50001");
        let register = |slots: Vec<Slot>| PunchReg { slots, local: None };
        assert_eq!(
            table.register(registrant, register(vec![[1; 32], [2; 32]]), now),
            Registered::Slots(2)
        );
        assert_eq!(
            table.register(registrant, register(vec![[3; 32]]), now),
            Registered::Ignored
        );
        assert_eq!(table.slot_count(), 2);

        // A later registration replaces the connection's slots.
        let later = now + REGISTER_INTERVAL;
        assert_eq!(
            table.register(registrant, register(vec![[3; 32]]), later),
            Registered::Slots(1)
        );
        assert_eq!(table.slot_count(), 1);

        // Another connection takes the slot over; the first one's removal
        // leaves it with the newer one.
        let moved = connection(2, "198.51.100.8:50002");
        assert_eq!(
            table.register(moved, register(vec![[3; 32]]), later),
            Registered::Slots(1)
        );
        table.remove(1);
        assert_eq!(table.slot_count(), 1);
        let Pairing::Punch { registrant, .. } = table.rendezvous(
            connection(3, "203.0.113.24:1"),
            Rendezvous {
                nonce: 0,
                slot: [3; 32],
                local: None,
            },
            later,
        ) else {
            panic!("expected a punch");
        };
        assert_eq!(registrant.peer_id, 2);

        table.remove(2);
        table.remove(3);
        assert_eq!(table.slot_count(), 0);
        assert!(table.connections.is_empty());
    }
}
