# Rendezvous: hole punching between peers behind NATs

Experimental. With `--rendezvous`, Castor coordinates TCP hole punching between two of its
peers that are both behind home routers, so they can open a direct connection to each other.
Castor never carries their traffic: it tells each side where the other is, and both connect at
once while listening on the same port (a TCP simultaneous open, RFC 9293, or one side's connect
accepted by the other).

This is the coordinator-based approach discussed on Delving Bitcoin ("TCP hole punching for
Bitcoin nodes behind home NATs?", topic 2497), with its two message names, `rendezvous` and
`punch`.

## Why a bridge

A Utreexo node keeps a long-lived outbound connection to its bridge. The bridge therefore sees
the node's public address and port. Behind an endpoint-independent mapping NAT (most home
routers), any other host reaching that address and port gets the same mapping. The connection
also keeps the mapping alive. The bridge gains no new power: it can already withhold data, and
pairing a node with the wrong peer fails the peers' own authentication (below).

## Roles

- **Registrant** (A): registers one or more slots with the coordinator.
- **Requester** (B): asks the coordinator for a slot.
- **Coordinator** (Castor with `--rendezvous`): advertises service bit 26 (`NODE_RENDEZVOUS`,
  in the range reserved for experiments) and pairs them.

## Slots

A slot is an opaque 32-byte id; the coordinator only compares them. Two partners derive them so
that only they know them. The suggested derivation: P and Q share `s`, the x coordinate of the
ECDH point of their node keys. P's slot toward Q is
`tagged_hash("rendezvous/slot", s || side || magic)`, where `side` is 0 if P's x-only key sorts
before Q's and 1 otherwise, and `magic` is the network's 4 message-start bytes. P registers its
slot toward each partner, and Q computes P's slot to ask for it. The coordinator never sees a
key, cannot tell which slots belong together, and a third party cannot take a slot it does not
know.

## Messages

All four messages are BIP 324 long commands (byte 0, then the 12-byte command), v2 transport
only. A node that does not know them ignores them, and so does Castor without `--rendezvous`.
Integers are little-endian except ports. An *endpoint* is BIP 155's encoding: network id (1
IPv4, 2 IPv6), CompactSize length (4 or 16), the address, then the port as a big-endian u16. An
*optional endpoint* is a CompactSize count of 0 or 1, then the endpoint.

| Command | Direction | Payload |
| --- | --- | --- |
| `punchreg` | registrant → coordinator | `slots`: CompactSize count (at most 16) of 32-byte slots, replacing the connection's earlier ones (empty unregisters); `local`: optional endpoint, the registrant's own address and port of this connection |
| `rendezvous` | requester → coordinator | `nonce` u64, `slot` 32 bytes, `local` optional endpoint (as above) |
| `punch` | coordinator → both | `nonce` u64 (the request's), `slot`, `role` u8 (0: BIP 324 initiator, sent to the requester; 1: responder, sent to the registrant), `peer` endpoint (the other side as the coordinator sees it), `peer_local` optional endpoint |
| `punchfail` | coordinator → requester | `nonce`, `reason` u8: 1 slot not registered, 2 rate limited, 3 the slot is the requester's own |

A malformed `punchreg` or `rendezvous` disconnects the peer, like any malformed request.

## Flow

1. A connects, sees bit 26 in Castor's `version`, and sends `punchreg`. A registration lives as
   long as its connection; A sends it again on every new connection. If two connections
   register the same slot, the newer one keeps it.
2. B sends `rendezvous` for A's slot with a fresh nonce.
3. If the slot is registered by another connection and the limits allow it, Castor sends `punch`
   to both in the same turn. Each one carries the other side's address as accepted on its
   connection, IPv4-mapped IPv6 turned back into IPv4. `peer_local` is set only when both sides
   have the same public address and both sent `local`: they are behind the same NAT, which may
   not loop a connection back to itself. Otherwise B gets `punchfail`.
4. Each side connects to `peer` from the local port of its connection to Castor, where its NAT
   mapping is, and meanwhile listens on that port. The first connection made either way is the
   link. Both sides use the same two ports, so only one connection between them can exist, and
   both get it. On Linux that needs `SO_REUSEADDR` and `SO_REUSEPORT` on every socket bound to
   the port.
5. B starts the BIP 324 handshake. The two peers should then authenticate each other before
   anything else. For example, each sends its node key and a BIP 340 signature of
   `tagged_hash("rendezvous/auth", session_id || role)`. Here `session_id` is BIP 324's, and
   `role` is the sender's role, so that neither side can return the other's signature.

## Timing

There is no clock: Castor sends both `punch` messages at once, and the rest is retries. A side
retries 250 ms after a refused attempt; a reset comes back when its SYN arrives before the other
side listens (loopback, a LAN, or a NAT that resets). Without the listener, both connects would
have to coincide within the round trip. Through a NAT that drops unsolicited SYNs, the TCP
stack's SYN retransmissions go on until the other side's SYN has opened its mapping. A side
gives up after 10 s. With `peer_local` there are two phases: toward `peer_local` from 0 to 3 s, then toward
`peer` from 3 to 10 s. A side skips the first phase when `peer_local`'s address is its own.

A registrant should send a `ping` at least every 2 minutes, so that its NAT mapping survives
idle periods.

## Limits

- `punchreg`: one per connection every 30 s; extras are ignored. At most 16 slots.
- `rendezvous`: a token bucket per connection, with a burst of 3 and one more every 20 s.
- At most one `punch` per slot every 10 s, whoever asks.
- Over a limit, Castor answers `punchfail` 2 and does not ban; the general message rate limit
  still applies.
- Castor holds a slot only while its connection is open, so the table is bounded by the peer
  limit times 16.

## Implementation

`src/rendezvous.rs` holds the messages and the slot table. In `src/node.rs`:
- The table is shared by the workers.
- A punch for a peer that another worker owns goes into that worker's mailbox and wakes its
  poller.
- Punches and failures are queued per peer ahead of bulk output, so a peer downloading blocks
  still gets them.
