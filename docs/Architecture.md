# Architecture

This document describes the design of bluequic: a QUIC library in Rust with
browntls as its TLS implementation. It follows the structure of
[browntls](https://github.com/OxiBelt/browntls): a Sans-IO core with a mount
point for its provider, an I/O crate on top, and a facade without code.
[Status](#status) lists what exists.

## Crates

```text
bluequic-core     the Sans-IO transport; no_std + alloc; no dependencies
  crypto            (mount point of the TLS session and the packet keys)
  qlog              (logs of connections; feature "qlog")
  testing           (a session without security; feature "testing")
       ^
       |
bluequic-tls      the browntls session behind that mount point; Sans-IO
       ^
       |          bluequic-http3   HTTP/3 over the streams of bluequic-core;
       |                           Sans-IO; no other dependencies
       | (feature "tls")
bluequic-tokio    UDP sockets, timers and streams for Tokio over bluequic-core;
                  its module tls is the I/O side of the TLS session
       ^
       | (features "tls", default, "http3" and "tokio"; bluequic-core always)
bluequic          the crate applications depend on; no code of its own
```

| Crate | Standards | I/O |
|---|---|---|
| `bluequic-core` | RFC 8999, RFC 9000, RFC 9002, RFC 9221, RFC 9287, RFC 9368, RFC 9369, the transport's part of RFC 9001, RFC 3168, RFC 8899, RFC 9406, RFC 9438, draft-ietf-ccwg-bbr-07, draft-ietf-quic-reliable-stream-reset and draft-ietf-quic-load-balancers-22 | None: time, randomness and datagrams come from the caller |
| `bluequic-tls` | RFC 9001 and RFC 9846, through browntls | None |
| `bluequic-http3` | RFC 9114, RFC 9204 and RFC 9218 | None |
| `bluequic-tokio` | The I/O of the same standards | Sockets and timers at the root; files and network for TLS in `tls` |
| `bluequic` | None of its own | None |

All first-party code forbids `unsafe`. New transport code goes into
`bluequic-core`, code that names browntls into `bluequic-tls`, HTTP/3 into
`bluequic-http3`, and code that needs a runtime into `bluequic-tokio`. The facade changes only when one of them
gains or loses a feature.

## Features

A feature of a crate behind the facade exists in the facade under the same
name and turns on that feature in every crate that has it. A feature is added
to the facade in the change that adds it to one of those crates;
`tests/scripts/check_facade_features.py` checks this.

| Feature | Crates | Effect |
|---|---|---|
| `std` (default) | all but `bluequic-tokio`, which needs `std` | Links the standard library |
| `alloc` | `bluequic-core`, `bluequic-tls`, `bluequic-http3` | Gates nothing: `alloc` is always used |
| `bbr` | `bluequic-core` | BBR congestion control (`CongestionControl::Bbr`), an experiment because its specification is a draft |
| `tls` (default) | facade, `bluequic-tokio` | `bluequic::tls`, and the I/O crate's `tls` module |
| `http3` | facade, `bluequic-tokio` | `bluequic::http3`, and the I/O crate's `http3` module |
| `tokio` | facade | `bluequic::tokio` |
| `ocsp` | `bluequic-tokio` | Certificate status lookups through an HTTP callback of the application; turns on `tls` and, in the facade, `tokio` |
| `native` (default) | `bluequic-tls` | browntls's own cryptography provider |
| `rustcrypto` | `bluequic-tls` | browntls's provider backed by the RustCrypto crates |
| `logging` (default) | `bluequic-tls` | Log messages of browntls |
| `key-log` | `bluequic-tls` | Session secrets for diagnostics; not for production |
| `zlib`, `brotli`, `zstd` | `bluequic-tls` | Certificate compression with titanium-press (`bluequic::tls::compress`) |
| `extended-key-update` | all | [Extended Key Update](#extended-key-update), for browntls configurations that ask for it |
| `ack-frequency` | `bluequic-core`, `bluequic-tokio` | The ACK Frequency extension: endpoints ask their peers for fewer acknowledgments |
| `receive-timestamps` | `bluequic-core`, `bluequic-tokio` | The Receive Timestamps extension: endpoints ask their peers when packets arrived |
| `quic-lb` | `bluequic-core`, `bluequic-tls` | Connection IDs that a load balancer can route by: `bluequic::quic_lb`, and the key `bluequic::tls::LoadBalancerKey` |
| `qlog` | `bluequic-core`, `bluequic-http3`, `bluequic-tokio` | Logs of connections in the qlog format, for those that ask for it (`bluequic::qlog`), and writing them (`bluequic::tokio::qlog`) |
| `testing` | `bluequic-core` only | The session without security; the facade does not offer it |

`tls` is a default because QUIC cannot run without a cryptographic handshake
(RFC 9000 §7). An application with its own session turns the defaults off.

`ack-frequency` and `receive-timestamps` are off by default because their
specifications are Internet-Drafts, whose code points may still change.

`native`, `rustcrypto`, `logging` and `key-log` turn on the browntls feature of
the same name. `quic-lb` uses the AES of `browntls-crypto`, whichever provider
TLS uses. Three groups of browntls features are left out: `tls12`, because
QUIC uses TLS 1.3 only (RFC 9001 §4.2), `dtls`, and the certificate compression
features, which use other libraries: `zlib`, `brotli` and `zstd` here turn on
titanium-press instead.

`bluequic-core`, `bluequic-tls` and `bluequic-http3` build without an operating
system. The
providers of browntls need one for random numbers, so an application without
it supplies its own provider.

browntls builds for x86-64 only with the instructions of x86-64-v3.
`.cargo/config.toml` sets that inside this repository; an application sets
`-C target-cpu=x86-64-v3` itself.

## The TLS mount point

`bluequic_core::crypto` holds the traits between the transport and TLS. Its
module documentation gives the order of the calls.

| Trait | Role |
|---|---|
| `InitialCrypto` | Initial keys and the Retry integrity tag |
| `ClientCrypto`, `ServerCrypto` | A side's TLS configuration, which starts sessions |
| `Session` | One TLS handshake: bytes in, bytes and keys out |
| `PacketKey`, `HeaderKey`, `KeyUpdate` | Packet protection and later key phases |
| `RandomSource`, `ResetTokenKey`, `AddressTokenKey` | The other cryptography the transport needs |

The work divides as follows:

- **TLS** (`bluequic-tls`): everything that names browntls.
- **Packet protection state** (`crypto::PacketProtection`): which keys exist, key
  phases and updates, AEAD usage limits and key discard. It is written against
  the traits, not against browntls. Opening a packet has two steps: removing
  header protection, then the AEAD, because the transport must recover the
  full packet number in between.
- **Transport**: header and frame codecs, packet numbers, ordering and
  retransmission of CRYPTO data, the transport parameters codec, handshake
  confirmation and all timers. The probe timeout that key discard needs is an
  argument.

A session may wait for an answer from outside, such as an OCSP response. The
transport keeps receiving, acknowledging and running timers meanwhile. The I/O
layer reaches the concrete session by downcasting (`Session` has `Any` as a
supertrait) to `bluequic_tls::TlsSession`, and the transport then asks it for
output again although no CRYPTO data arrived. That call, `write_handshake`, may
fail, which closes the connection as an error from `read_handshake` does.

Whether a server accepts 0-RTT is a decision of its TLS session: the ticket
keeps the transport parameters of the earlier connection, and
`TransportParameters::permits_zero_rtt_under` compares them. A client session
gives the remembered parameters and those of the current handshake separately.

### Extended Key Update

With the feature `extended-key-update`, the 1-RTT keys of a connection can come
from a fresh key exchange, so that whoever learned the old keys does not know the
new ones. The TLS drafts call it
[Extended Key Update](https://datatracker.ietf.org/doc/draft-ietf-tls-extended-key-update/);
[another draft](https://datatracker.ietf.org/doc/draft-ietf-quic-extended-key-update/)
applies it to QUIC. If both sides negotiate it, it replaces the key update of
RFC 9001 §6. It is a feature because the drafts may still change.

An application turns it on with `extended_key_update` in its browntls
configurations. IANA has assigned no code points, so browntls uses provisional
ones, and other implementations need not understand them. Without the feature in
`bluequic-tls` the setting must stay off, even if another crate in the build
turns on the browntls feature for it.

The session negotiates it, exchanges the TLS messages and derives the secrets.
The transport sends the messages, decides when an exchange may start, changes
the keys, and tells the session when the peer uses them. `crypto` documents the
order of the calls.

| Subject | Decision |
|---|---|
| When a connection asks for new keys | When `Connection::update_keys` is called, when three quarters of the packets that the keys may protect are sent, and at `extended_key_update_interval`, which is off by default. |
| When it may ask | As in RFC 9001 §6.5: three probe timeouts after the peer acknowledged the current keys. |
| After a change of keys | Each side sends a PING, so that the other one uses and acknowledges the new keys although the application is silent. |
| The peer asks too often | Its request waits until `extended_key_update_spacing`, one second by default, has passed since the last answer. |
| The peer asks before it uses the keys of the last exchange | The session raises the alert `unexpected_message`, as the TLS draft (-14, §14.3) asks. |
| The peer does not answer | The connection goes on under the current keys. It closes when they reach their usage limit. The application sees that `Event::KeysUpdated` does not come. |
| Exporter secrets | The session keeps the previous generation until the application drops it or the next exchange does. |
| Resumption | A side that enables the exchange has no part in it, as the TLS draft (§8) asks. |
| The Key Phase bit changes without an exchange | KEY_UPDATE_ERROR if the packet authenticates with the current keys. If not, or between a response and the change it permits, the packet is dropped like any that fails authentication, although the draft asks for the error in every case: anyone on the path can change the bit, and could end connections so. This drops the packets of a peer that changes its keys as in RFC 9001 §6, because their secrets are gone. |
| `new_key_update` | The QUIC draft (-03) forbids this message. The TLS draft (-14) calls it `key_update_finish`. |

## The browntls session

`bluequic_tls::ClientConfig` and `ServerConfig` wrap a browntls configuration
after checking what QUIC requires of it: TLS 1.3, the cipher suite of Initial
packets, an application protocol, and a permitted 0-RTT limit.

- **Encryption levels.** browntls reads handshake bytes without their level. So
  `TlsSession` takes everything TLS has to send right after each input. The key
  changes in it tell the level that TLS reads at from then on, and data at any
  other level is a PROTOCOL_VIOLATION (RFC 9001 §4.1.3). Initial packets can be
  forged, so none of their data may reach TLS as Handshake data.
- **Errors.** A TLS alert becomes CRYPTO_ERROR with its number (RFC 9001 §4.8).
  A message that QUIC forbids but TLS has no alert for is a
  PROTOCOL_VIOLATION. The peer sees a generic reason; the application can read
  the browntls error from the session.
- **0-RTT.** A server stores its transport parameters with each ticket. It
  refuses 0-RTT if one went down that the client may have relied on (RFC 9000
  §7.4.1), or if the ticket names an extension that it does not know, because
  a later version of bluequic made it.
- **Multiple paths** (RFC 10069). The nonce of a 1-RTT packet includes its path
  (§2.4). The transport parameters are sent before TLS chooses a cipher suite,
  so paths are offered only if every suite supports that, as those of
  browntls's providers do.
- **Choice of the configuration.** With a `ServerConfigChooser` in place of
  the `ServerConfig`, the application chooses one for each connection by its
  ClientHello, or refuses the client with an alert. The choice is immediate or a
  future. While a future runs, the session waits as it does for a certificate
  status, and any further handshake data is a PROTOCOL_VIOLATION, because the
  client has nothing to say before it has an answer. The transport parameters
  are the server's own and do not depend on the choice.
- **Tokens.** `ResetKey` and `TokenKey` derive from secrets of the application,
  which servers behind one address share. Every address validation token has a
  key of its own, from a random 256-bit salt.

## Certificate status lookups

`bluequic_tokio::tls::revocation` answers the queries that stop a session. Each
connection has a `RevocationAnswers`, which the connection's task polls next to
its socket and timers. It spawns no task. The lookup ends when the session no
longer has the query, at the lookup's deadline, or when the `RevocationAnswers`
is dropped.

- **Lookups** are made by the `RevocationFetcher` of `browntls-tokio`, behind the
  `ocsp` feature. The application makes the HTTP request and decides which
  responder may be asked, because the peer's certificate names the URLs.
- **Without a fetcher** a query is answered as unavailable at once.
- **The verdict** is the verifier's in every case. If it refuses, the connection
  closes with CRYPTO_ERROR.
- **Resumption.** browntls resumes no session on a side whose verifier checks
  the status, so there is no 0-RTT data either.

browntls-tokio has no public call to drop a refused response from the fetcher's
cache. Until its cache time ends (60 seconds by default), other connections that
ask for the same certificate get it again and are refused too.

## The transport

An `Endpoint` stands for a UDP socket, or for several that share their
connections, and a `Connection` for one connection. Both are state machines that
own no socket, clock or task, and neither holds the other: they exchange
`ConnectionEvent` and `EndpointEvent` values, so each connection can run in a
task of its own.

- **Endpoint.** `handle_datagram` finds the connection that a datagram belongs
  to, answers it (Version Negotiation, refusal, stateless reset), or reports an
  `Incoming`. The application accepts, refuses, ignores or retries each
  `Incoming`; it can read whether a token proved the client's address.
- **Handshake of a server.** `Endpoint::accept` opens the first datagram and
  returns a connection that TLS has not seen yet. The connection's first timeout,
  due at once, or its first event gives TLS the ClientHello. The expensive part
  of accepting is thus in the connection.
- **Sockets.** The I/O layer numbers its sockets (`SocketId`). A received
  datagram brings the number of its socket, and a `Transmit` names the one to
  send from, so an answer leaves from the address that the peer knows. Two
  sockets are two paths.
- **Multiple paths.** If both sides allow it (`TransportConfig::max_paths`), the
  client can open more paths with `Connection::open_path`, and either side can
  abandon one or make it a backup. `Connection` holds the state of the current
  path, and `connection/multipath.rs` that of the others; every call selects the
  path that it is about, so the rest of the connection knows only one.
- **Connection IDs** are random, or come from the `ConnectionIdGenerator` of the
  application, for a load balancer that reads them. All of one endpoint have the
  same length. `Endpoint::renew_ids` has a connection replace those that it
  issued, for example after `Endpoint::set_connection_ids`. `quic_lb::Generator`
  is such a generator for QUIC-LB, and `quic_lb::Decoder` reads its connection
  IDs on a load balancer.
- **Time** enters as `Instant` with every call. `poll_timeout` returns the next
  deadline and `handle_timeout` acts on it.
- **Sending.** `poll_transmit` fills the caller's buffer and returns a
  `Transmit`, which may describe several datagrams of equal size for
  segmentation offload. With `poll_transmit_with`, the I/O layer says for each
  socket how much it takes, so a busy one does not hold up the others.
- **Path state.** `path_stats` describes the path in use, or the one with the
  lowest ID of several: round-trip time, congestion window, pacing rate,
  datagram size and losses.
- **Events.** `poll` returns what the application should know. Stream reads and
  writes return at once and report that they would block.

Decisions that the RFCs leave open:

| Subject | Decision |
|---|---|
| Paths without RFC 10069 | One path in use and one more, which is validated or kept to go back to. |
| Paths with RFC 10069 | Each has its own connection IDs, packet numbers, RTT, congestion control and MTU. At most 64 at a time, whatever `max_paths` says. A server keeps this state from the first genuine packet of a path, before the address is validated: that a client needs the keys, and the limit, bound the memory (§7.1). |
| Choice between paths | The path with the lowest RTT whose window has room carries stream data, then the next. One that is a backup for either side, or whose probe timeout expired, carries none while there is a better one. |
| Failing paths | After a probe timeout, or when it may not send, all that a path has in flight goes over another one too, as soon as one works. The application decides when to abandon a path that once worked; one that never works is abandoned. |
| Abandoned paths | Their unacknowledged data moves to other paths after one probe timeout, or at once if they seem broken. A connection does not abandon its last path that works. |
| Extensions on several paths | A request of ACK Frequency suits the path with the lowest RTT, the smallest window and the least reordering. A datagram of the application waits for a path that carries it, and is dropped if none of those in use does. Receive timestamps are reported per path, in PATH_ACK_RECEIVE_TIMESTAMPS frames. |
| Versions of QUIC | Version 1 by default. `ServerConfig::versions` has the three sets of RFC 9368 §5; a client names its versions and the one it starts in. |
| Changing the version | A server goes on in the first version of its `acceptable` ones that the client offers and that is compatible (RFC 9368 §2.3). If the server does not have the client's version, the client starts again in its best common one, in the same `Connection`. |
| Second attempt after a Version Negotiation packet | It sends no 0-RTT data, so an application hears at most once that its early data is gone |
| Tokens for a client | The application gets them with the version in front, so it need not store that separately. |
| Server connection IDs | At least 8 random bytes. Those that clients invent count only together with their address. |
| Address validation tokens | Encrypted by the application's `AddressTokenKey`. Those from NEW_TOKEN frames work once per endpoint, for the same IP address. A Retry token is bound to address, connection ID and time. |
| Replacing connection IDs | Each new one retires one old one (Retire Prior To), because a peer may give up a path that finds no other at once. Another renewal starts when the peer retired all of the last. |
| QUIC-LB | Draft 22. Nonces count up from a random one if there is a key, and are random otherwise. When they run out, connection IDs are not routable instead of repeated. Without a key or a configuration, a peer gets one connection ID at a time and is asked not to migrate, as the draft recommends. |
| Reset tokens | Looked up through a pseudorandom function, so the time of a lookup tells nothing about them (RFC 9000 §10.3.1). |
| Datagram size | Starts at 1200 bytes. Once the path is validated, probes look for a larger size up to `mtu_discovery` (RFC 8899). If only large packets get lost, the size goes back to 1200 bytes, and the search starts again below the old size once a datagram of 1200 bytes arrives. After three such steps, each within 10 minutes of the one before, it waits for 10 minutes. The I/O layer may report sizes that the system refuses to send (`handle_datagram_too_large`). |
| ICMP messages about the datagram size | Optional: an I/O layer may pass them to `Endpoint::handle_packet_too_big`. They count only if they quote the first bytes of a packet in flight, with 64 bits that are as good as random. They can bound the search or restart it, never raise the size (RFC 8899 §4.6). So who sees the packets of a connection can hold it at 1200 bytes for 10 minutes with one message; losing the large packets would do the same. |
| Packets without keys | 16 are kept until their keys arrive. |
| Clients waiting for a decision, or accepted and waiting for their handshake to start | `max_incoming` of them, and about 16 MiB of their datagrams |
| Large datagrams | Dropped if larger than `max_udp_payload_size` (RFC 9000 §18.2). |
| Full congestion window during the handshake | Handshake data that waits for the window gets a probe timeout as if it were in flight, because the peer may be unable to acknowledge 1-RTT packets before it arrives. |
| Packet numbers | Some 1-RTT numbers are left out to detect acknowledgments of packets that were never sent (RFC 9000 §21.4). |
| QUIC bit | Random in packets to a peer that takes any value, once its transport parameters are there (RFC 9287). A client does not remember it for a later connection, which RFC 9287 §3.1 permits. `TransportConfig::grease_quic_bit` turns all of this off. |
| Spin bit | Off unless `spin_bit` turns it on: a random value per connection ID (RFC 9000 §17.4). When on, one path in eight still has a random value (RFC 9312 §3.8.2). |
| Idle connections | No keep-alive by default. `Connection::idle_timeout` tells the timeout that applies, and `set_keep_alive_interval` changes the keep-alive of one connection (RFC 9308 §3.2, §10). |
| Preferred address | A client probes it once the handshake is confirmed and moves there when it answers. If the client moves meanwhile, it starts the probe again from its new address, once both sides have a connection ID to spare for it. |
| `disable_active_migration` | It covers the address of the handshake only (RFC 9000 §18.2): at the preferred address, a client may change its address, and a server accepts it from any. |
| Clients that move | `Connection::change_local_address` moves at once, without a probe first, because the old path may be gone. It refuses while the server may have no connection ID left to answer with (RFC 9000 §5.1.1), unless the path in use seems dead: three probe timeouts passed. A refusal has an idle path tested with a PING frame. A server whose client replaces its connection IDs gives up the path to fall back to once it does not need it. |
| Order of stream data | The highest priority first. Streams of one priority take turns; those that are not incremental go one after another by ID, and use their turns for the first of them. A write takes its share of the connection's flow control and of `send_window` at once, so data written earlier can hold up a more urgent stream there. |
| Congestion control | `TransportConfig::congestion_control` chooses the algorithm: CUBIC (RFC 9438), the default, NewReno (RFC 9002) or, with the feature `bbr`, BBR (draft-ietf-ccwg-bbr-07). All of them pace, and up to 2 ms of sending may leave at once, so that timers do not limit the rate. |
| CUBIC | HyStart++ (RFC 9406) ends the first slow start. Time in which the application has too little to send does not let the window grow (RFC 9438 §4.2). If all packets whose loss reduced the window arrive after all, the window comes back (RFC 9438 §4.9.2). |
| BBR | As the draft says, except for these: ECN-CE marks count as lost packets, which the draft leaves open. State is saved for late packets once for each recovery period, as the text of §5.5.11 says and not the pseudocode. Data that waits for flow control counts as too little data, like that of a slow application. Up to 2 ms of sending may leave at once, or ten datagrams if that is more, instead of 1 ms or two datagrams. A cycle without a sample of the rate keeps the old one. Networks that hold less than four datagrams are probed as if they held four. |
| ECN | Packets are marked ECT(0) until validation fails (RFC 9000 §13.4). A CE mark counts as a sign of congestion like a loss, but nothing is sent again. |
| Datagrams of the application (RFC 9221) | Received only if `datagram_receive_buffer` says so; when it is full, the oldest are dropped. They share the priorities of streams, and go first at the same priority. The largest one gets a packet for itself: an acknowledgment that is due goes ahead alone, but not twice in a row, and data of streams does not fill its place. A lost datagram is not reported. |
| Stream resets with partial delivery (draft-ietf-quic-reliable-stream-reset) | Announced by default. The application gets exactly the part that the last reset promises, even if more arrived. `reset_at` fails without support of the peer, instead of dropping the promise. |

### Fewer acknowledgments

With the `ack-frequency` feature, an endpoint offers the ACK Frequency extension
(draft-ietf-quic-ack-frequency-14) and does what its peer asks for. It asks its
peer for something only if `TransportConfig::ack_frequency` is set. What the
draft leaves open:

| Subject | Decision |
|---|---|
| What is asked for | The limits of the configuration, but at least two acknowledgments for each congestion window and one for each round trip. |
| When | With the first data after the handshake; again if the values change much, at most once in a round trip; after a loss or a change of the path. |
| Reordering | The peer is told the packet threshold of loss detection, which grows up to 32 when a packet declared lost on this path was only late. While the peer may keep reordering to itself, the time threshold (RFC 9002 §6.1.2) includes its `max_ack_delay`, because it reports a late packet no sooner. |
| IMMEDIATE_ACK | In probes after a timeout, in MTU probes, in a client's first packet after it moved, and when the application asks. |
| After a quiet time | If no acknowledgment was sent for a smoothed round-trip time, the next packet is acknowledged at once. |
| Many gaps | 32 new ranges are acknowledged at once, so that hardly any is forgotten before it was reported. This holds without the extension too. |
| `max_ack_delay` in the PTO | The longest that the peer may use at the moment. It is never left out. |

### When packets arrived

With the `receive-timestamps` feature, an endpoint can ask its peer when each
packet arrived (draft-ietf-quic-receive-ts-04), for example to estimate the
available bandwidth. It asks if `TransportConfig::receive_timestamps` is set, and
gives the answers through `Connection::poll_receive_timestamp`. It answers a peer
that asks unless `TransportConfig::report_receive_timestamps` is off. What the
draft leaves open:

| Subject | Decision |
|---|---|
| Which packets | Ack-eliciting ones only, because a sender need not remember others. |
| Which frames | Those that acknowledge anyway, if they have room for all ranges. No packet is sent just for timestamps, and each one is sent once: if the frame is lost, so are they. |
| Too many timestamps | The newest ones go first. At most 256 wait for the next frame. |
| Basis | When the connection was created, or its first datagram arrived. Timestamps are one unit of the exponent later than they should, which keeps them above the basis and changes no difference. |
| Time of arrival | What the I/O layer tells with `ConnectionEvent::set_received_at`, otherwise the time of the call. A packet from before the basis has no timestamp. |
| Plausibility (§7.3 of the draft) | Each timestamp is compared with an earlier one, for up to 10 seconds with the same. Allowed are 1 ms, one unit of the exponent, and a drift of the clocks of 0.1 %. One that fails is dropped, and those after it are compared with it, so that a clock that jumped costs one timestamp. If the peer's clock is coarser than 1 ms, more are dropped on paths with a short round trip. |
| Memory | The last 1024 acknowledged packets wait for their timestamps, and 1024 timestamps for the application. |

Congestion control does not use the timestamps.

### Applicability and manageability

RFC 9308 and RFC 9312 set no requirements of their own. They tell applications
and networks what to expect of QUIC. The transport was checked against them:

| Guidance | In the transport |
|---|---|
| 0-RTT data can be replayed (RFC 9308 §3.1) | A client sends it only with a session that offers it. What a server reads while `Connection::is_handshaking` may be a replay; whether to act on it is for the application to decide. |
| Flow control deadlocks (RFC 9308 §4.4) | What the application reads makes room again, in the stream and in the connection, and the peer learns of it in steps of a quarter of the window. A message larger than `stream_receive_window` must be read in parts. |
| Graceful termination (RFC 9308 §4.5, §10) | Not part of QUIC. The application protocol needs its own, as HTTP/3 has GOAWAY. |
| Errors (RFC 9308 §6) | Transport errors, application errors of a connection and those of a stream are kept apart, and a stateless reset is an error without a code. |
| Source ports (RFC 9308 §8.1) | The I/O layer binds the sockets. |
| Migration (RFC 9308 §9, RFC 9312 §2.6) | Connection IDs have 8 bytes by default, so a connection survives another NAT binding. An endpoint with an empty connection ID does not. |
| Linkability (RFC 9308 §11.2) | Each path has another connection ID, unless a NAT changed the address and the client does not know. |
| Differentiated services (RFC 9308 §12) | One code point for a connection. The transport sets only the ECN field. |
| Server name (RFC 9312 §3.4) | Visible to the network unless TLS encrypts the ClientHello. |
| Round-trip time (RFC 9312 §3.8) | Visible in the handshake, and with `spin_bit` later too. |
| Path MTU (RFC 9312 §4.10) | Probes find it. An ICMP message counts only if it quotes a packet in flight. |

## Logs of connections

With the feature `qlog`, a connection can log what it does in the qlog format.
The three qlog documents are drafts, and this follows their draft 16
(`draft-ietf-quic-qlog-main-schema`, `-quic-events`, `-h3-events`). The logs name
the draft in their event schemas, and change with the documents.

- **Opt-in.** `EndpointConfig::qlog` turns logging on for the connections of an
  endpoint, because a server's connection starts to log before the application
  gets it. `Connection::stop_qlog` ends it for one connection. Without the
  feature, the transport has no logging code.
- **Output.** `Connection::take_qlog` hands out finished records, JSON text
  sequences with one trace for each connection. The core opens no file;
  `qlog_file_name` suggests a name. The group ID is the client's first Destination
  Connection ID, so the logs of both sides can be matched. If a client starts
  again after a Version Negotiation packet, its log keeps the ID of the first
  attempt. The server's log has that of the second one, which is in both logs as
  the `original_destination_connection_id` that the server declares.
- **Bounds.** A connection keeps `max_buffer` bytes until they are taken. Then it
  leaves events out, and a `loglevel:warning` tells how many.
- **Privacy.** The transport logs no keys and no content of packets or streams.
  Addresses and tokens are left out unless the configuration asks for them.
  Connection IDs, times, sizes and close reasons are always there, so a log is
  still for diagnostics and not for everyone.
- **Other layers** add their events to the same log through `Connection::qlog`,
  or `Connection::undated_qlog` if they do not know the time.
- **HTTP/3** does so with the feature `qlog` of `bluequic-http3`: settings, stream
  types, frames, priorities and what became of pushes. It finds the log through
  `Transport::qlog`, so whoever drives the connection has nothing to do for it but
  to name `http3::qlog::HTTP3_SCHEMA` in the configuration. The values of fields
  are left out unless `application_data` is set, and those marked as sensitive
  always. Capsules and HTTP datagrams have events in the draft, but do not exist
  here.

Most events are changes of a state that the connection has anyway. The end of
each public call finds them by comparing that state with what the log told last,
so the state machines do not know about qlog. What leaves no state behind is
logged where it happens: packets and what became of them, what streams and
datagrams did, the peer's parameters, and why the connection ended. Calls for
streams and datagrams do not tell the time, so their events get that of the next
call that does.

The documents have no words for some extensions. What a log says about them is
still valid under the schema or uses its points for additions:

- Frames without a name there, such as those of RFC 10069 and ACK_FREQUENCY, are
  `unknown` frames with their type and bytes. A PATH_NEW_CONNECTION_ID frame shows
  its length only, because it holds a stateless reset token. Transport parameters
  without a name are `unknown_parameters`.
- Each path has packet numbers, loss recovery and congestion control of its own,
  and events that the documents tie to no path are about one of them. So they have
  the field `tuple` too, unless its addresses are still those of the handshake,
  and `tuple_assigned` has the field `path_id` for paths other than path 0.
- The states of congestion control are those of its algorithm: HyStart++ adds
  `conservative_slow_start`, and BBR has the states of its draft.

A client that starts again in another version after a Version Negotiation packet
goes on in the same log.

## The Tokio I/O layer

An `Endpoint` binds a socket and has a task that receives for all of its
connections. Each connection has a task of its own, which feeds its state machine,
sends, and runs its timers. The two tasks exchange events through queues, and
handles (`Connection`, `SendStream`, `RecvStream`) call the state machine under a
lock that nobody holds while waiting.

- **Bounds.** 256 datagrams wait for a connection's task; more are dropped, as
  on a congested network. `ServerConfig::max_incoming` bounds the attempts that
  are undecided or whose handshake has not started. Neither task handles more
  than a fixed number of datagrams before it lets others run.
- **Accepting.** `Incoming::accept` only checks the client's first packet. The
  task of the new connection reads the ClientHello and computes the server's
  first flight, with the signature of its certificate, outside the lock of the
  endpoint. So the endpoint receives meanwhile, and handshakes use as many
  threads as the runtime has. A signature still occupies its thread, so many new
  clients at once can delay established connections; `max_incoming` bounds how
  many signatures wait. A server under load can have clients prove their address
  first (`Incoming::retry`).
- **Pacing.** The transport names the time of the next datagram as one of its
  deadlines. Tokio's timers count milliseconds and wake up to two late, so the
  transport saves up at least that much sending time. A send operation takes
  at most 16 datagrams, and no more than fit into one UDP payload.
- **Datagram size.** If the network device refuses a datagram for its size, the
  transport learns that at once and lowers its limit. Data in it is lost, and
  loss detection treats it as any other loss. ICMP messages are not used, because
  anyone can forge them (RFC 8899 §4.6 leaves them optional): probes and losses
  tell the rest. So a connected socket is refused, for which the system reports
  them as errors.
- **End.** A connection closes with code 0, or H3_NO_ERROR if HTTP/3 runs, when
  the last handle and stream are dropped. Data not delivered yet is lost then,
  so an application waits for `SendStream::delivered` or for the peer.
  `Endpoint::wait_idle` waits until closed connections have answered late
  packets.
- **Streams.** A `SendStream` dropped before `finish` is reset, so a cancelled
  sender does not pass for a complete one. A dropped `RecvStream` asks the peer
  to stop.
- **Partial delivery.** `SendStream::reset_at` resets a stream but still delivers
  its beginning. Without the support of the peer it fails and changes nothing, so
  nobody relies on a delivery that will not happen. `SendStream::delivered` waits
  until the peer has that part.
- **Datagrams of the application.** `Connection::send_datagram` waits while the
  queue is full, and during the handshake until it is known whether the peer
  receives datagrams; `try_send_datagram` does not wait. When there is
  room, the call that waits longest tries first, so small datagrams do not keep a
  large one waiting. A call whose future is not polled holds up no other. Each
  datagram that arrives goes to one caller of `read_datagram`. Nobody has to call
  it: the queue is bounded, and the oldest datagrams are dropped.
- **0-RTT.** `Connecting::into_early` gives the connection before its handshake
  completes. If the server refuses 0-RTT, the streams opened before fail with
  `ZeroRttRejected`, and their handles cannot reach new streams with the same
  IDs.
- **Versions.** `Incoming::version` is the version of QUIC that a client starts
  in, and `Connection::version` the one in use, which is final once the handshake
  is complete. If a client has to start again in another version, its handles
  stay the same, but streams opened for 0-RTT fail as if the server had refused
  it, datagrams sent before are lost, and the `SessionDriver` gets a new session.
- **TLS.** A `SessionDriver` answers what a session waits for. With the `tls`
  feature the default one is `RevocationAnswers`, `Connection::with_tls` reads
  what TLS negotiated. The connection's task also runs the future of a
  `ServerConfigChooser`, whatever the driver. A failure of TLS on this side is a
  `ConnectionError::Tls` with the browntls error. The peer gets only the alert.
- **Extended Key Update.** The transport decides and times everything, so the
  I/O layer has no task or timer for it. `Connection::keys_updated` takes the
  generation that the application knows and waits for a later one, so none is
  missed between two calls. The key exchange is computed in the connection's
  task or in the call of `update_keys`, under the lock of the connection.
- **ACK Frequency** (feature `ack-frequency`). `Connection::set_ack_frequency`
  and `request_immediate_ack` ask for acknowledgments. An endpoint offers its
  peers no `min_ack_delay` below 1 ms, whatever the configuration says, because
  Tokio's timers are no finer.
- **Receive Timestamps** (feature `receive-timestamps`).
  `Connection::receive_timestamps` waits for what the peer tells. What this side
  tells is when the kernel got a packet (`SO_TIMESTAMPNS`), where the socket
  reports it, and otherwise when the endpoint's task received it. The kernel
  stamps with the time of day, so a time from before the socket was last empty
  is not used: someone set the clock. Datagrams that the kernel coalesced have
  one time.
- **qlog.** With the `qlog` feature, `EndpointBuilder::qlog` names an output for
  the traces that the transport records (`bluequic_tokio::qlog`). `QlogDir`
  makes a file for each connection; a `TraceOutput` can open any `AsyncWrite`, or
  decline a connection. The connection's task takes the records from the
  transport and writes them outside the lock, so a slow output delays nothing:
  events wait in the bounded buffers of the task and the transport, and the
  trace tells how many were left out. After an error, the connection goes on
  without a trace. A connection that ended waits up to five seconds for the rest
  to be written, and `Endpoint::wait_idle` waits with it, unless the endpoint
  ended because its socket failed.
  - The application must ask for traces. `QlogDir::from_env` reads `QLOGDIR`,
    but nothing calls it by itself. `QLOGFILE`, which is optional, is not
    supported: a file has one vantage point, and an endpoint can be both client
    and server.
  - File names contain a random number, because clients choose the Original
    Destination Connection ID. Only their owner can read the files.

- **Connection IDs.** `Endpoint::set_connection_ids` replaces the generator of a
  running endpoint, for example when the configuration of the load balancer
  changes. The endpoint's task then has its connections renew theirs, 32 every
  10 ms.

- **Several paths** (RFC 10069). `Connection::open_path` opens one from another
  socket of the endpoint and resolves when it works; dropped before, it gives the
  path up. A `Path` closes it, sets its preference and waits for its end. Neither
  a `Path` nor `PathEvents` keeps the connection open. If a socket is busy, only
  its paths wait. If one fails, its paths are abandoned as soon as another
  works.

An endpoint follows peers that move, and has sockets of four kinds:

| Socket | Receives for | Closes |
|---|---|---|
| Main | All connections; new ones start and arrive here | When `Endpoint::rebind` puts another one in its place, it becomes an old one |
| Built in (`EndpointBuilder::add_socket`) | A server's preferred address; clients can connect here too | With the endpoint |
| Added (`Endpoint::add_socket`) | Connections and paths that start or arrive here, for example over a second network of the device | When it fails; `LocalSocket::retire` makes it an old one |
| Old | The connections and undecided attempts that still need it, for three probe timeouts also those that closed a path here; new attempts are refused | When none is left |

- **Moving.** After `rebind`, connections that this side started go on from the
  new socket once their handshake is confirmed. The old one still receives for
  them until something arrives at the new one. Connections that this side
  accepted stay, because the address of a server does not change (RFC 9000 §9),
  and so do those to a server that forbids moving or has no connection IDs.
  Each move takes a connection ID on both sides. A connection that moves again
  too soon waits at its socket for new ones, or until that socket seems dead. If
  the server has none left by then, the connection is lost. With several paths,
  each one has its own connection IDs and moves on its own.
  Connections and paths from an added socket stay there, unless it was closed.
- **Failure.** If the main or a built-in socket keeps failing, the endpoint ends.
  If an added or old one does, only the connections that cannot move away from it
  are lost, by their idle timeout.
- **Preferred address.** The application names it in
  `ServerConfig::preferred_address`, because the endpoint cannot tell the
  public address of a socket. One socket will do if it receives for both
  addresses. With `ServerConfig::migration` off, it must also tell which of
  them a datagram was sent to, or not report local addresses at all.

### HTTP/3 clients and servers

`bluequic_tokio::http3` runs the state machine of `bluequic-http3` over a
`Connection`. It has no task of its own: the state machine is behind the lock
of the connection, whose task passes it the events of streams.

- **Handles.** A `Client` sends requests, a `Server` accepts them. Each exchange
  has a `MessageSender` and a `MessageReceiver`, which do not depend on each
  other. They read and write the stream themselves, so a receiver that does not
  read holds up only its own message.
- **Accepting.** `Server::accept` returns before the header section arrived. The
  application receives it in a task of its own, so that a slow client does not
  hold up its other requests.
- **Unfinished work.** A dropped sender resets its message, so that it does not
  pass for complete. A dropped `IncomingRequest` tells the client that nothing
  was processed (H3_REQUEST_REJECTED). A dropped receiver stops the peer; a
  server does so without an error, because its response still counts.
- **End.** `shutdown` announces the end with GOAWAY, waits until every message
  ended and closes. A server takes requests for two round trips more, as they may
  have been sent before the announcement arrived. Without `shutdown`, the
  connection closes with the last handle, and what was not delivered by then is
  lost.
- **Streams.** HTTP/3 has every stream that the peer opens. The application can
  open others for extensions, which HTTP/3 leaves alone.
- **0-RTT.** If the server refuses it or the client starts again in another
  version of QUIC, the server has seen nothing of HTTP/3 either. All handles of
  the `Client` fail then, and the application starts a new one on the same
  connection.

### Datagram sockets

`bluequic_tokio::socket` is the datagram layer. `DatagramSocket` is the trait an
endpoint sends and receives through; a test or another datagram service can
implement it. `UdpSocket` implements it for Tokio's socket.

| | Linux | Other systems |
|---|---|---|
| ECN field (RFC 9000 §13.4) | Read and set for each datagram | Not available: received datagrams report none, sent ones are Not-ECT |
| DSCP | What the application gave the socket before the endpoint took it (RFC 3168 §5) | Left to the system |
| Local address of a datagram | Read and set | Not available |
| Time a datagram waited in the socket | Read with the feature `receive-timestamps`; one value for a batch | Not available |
| Don't Fragment (RFC 9000 §14) | Set | Not set; `may_fragment` tells the transport not to probe the path MTU |
| Datagram larger than the network device takes | Reported as `DatagramTooLarge` | An ordinary error |
| Segmentation offload | Both directions; sending falls back to single datagrams where the device refuses it | None |

CI runs on Linux only. Three rules hold for every implementation:

- A send error other than `WouldBlock` concerns the datagrams sent, not the
  endpoint. The transport's loss detection handles them as lost.
- Errors that an ICMP message can cause never end the endpoint, because anyone
  can forge one.
- An IPv4 peer has an IPv4 address, also on a dual-stack IPv6 socket, so one
  peer has one address. Whether a socket bound to `[::]` is dual-stack is the
  default of the system (not on Windows), unless the application set the option.

An empty datagram is discarded, since no QUIC packet is empty, and so is one cut
short.

## HTTP/3

`bluequic-http3` is a state machine next to the `Connection` of the transport.
It does not own that connection: each call that may read or write streams takes
it as a `Transport`, a trait that `bluequic_core::Connection` implements. The
I/O layer keeps both behind one lock and passes the `StreamEvent` values of the
transport on.

- **Receiving.** The application pulls a message from its stream part by part:
  header section, content, trailer section, end. Content goes from the transport
  into the caller's buffer, so flow control follows what the application reads,
  and a peer cannot make this side store more than the limits in `Config`.
- **Sending.** Each stream blocks on its own. Header sections are accepted
  whole; content only as far as the transport takes it.
- **Errors.** A connection error is the event `Failed`, the last one, with the
  code to close the QUIC connection with. The I/O layer closes it, because
  closing needs the time. Stream errors are return values.
- **Limits.** A HEADERS frame is refused by its length before it is stored, and
  buffers grow with what arrives, not with what a frame announces. A control
  frame above 16 KiB, or a peer that lets more than 64 KiB of QPACK decoder
  instructions wait, ends the connection.
- **Shutdown.** `announce_shutdown` tells the client to stop, `shutdown` refuses
  what arrives from then on. A client learns which of its requests the server
  did not process, and can send them on another connection.
- **Priorities.** A response has the priority of the `priority` field of its
  request, which a PRIORITY_UPDATE frame, the server's application and the
  `priority` field of the response can change. The latest one counts, but the
  header field of the request never replaces an update that overtook it. The
  urgency becomes the priority of the stream in the transport. There, responses
  of one urgency take turns, and those that are not incremental hand their turn
  to the first of them. An invalid value is ignored. Tunnels always share the
  bandwidth.
- **Server push.** The client permits pushes by their highest ID; the default
  is none. A promise reaches the application on its request stream, the response
  on a stream of its own, in either order. The state machine cancels promises
  that a server must not make, but only the application can tell whether the
  server is authoritative for the promised request.
- **Messages.** `Request`, `Response` and `Fields` hold only what may be sent.
  The rules of RFC 9114 §4 apply to both directions, so a malformed message
  neither leaves nor arrives. The content is not checked beyond its length.
- **QPACK.** The encoder inserts a line only if the peer can take the whole
  instruction at once, so that no instruction waits for flow control (RFC 9204
  §2.1.3). It refers to entries that may not have arrived only on as many
  streams as the peer lets block. The oldest quarter of its table gets no new
  references and is copied instead when it is needed, so that there is always
  something to evict. Fields marked as sensitive, `authorization`,
  `proxy-authorization` and cookies under 20 bytes never enter a table. Entries
  of all other requests on the connection share one, which
  `Config::qpack_encoder_capacity` can turn off.

## Standards baseline

Where two RFCs conflict, the most recent one applies. Verified RFC errata, as
of 2026-12-27, apply too, as do errata held for an update where they resolve a
contradiction.

| Subject | Rule that applies |
|---|---|
| Version negotiation | RFC 9368, which updates RFC 8999: the `version_information` transport parameter and its downgrade checks. |
| Tokens | Tied to the QUIC version of the connection they are from (RFC 9369 §5) |
| TLS 1.3 | RFC 9846, which obsoletes RFC 8446, the version RFC 9001 cites. |
| Sequence number of the first NEW_CONNECTION_ID | 2 if `preferred_address` was sent, otherwise 1 (RFC 9000 erratum 6811) |
| Unreadable tokens | Only a token recognisable as a Retry token is an INVALID_TOKEN error; any other is ignored (RFC 9000 erratum 7861) |
| CONNECTION_CLOSE and congestion control | Packets with only ACK and CONNECTION_CLOSE frames do not count as in flight (RFC 9000 erratum 8240) |
| RETIRE_CONNECTION_ID | Permitted in 1-RTT packets only (RFC 9000 erratum 7365) |
| Packet number length | `floor(min_bits / 8) + 1` bytes (RFC 9000 erratum 9281) |
| Initial packets in small datagrams | Discarded, and the connection does not close (RFC 9000 erratum 9282) |
| PATH_CHALLENGE floods | Queued responses are bounded (RFC 9000 erratum 8875) |
| Skipping path validation | Only for addresses validated recently (RFC 9000 erratum 9283) |
| RTT variance | Computed before `smoothed_rtt` changes (RFC 9002 erratum 7539) |
| Congestion control | RFC 9438 (CUBIC) is newer than RFC 9002, whose algorithm stays available as NewReno. |
| Smallest congestion window | With CUBIC, one datagram after an ECN-CE mark and two after a loss (RFC 9438 §4.6). If marks go on at one datagram, the next one waits for a probe timeout, twice as long each time (RFC 3168 §6.1.2). NewReno keeps two (RFC 9002 §7.2). |
| Growth of the CUBIC window | By the acknowledged part of the window, however many packets an ACK frame acknowledges (RFC 9438 erratum 9186, reported) |
| ECN on packets with only ACK frames | Marked as well: RFC 9000 §13.4 permits it and is newer than RFC 3168 §6.1.4. |
| Datagram size and congestion window | A new size changes the initial window (RFC 9002 §7.2, newer than RFC 8899 §3). |
| `:path` in HTTP/3 | May start with two slashes (RFC 9114 erratum 7014) |
| GOAWAY outside the control stream | An error for servers too (RFC 9114 erratum 7780) |
| QPACK static table | Entries 73 and 74 stay as published. Erratum 7277 calls their values invalid for CORS, but both sides must have the same table. |
| Structured fields | RFC 9651, which obsoletes RFC 8941, the version RFC 9218 cites |
| Loss timer selection | Spaces without a loss time do not take part (RFC 9002 erratum 9169) |

## Status

| Part | State |
|---|---|
| Crate layout, features, `crypto` traits, `testing` session | Implemented |
| Packets, frames, transport parameters | Codecs implemented |
| QUIC version 2 (RFC 9369) | Implemented; off by default. `bluequic-tls` binds TLS tickets to the version that the server chose (§5). |
| Version negotiation (RFC 9368) | Implemented, compatible and incompatible; tested with browntls sessions, also with Encrypted Client Hello, on a simulated network, and once by hand with aioquic 1.10.0 over loopback |
| Greasing the QUIC bit (RFC 9287) | Implemented |
| Streams, flow control, connection IDs | Implemented |
| Datagrams (RFC 9221) | Implemented in `bluequic-core` and `bluequic-tokio`; tested on a simulated network, and by hand against quinn 0.11 over loopback |
| Stream resets with partial delivery (draft-ietf-quic-reliable-stream-reset) | Implemented in `bluequic-core` and `bluequic-tokio` after version 11 of the draft; tested on a simulated network, only between bluequic endpoints |
| Loss detection, pacing, ECN validation, ACK generation | Implemented |
| CUBIC with HyStart++, NewReno | Implemented; tested on a simulated link that queues, drops and marks datagrams |
| BBR (`bbr`) | Implemented as an experiment; tested like CUBIC, with one connection on the link |
| Packet protection state (`PacketProtection`) | Implemented |
| Extended Key Update (`extended-key-update`) | Implemented in `bluequic-core` and `bluequic-tls` after draft-ietf-quic-extended-key-update-03; tested with the `testing` session and with browntls on a simulated network, also through `bluequic-tokio`. browntls uses provisional code points; not tested with another implementation |
| Connection IDs from a generator, and replacing them | Implemented; tested on a simulated network |
| Connection IDs for load balancers (QUIC-LB, `quic-lb`) | Implemented; tested with the vectors of the draft and on a simulated network. No load balancer is included; tests simulate one with two Tokio servers, also for several paths |
| Multiple paths (RFC 10069) | Implemented; tested on simulated networks and over loopback, with browntls and with the `testing` session. Not yet tested with another implementation |
| Endpoint and connection: handshake, 0-RTT, Retry, migration, preferred address, datagram size (RFC 8899), stateless reset | Implemented; tested on a simulated network, and once by hand with quinn 0.11 over loopback |
| Logs in the qlog format | The format, and the events of a connection's start, versions, parameters, state and end, of packets and their frames, keys, loss recovery, congestion control, streams, datagrams, timers and paths. Also the settings, streams, frames, priorities and pushes of HTTP/3. Its error codes are logged as numbers. |
| Writing qlog traces in `bluequic-tokio` | Implemented; one file for each connection, or an output of the application |
| browntls session, reset tokens and address validation tokens | Implemented |
| ACK Frequency (draft-ietf-quic-ack-frequency-14) | Implemented; tested on a simulated network between bluequic endpoints only |
| Receive Timestamps (draft-ietf-quic-receive-ts-04) | Implemented; tested on a simulated network, and with the kernel's times on loopback, between bluequic endpoints only |
| Certificate compression (RFC 8879) with titanium-press | Implemented; an application adds it to its browntls configuration |
| Tokio datagram sockets | Implemented |
| Congestion control and datagram size with Tokio's timers and sockets | Implemented; tested on a simulated network, and by hand between Linux network namespaces with a small MTU and a slow link |
| Moving an endpoint to another socket, a socket for the preferred address, sockets added while the endpoint runs | Implemented; tested on a simulated network and on loopback |
| Tokio endpoints, connections and streams | Implemented; tested on a simulated network and on loopback, there also by hand against quinn 0.11 |
| Certificate status lookups (`ocsp`) | Implemented; tested in [Docker](../tests/e2e/README.md) against the OCSP responders of OpenSSL and cfssl |
| TLS failures and session data in `bluequic-tokio` | Implemented |
| Choosing a server's TLS configuration by ClientHello | Implemented; with Encrypted Client Hello the choice sees the outer ClientHello |
| HTTP/3: requests, responses, QPACK, graceful shutdown, priorities, server push | State machine implemented; tested over a transport in memory and over `bluequic-core` on a simulated network |
| HTTP/3 clients and servers on Tokio | Implemented; tested on a simulated network and on loopback, there also by hand against h3 0.0.9 and aioquic 1.10.0, both of which permitted no QPACK dynamic table |
