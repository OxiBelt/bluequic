# Using QUIC through bluequic

RFC 9308 tells applications what to consider when they use QUIC, and RFC 9312
tells network operators what they can see of it. This document says which part
of bluequic each subject concerns, and what remains for the application. Names
are those of `bluequic-tokio`, the I/O layer, and of the configuration in
`bluequic-core`. The architecture tells
[how the transport follows both](Architecture.md#applicability-and-manageability).

## What an application decides

| Subject | RFC 9308 | In bluequic |
|---|---|---|
| Fallback | §2 | [Left to the application](#fallback) |
| 0-RTT | §3.1 | Only through `Connecting::into_early`. Early data can be replayed, so send only what is harmless twice. On a server, `Connection::is_connected` tells whether the handshake completed. Data that arrived before may be a replay, and a client with a certificate has not proved who it is. |
| Idle connections | §3.2, §10 | [Timeout and keep-alive](#idle-connections) |
| Streams | §4 | `StreamId` tells who opened a stream, and whether it goes both ways. Do not guess the ID of a stream that is not open yet. |
| Priorities | §4.2 | `SendStream::set_priority`. Lost data goes out again with the priority of its stream. |
| Flow control | §4.4 | Reading from a stream permits the peer to send more. A message larger than `stream_receive_window` must be read in parts, or both sides wait forever. The same holds for streams that wait for each other within `receive_window`. |
| Stream limits | §4.5 | `max_concurrent_bidi_streams` and `max_concurrent_uni_streams` stay the same for the life of a connection. To end one gracefully, the application protocol needs a message for it, such as GOAWAY in HTTP/3. |
| Latency | §5 | Written data is sent as soon as congestion control permits. There is no delay to fill packets, so write small pieces together. |
| Errors | §6 | `Connection::close`, `SendStream::reset` and `RecvStream::stop` take codes of the application. `ConnectionError` keeps those of the peer's application apart from transport errors, timeouts and stateless resets. |
| Ports | §8 | [Choice of the port](#ports) |
| Migration | §9 | On by default. `Endpoint::rebind` moves a client; `ServerConfig::migration` forbids it to clients. It needs connection IDs: do not set `connection_id_len` to zero where a peer may be behind a NAT. |
| End of a connection | §10 | `Connection::close` discards what was not delivered. Finish the streams and wait for `SendStream::delivered` first, and for `Endpoint::wait_idle` before the process ends. |
| Load balancers | §11.1 | By default connection IDs are random, so a load balancer cannot read from them which server has a connection, and has to route by address. Clients that move then reach another server. With the feature `quic-lb`, a generator for `Endpoint::set_connection_ids` makes IDs that a load balancer can read (`bluequic::quic_lb`). In both cases, servers behind one address share the reset and token keys (RFC 9000 §8.1.3, §10.3). |
| Quality of service | §12 | [One DSCP for a path](#quality-of-service) |
| Datagrams | §15 | `Connection::send_datagram`, if the peer sets `datagram_receive_buffer`. Lost datagrams are not sent again, and congestion control applies to them as well. |

### Fallback

Some networks block UDP. A connection attempt then fails with `TimedOut`, but
only after `max_idle_timeout`, 30 seconds by default, and never without one. An
application that can use TCP instead should put a shorter limit around the
`Connecting` future, for example with `tokio::time::timeout`; dropping the
future ends the attempt. The replacement must protect data as well as QUIC does:
TLS over TCP, in version 1.3 if possible, and an error rather than cleartext.

### Idle connections

A connection ends after the shorter of both sides' `max_idle_timeout` without a
packet. `Connection::idle_timeout` tells which one applies.

A NAT or a firewall may forget the connection earlier, often after 30 seconds. A
client that sends again is recognised by its connection ID, unless a load
balancer looks at its address, but a server can no longer reach a silent
client. The choices are:

- Do nothing, if the application is never idle for long or the client is always
  the one to speak first.
- Send keep-alives, on one side only. `keep_alive_interval` sets this for a
  whole connection. `Connection::set_keep_alive_interval` turns it on and off,
  so that a connection is kept alive only while an answer is expected. It must
  be below the idle timeout. Less than 30 seconds can cost a mobile device much
  energy, so raise `max_idle_timeout` on both sides along with it. A connection
  with several paths sends its keep-alives on one of them only.
- Let the connection end and start another one, with 0-RTT where that is safe.

### Ports

Port 0 lets the system choose, which is right for clients. An application that
chooses itself should avoid the ports of protocols that attackers use for
reflection, because networks block them: 53, 123, 1900, 5353 and 11211 among
others. The range from 49152 to 65535 has none of these. A server needs no
particular port; one that also serves TCP normally uses the same number.

### Quality of service

All packets of a path should have one DSCP, because they share one congestion
controller. Set it as an option of the socket and hand that socket to the
endpoint with `UdpSocket::from_std` and `EndpointBuilder::start`. It then holds
for everything that the endpoint sends from this socket. Traffic that needs
another treatment needs another connection, from another endpoint.

## What the network sees

| Subject | RFC 9312 | In bluequic |
|---|---|---|
| Telling QUIC from other protocols | §3.1 | The second highest bit of a packet is not always 1: peers that permit it get both values (RFC 9287), unless `grease_quic_bit` is off. |
| Server name and application protocol | §3.4 | Anyone on the path can read them from the ClientHello, unless it is encrypted (ECH). |
| Linking the paths of a client that moves | §3.5 | A client that moves on purpose uses a new connection ID. |
| End of a connection | §3.6 | Not visible. State on the path ends by timeout only. |
| Round-trip time | §3.8 | Visible during the handshake, and later only if both sides turn on `spin_bit`, which is off by default. |
| ICMP messages | §4.9 | They never end an endpoint, because anyone can forge them, and do not lower the packet size. |
| Path MTU | §4.10 | Probed with packets that must not be fragmented, up to `mtu_discovery`. |

Operators who need more than that can record
[qlog traces](Architecture.md#the-tokio-io-layer) at an endpoint.
