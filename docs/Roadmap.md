# Roadmap

## Present foundation

The workspace has the crate layout, the features and the interface between the
transport and TLS described in the [architecture](Architecture.md). Its
[status table](Architecture.md#status) lists what is implemented. Repository
checks and native Linux CI do not establish QUIC correctness, and no
interoperability, performance, or production claims follow from them.

## Design before implementation

Design an independent QUIC implementation with browntls providing TLS integration.
Before adding it as a dependency, qualify an immutable upstream revision or
reviewed release.

QUIC version 1, Tokio as the first runtime, and a `no_std` core with `alloc` are
selected. The public API of endpoints and connections, platform support and
resource limits remain to be decided with their implementation. No kernel
integration or HTTP/3 support is selected.

## Implementation prerequisites

Define trust boundaries and resource budgets before exposing packet parsing or
transport state. Include regression and negative tests for each implemented
behavior, protocol test vectors where applicable, deterministic time and loss
scenarios, and fuzzing for untrusted parsing and state transitions. Establish
interoperability and platform qualification before claiming support.

Independent review, dependency admission, security assessment, and the
[release prerequisites](Maintenance.md#release-prerequisites) apply as those
surfaces are introduced. No delivery dates or compatibility guarantees are set.
