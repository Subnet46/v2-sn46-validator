`spec-497.scale`: runtime metadata V16 of node-subtensor spec 497, as subxt fetches it
(`state_call Metadata_metadata_at_version(16)`, the `OpaqueMetadata` bytes without the option and
length prefix), from `ghcr.io/raofoundation/subtensor-localnet@sha256:f77a3fab...` on 30 Nov 2026.
Not `state_getMetadata`: that serves V14, whose hash differs, so the start-up check would refuse a
node running exactly this runtime.
