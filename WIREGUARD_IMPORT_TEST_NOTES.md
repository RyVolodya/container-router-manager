# WireGuard import regression test — v0.18.4 test patch

## Full configuration import

- Import a `.conf` containing `[Interface] PrivateKey`, `Address`, and `[Peer] PublicKey`, `Endpoint`, `AllowedIPs`.
- Confirm the new interface has the exact Address using `ip -br addr show <interface>`.
- Confirm `wg show <interface> public-key` matches the public key locally derived from the source PrivateKey. Never paste or publish private keys.
- Confirm peer endpoint and AllowedIPs with `wg show <interface>`; generate traffic or configure PersistentKeepalive to initiate a handshake.
- Verify imported peer is marked IMPORTED and does not show Client config / QR.
- Use Export interface config (administrator only), confirm the security prompt, and verify the output contains the interface's own PrivateKey and Address plus remote peer PublicKey and AllowedIPs. Treat the export as a secret.
- Recreate backend and check the interface is restored. Existing WireGuard interfaces must not change.

## Peer import

- Import a single `[Peer]` section into an existing interface.
- Confirm existing interface public key remains unchanged.
- Confirm imported peer is marked IMPORTED and does not show Client config / QR.
- Confirm DRM-generated clients with a stored client private key still show Client config / QR.

## Safety

- No automatic default route is added for `AllowedIPs = 0.0.0.0/0`.
- No `PostUp`/`PostDown` scripts are executed.
- Export requires administrator authentication and returns `Cache-Control: no-store`.
- This test package has not been validated by a complete Docker build or runtime VPN test.
