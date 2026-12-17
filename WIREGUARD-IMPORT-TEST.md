# v0.18.4 Test Notes

**Test on a non-production host first.** Import creates and configures a Linux WireGuard interface and may change routes. Back up existing configuration before testing.

- Full import accepts `[Interface] PrivateKey, Address, ListenPort, MTU` and `[Peer] PublicKey, AllowedIPs, Endpoint, PersistentKeepalive`.
- Peer-only import accepts exactly one `[Peer]` and refuses a local `[Interface] PrivateKey`.
- `PresharedKey`, hooks (`PostUp`, `PostDown`, etc.), `Table`, and unknown directives are rejected. This is intentional: unsupported directives must not be silently dropped.
- Imported AllowedIPs configure cryptokey routing. The import does not automatically create default routes or set system DNS. Configure routing/access policies separately after import.
- Key material is transmitted over the authenticated application API and stored with the existing DRM state; use HTTPS and protect backups.
- This is a **test release**, not yet approved for production.
