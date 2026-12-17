## v0.18.4 Test — WireGuard import and applying overlay
- Import a full wg-quick `.conf` into a new, separately named WireGuard interface (private key, addresses, peers).
- Import a `[Peer]` configuration into an existing DRM-managed interface without changing its private key.
- Manual remote peer PublicKey input, alongside existing generated-key workflow.
- Blocking English progress overlay for configuration mutations.
- Reject unsupported hooks and preshared keys rather than silently ignoring them.
- Fix sidebar version display.

# Changelog

## v0.18.3 — Version Check fix

- Fixed the installed-version display in the GitHub update notification.
- The backend now reads the installed version from its own `package.json` instead of a hard-coded constant.
- Updated backend and frontend package versions to `0.18.3`.
- No intended changes to firewall, routing, IPv4/IPv6 configuration, or the Host Network Agent.

**Validation:** Source and ZIP integrity checked; Docker/CI builds and live deployment remain to be tested.


## v0.18.2 — Stable (Host Network Agent monitoring)

- Added a backend endpoint for checking Host Network Agent availability.
- Added automatic Agent Online / Offline status monitoring in Interfaces → Host interfaces (10-second polling).
- Added an informative warning and host-agent installation command when the agent is unavailable.
- Prevented host-interface network changes while the agent is offline.
- Preserved the v0.18.1 Firewall → All Firewall Rules table alignment fix.
- Excluded the experimental v0.18.1 DNS Display Test changes.
- No intended changes to the host network agent's network configuration logic.

**Validation:** The user confirmed that the v0.18.2 Agent Monitor Test build works on their test server. A fresh independent Docker build and complete regression suite were not performed for this repackaging.

## v0.18.1 — GHCR distribution and version check

- Added GitHub Releases version checking.
- Added GitHub Actions for publishing backend and frontend images to GHCR.
- Added `latest` and versioned image support via Docker Compose.
- Corrected Firewall rule table column alignment in the subsequent v0.18.1 fix baseline.

## v0.18.0 — Stable

- Consolidated the user-tested IPv4/IPv6 DHCP, DNS and host-interface baseline.
- Includes dual-stack networking, NAT, routing, firewall and WireGuard functionality.
