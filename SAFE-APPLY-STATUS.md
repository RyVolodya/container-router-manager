# v0.18.5 Safe Apply — PARTIAL DEVELOPMENT BUILD (NOT READY FOR NETWORK TESTS)

## Implemented in this source archive
- IPv4 and IPv6 interface confirmation window changed to 90 seconds.
- IPv4 host agent now retains an expiry in its persistent transition backup and watches for expiry, independent of the backend process.
- IPv6 host agent timeout changed to 90 seconds.
- Existing interface confirmation API and UI remain.

## NOT IMPLEMENTED — DO NOT USE THIS AS A COMPLETE SAFE APPLY RELEASE
- Firewall apply/disable confirmation and rollback watchdog.
- Cross-operation locks between interface and firewall changes.
- Verified reconnect from a changed IP address after losing the old HTTP session.
- Automated integration tests, live firewall and network testing.
- Thorough reboot/crash recovery and idempotent rollback testing.

## Safety
Do not deploy this partial build on production. The agent needs reinstallation from host-agent/install.sh for its changed code to take effect. Firewall operations remain without the requested 90-second safety guarantee.
