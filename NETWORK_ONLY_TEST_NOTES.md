# v0.18.5 Network Safe Apply only — test source

Based on v0.18.5-interface-90s-fix-INCOMPLETE.zip (before experimental Firewall Safe Apply).

- Firewall: legacy behavior, no 90-second confirmation or watchdog.
- Network interface: 90-second Safe Apply as implemented in the source baseline.
- IP change: confirmation after reconnect requires integration testing.

WARNING: Not tested with a Docker build or real networking. Use console access for testing.
