# v0.18.5 Safe Apply — Interface Timer Fix (incomplete)

- Host interface backend rollback deadline fixed to 90,000 ms; host agent already uses 90 seconds for IPv4 and IPv6.
- The previous environment override could cause a 60-second backend/UI timer while the host agent used 90 seconds.
- Firewall Add rule Safe Apply and host-independent firewall rollback are **NOT IMPLEMENTED** in this archive.
- Do not use this package for firewall lockout testing or production.
- Updating the backend requires rebuilding its image, not merely restarting an old GHCR image.
