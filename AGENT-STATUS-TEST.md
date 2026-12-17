# v0.18.2 — Host Network Agent status test

Based on v0.18.1 Firewall Table Fix (NOT the unverified DNS Display Test).

- `GET /api/interfaces/agent-status` performs a 2-second Unix-socket status handshake; returns `online`, `message`, and `checkedAt`.
- Interfaces > Host interfaces displays Online / Offline / Checking status and installation instructions.
- Apply, Configure, Forget, and VLAN deletion controls are disabled while the agent is unavailable. Safe-apply confirm/rollback remain available if an operation is already pending.
- Status polls every 10 seconds. Docker Compose does not install the host agent.

## Host setup

```sh
sudo bash host-agent/install.sh
sudo systemctl status drm-network-agent.service --no-pager
ls -l /run/drm-network-agent/agent.sock
docker compose up -d --build
```

## Test cases

1. Stop the host service: UI should show Offline and disable interface changes.
2. Start the service: UI should show Online within 10 seconds.
3. Verify the Unix socket is visible inside the backend container.
4. Test Safe Apply on a disposable lab interface, with out-of-band console access.

No automatic host agent installation and no DNS display changes in this build.
