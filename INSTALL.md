# Container Router Manager v0.18.3 — Installation and updates

## Prerequisites
- Linux host with systemd, Docker Engine and Docker Compose plugin.
- Host-side network management supported by the bundled `host-agent` (inspect its requirements before installing).
- Back up network configuration and ensure console access before changing host interfaces.

## Install Host Network Agent (on the host)
```bash
sudo bash host-agent/install.sh
sudo systemctl status drm-network-agent.service --no-pager
sudo ls -l /run/drm-network-agent/agent.sock
```

## Option A: Install using published GHCR images
Only after GitHub Actions has successfully published v0.18.3 images and package visibility/permissions allow pulling:
```bash
export DRM_VERSION=0.18.3
docker compose pull
docker compose up -d --no-build
docker compose ps
```
The default tag is `latest`; `DRM_VERSION=0.18.3` pins the release.

## Option B: Build from this source archive
```bash
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
docker compose ps
```

## Check agent availability
```bash
systemctl is-active drm-network-agent.service
ls -l /run/drm-network-agent/agent.sock
docker exec drm-backend ls -l /run/drm-network-agent/agent.sock
```
The GUI reports Agent Online/Offline in Interfaces → Host interfaces.

## Important
- `docker compose pull` updates container images only; it does not update the host agent or Compose files.
- Do not run `docker compose down -v` when preserving the persistent data volume.
- Creating a GitHub Release alone does not publish GHCR images: push the source and tag, then verify the publishing workflow.
