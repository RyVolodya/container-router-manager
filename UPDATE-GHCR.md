# Docker Compose updates via GHCR

## Publishing
1. Commit all source files to `RyVolodya/container-router-manager`.
2. Ensure Actions has permission to write packages (`packages: write` in the workflow).
3. Create and push a version tag, for example `v0.18.1`. The workflow publishes two GHCR images with tag `0.18.1`.
4. Make the GHCR packages public if you want unauthenticated `docker compose pull`. For private packages, use `docker login ghcr.io` with a suitable token.

## Install / update
The Compose file uses `image:` and `build:` for each service. `docker compose pull` downloads images and does **not** build source locally. `docker compose up -d --no-build` starts downloaded images without accidentally rebuilding local source.

```bash
# Optional: pin a particular published version
printf 'DRM_VERSION=0.18.1\n' > .env
docker compose pull
docker compose up -d --no-build
docker compose ps
```

For the next release, update `DRM_VERSION` in `.env` (or the default in `docker-compose.yml`), then repeat the pull and up commands. If no images have been published for that tag, pull will fail. Avoid `docker compose down -v` to preserve the `drm-data` volume. The host network agent is installed separately on the host and is **not** updated by `docker compose pull`; see its installation instructions.

## Version check
The existing `/api/system/update` endpoint checks the latest published GitHub release. This is distinct from checking whether a GHCR image exists. The UI notifies authenticated users when a newer GitHub release is available. The installed version is embedded in backend/frontend source at build time.
