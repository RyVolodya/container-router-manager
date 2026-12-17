# v0.18.5 Network Safe Apply Only — pre-release

Upload this source tree (including hidden `.github`) to the `pre-release` branch, not `main`. Every push builds both images and publishes a versioned RC and `test` tags, then creates a GitHub pre-release. The existing stable workflow is restricted to stable version tags reachable from main or manual runs on main. If the repository contains additional publishing workflows, review them separately.

Test server: set `DRM_VERSION=test` in `.env`, then run `docker compose pull && docker compose up -d`. For consistent backend/frontend versions use the exact RC tag shown in Releases. The two floating tags are updated sequentially, not atomically. Install/update the host agent separately using its install script and test with console access. The application source is unchanged from the Network Safe Apply Only test archive. No live network or Docker build validation has been performed here.
