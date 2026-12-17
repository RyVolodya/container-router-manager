# v0.18.1 GitHub release checklist

- [ ] Commit these sources (including `.github/workflows/publish-ghcr.yml`) to `main`.
- [ ] Ensure GitHub Actions can publish packages (`packages: write`).
- [ ] Run CI/build and test on the target host; do not publish untested code as verified.
- [ ] Create tag `v0.18.1` on the release commit and push it to trigger GHCR publishing.
- [ ] Verify backend/frontend images each have `0.18.1` and `latest` tags.
- [ ] Set GHCR package visibility to Public if anonymous pulls are desired.
- [ ] Test `docker compose pull` and `docker compose up -d --no-build` on test server.
- [ ] Publish GitHub Release notes.
