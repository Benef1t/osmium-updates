# Osmium update feed

Static update feed for personal Osmium builds, served by GitHub Pages at
https://benef1t.github.io/osmium-updates/ . Everything here is generated; don't edit by hand.

- `windows/<arch>.json`, `windows/index/`, `windows/blocks/`: signed Windows releases
  (Windows fallback zips are attached to the `win-*` releases).
- `mac/latest.json`, `mac/*.zip`: signed macOS release.
- `tools/osmium_feed.py`: copy of the generator in the Osmium source (`scripts/update-feed/`).

Publishing happens from the Osmium Windows workflow and the local Mac build script. Manifests
are re-signed weekly by `.github/workflows/refresh-signatures.yml`. Each publish replaces the
history with a single commit so old update blocks don't accumulate.
