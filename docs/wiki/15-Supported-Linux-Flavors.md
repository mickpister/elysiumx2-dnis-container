# 15 — Supported Linux Flavors (All 5 Profiles)

Instead of forking distributions, ElysiumX² ships signed deterministic recipes (`recipes/*.recipe.json`) and provisioners (`scripts/flavors/*.sh`) for the five lightest mainstream Linux flavors:

| Flavor | Base Size | Min Tier | Preformatted Repo Host | Native Verification |
| --- | --- | --- | --- | --- |
| **Alpine Linux** | ~8 MiB | 150 MB (S) | `apk.alpine.dnis` | `/etc/apk/keys` RSA-SHA256 |
| **Void Linux (musl)** | ~35 MiB | 150 MB (S) | `repo-default.voidlinux.dnis` | `xbps` RSA-SHA256 repodata |
| **Debian Slim** | ~78 MiB | 250 MB (M) | `deb.debian.dnis` | `debian-archive-keyring` InRelease |
| **Ubuntu Minimal** | ~78 MiB | 250 MB (M) | `archive.ubuntu.dnis` | `ubuntu-archive-keyring` InRelease |
| **Devuan Slim** | ~76 MiB | 250 MB (M) | `deb.devuan.dnis` | `devuan-archive-keyring` InRelease |
