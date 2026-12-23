# 17 — 150 MB / 250 MB / 500 MB Tier Budgets

Container quotas are enforced in **decimal megabytes** via sparse images with hard disk, inode, RAM, and log ceilings (`src/container/tiers.ts`).

| Budget Item | Tier S — 150 MB (143 MiB) | Tier M — 250 MB (238 MiB) | Tier L — 500 MB (477 MiB) |
| --- | --- | --- | --- |
| OS Ceiling | 60 MiB | 125 MiB | 220 MiB |
| Update Headroom | 15 MiB | 25 MiB | 45 MiB |
| Rotated Logs | 8 MiB | 14 MiB | 24 MiB |
| Mail Spool | 5 MiB | 16 MiB | 38 MiB |
| User Web Content | 55 MiB | 58 MiB | 150 MiB |
| RAM Limit | 128 MiB | 256 MiB | 512 MiB |
| Swap (zram) | None | None | Optional 128 MiB |
| Inode Quota | 20,000 | 40,000 | 100,000 |
| Mirror Cache Policy | Index-only | Index + recent | Full recent pool |

Exceeding the user content quota switches the web root read-only rather than corrupting the container OS.
