# proxy-rules

Unified single-source proxy rules, policy groups, and Sub-Store templates shared between **Surge** (Snell nodes) and **Clash/Mihomo** (VLESS nodes).

> **Security**: This public repository contains **no** proxy nodes, PSKs, UUIDs, MITM CA certificates, or controller secrets. All sensitive credentials live strictly inside your self-hosted Sub-Store instance.

## Single Source of Truth

| File | Purpose |
| :--- | :--- |
| `custom/self.list` | Unified custom routing rules compiled into both `rules/surge/self-*.list` and `rules/mihomo/custom/self-*.yaml` |
| `custom/surge-url-reject.list` | Surge `URL-REGEX` ad-blocking rules |
| `config/groups.json` | Unified 18 policy groups consumed dynamically by both `build-surge.js` and `build-mihomo.js` |
| `config/routing.json` | Ordered rule-set manifest and upstream sources |
| `config/surge-base.conf` | Non-sensitive Surge `[General]`, `[Ponte]`, `[Host]`, `[URL Rewrite]`, `[MITM]` base template |
| `config/mihomo-base.yaml` | Non-sensitive Mihomo DNS & sniffer base template |
| `scripts/sync_and_build.py` | Syncs upstream rules (`MetaCubeX/meta-rules-dat`, `Repcz`, `Centralmatrix3`, `dler-io`, `ACL4SSR`, `Loyalsoldier`) and generates Surge + Mihomo outputs |
| `scripts/sub-store/build-surge.js` | Sub-Store `Script Operator` assembling the complete Surge profile with Snell nodes |
| `scripts/sub-store/build-mihomo.js` | Sub-Store `Script Operator` assembling the complete Mihomo profile with VLESS nodes |
| `.github/workflows/sync-rules.yml` | Daily (04:00 CST), on-push, and manual GitHub Actions workflow |

## Editing Rules or Policy Groups

1. Edit `custom/self.list`, `config/groups.json`, or `config/routing.json` and push to `main`.
2. GitHub Actions automatically runs `scripts/sync_and_build.py --verify` and updates `rules/` and `generated/`.
3. Both Surge and Mihomo pick up changes automatically from `raw.githubusercontent.com/anytalks/proxy-rules/main/...` (or immediately when refreshing Sub-Store).
