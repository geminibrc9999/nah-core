# nah-core

[![nah-core CI](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml/badge.svg)](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml)

Zero-dependency Bitcoin Layer 1 verifier (`nah_core.py` v2.2) and self-custody Micro-Bank Station (`nah_back` v8.0) for **NAH•SOVEREIGN•DIAMOND (`Rune 946855:118`)** — a fixed-supply, zero-decimal retail cash unit on Bitcoin (`85.3T` circulating integer units, `0%` inflation) built to clear everyday payments instantly while preserving the 21M BTC Proof-of-Work reserve cap and settling net volume onto Bitcoin in satoshis.

Runs on Python 3.8+ using **only the Python standard library** (`0` third-party `pip` packages).

---

## Quick Verification (5 Seconds, Offline)

Verify raw-block Proof-of-Work, Runestone conservation, BIP-340 Schnorr, sorted BIP-327 2-of-2 MuSig2, BIP-431 `v3` package recovery, Sparse Merkle-Sum 1-for-1 backing proofs, and two-Station cross-Station routing locally before funding a single satoshi:

```bash
git clone [https://github.com/geminibrc9999/nah-core.git](https://github.com/geminibrc9999/nah-core.git)
cd nah-core

# 1. Verify Layer 1 Bitcoin PoW, Merkle, etching & reorg state machine
python3 nah_core.py --selftest

# 2. Verify all 6 stages of the v8.0 Micro-Bank Station (Files 1..17)
python3 nah_back_test.py
```

---

## System Architecture (18 Pure-Stdlib Modules)

| Layer / Module | Role |
|---|---|
| **`nah_core.py` (v2.2)** | **Layer 1 Bitcoin & Runestone Verifier:** Anchors at block `946,855` (`tx 118`) to verify fixed supply, `0` divisibility, and `0%` mint terms directly from the on-chain Runestone; verifies 80-byte PoW headers and `CVE-2012-2459`-hardened Merkle trees on pruned Bitcoin Core nodes (`prune=550`, no `txindex`) in `< 10 MB` SQLite. |
| **`nah_back_keys.py`** | Precomputed-window `secp256k1`, Bech32m `bc1p` addresses, BIP-340 Schnorr, zero-wiping sorted 2-party BIP-327 MuSig2, 48-bit dyadic Shachain balance-cancel trees, BIP-341/342 delayed & locked-payment Taproot trees, 83-byte-standard `ord` Runestone codecs, and `NAHBKP80` backup sealing. |
| **`nah_back_rules.py`** | Sub-sat fee schedules, grandfathered Pocket fee slices, `5,000` / `25,000-sat` carrier-peel thresholds, zero-BTC withdrawal surge pricing, Schnorr request auth, signed payment receipts, `nah:` QR payment URIs, and Vault-bound peer Station proofs. |
| **`nah_back_signing.py`** | Mirrored BIP-431 `v3` 2-of-2 recovery commitments (`240-sat` P2A anchor, `1,008`-block CSV unilateral exit), carrier-accreting shared account opens, mutual closes, Bitcoin withdrawals, zero-BTC withdrawals, and cap-bounded `1P1C` fee-boost children. |
| **`nah_back_vault.py`** | Copy-on-write 256-bit MVCC Sparse Merkle-Sum 1-for-1 backing tree with blinded leaves and Vault-ownership signatures; 0-wait keypath breach sweeps; self-funding 7-way packet splits, yield-gated deposit consolidations, and non-collapsing Cold Wallet profit sweeps. |
| **`nah_back_pockets.py`** | 1-for-1 Vault solvency accounting, dynamic Pocket occupancy floors, hold-exempt Day-1 bootstrap & 7-day unattributed deposit protection, replay-immune 0s/3-conf deposits, and block-height-guarded locked-payment route escrow. |
| **`nah_back_recovery.py`** | 32-hop external-input-aware post-crash/post-restore Vault spend walker, `+1,024` Pocket counter jumps, `STALE_BACKUP_HOLD` account freezes, 24-hour post-restore sweep holds, reorg coin demotions, and 30-day ledger pruning. |
| **`nah_back_storage.py`** | Exclusive-locked WAL SQLite engine (`schema 800`), pooled concurrent read snapshots, trigger-driven MVCC backing updates, 1-bond-per-Station anti-Sybil peer persistence, and 4-hop mempool-aware bond hints. |
| **`nah_back_sync.py`** | Redirect-blocking HTTP client, role-namespaced circuit breakers, `api.nahkahmotors.com` + `mempool.space` broadcast failover, sub-sat relay floor detection, B-tree-indexed local `nah_core` SQLite reader, and pruned Bitcoin Core JSON-RPC (`txindex=0`). |
| **`nah_back_network.py`** | 3-confirmation wallet/Vault coin verifier, 64-input single-midstate deposit ownership checks, Cold-wallet funding detection, 4-hop mempool-chain peer Vault bond verifier, Bitcoin directory reader, and DNS-pinned SSRF-immune peer HTTPS calls. |
| **`nah_back_accounts.py`** | Single-funded and shared-funding (upfront receiving-room) 2-of-2 account opens, instant 2-of-2-to-Pocket payments, 0-fee Pocket refills, lock-receipt-symmetric locked payments, fee-bumpable mutual closes, and signed recovery file exports. |
| **`nah_back_peers.py`** | Verified peer Station directory, skin-in-the-game cross-Station locked-payment connectors, deadlock-free downstream expiry validation, and zero-probe pre-flight `/quote` engine. |
| **`nah_back_guard.py`** | 24/7 autonomous Bitcoin timechain watcher: 0-wait `v3` cancelled-state breach confiscation, 1-hour free confirmation window before non-urgent `1P1C` boosting (0-second boost on urgent HTLC deadlines), CSV/HTLC sweeps, and pruned-safe 2-hour reorg monitoring. |
| **`nah_back_worker.py`** | Startup reconciler, in-flight healer, hands-off treasury harvester (splits, fanouts, consolidations, Cold sweeps), zero-spam lifetime-once Bitcoin directory beacon, and peer mesh gossip loops. |
| **`nah_back_bank.py`** | Top-level `StationBank` coordinator unifying `/info`, `/healthz`, `/state`, `/coins`, `/receipt`, instant Pocket transfers, deposits, locked payments, and 2-round / 1-round zero-BTC withdrawals. |
| **`nah_back_setup.py`** | Appreciation-tunable `nah_station.env` loader, auto-bootstrapper, online WAL-safe `NAHBKP80` backup/restore engine, WAL-direct `--status` inspector, and `--verify-backing` 1-for-1 auditor. |
| **`nah_back_station.py`** | Bounded thread-pooled HTTP/1.1 server (`Expect: 100-continue`, `HEAD /healthz`, IPv6 `/64` rate limiting, zero `/admin/*` HTTP routes) and everyday-English operator CLI. |
| **`nah_back_test.py`** | 6-stage end-to-end verification suite covering every module above. |

---

## How a Micro-Bank Station Works

Anyone can run an independent Micro-Bank Station for their community, storefront, or online service:

1. **1-for-1 Backed Pockets (Daily Spending):** Users hold everyday spending `nah` in a Pocket for instant 1-tap transfers (`1 ppm` / `0.0001%` default fee) and 1-round **zero-BTC withdrawals** where the Bitcoin miner fee is paid in `nah`. Every Pocket balance is backed 1-for-1 by confirmed `nah` in the Station's Bitcoin Vault and proven on every `/state/<address>` call via a Vault-bound Sparse Merkle-Sum proof.
2. **2-of-2 Self-Custody Accounts (High-Volume & Merchants):** Users co-sign sorted 2-of-2 Taproot accounts (`bc1p`) with the Station, optionally leasing upfront Station **receiving room** in a single shared-funding transaction. Users hold pre-signed unilateral Bitcoin exit transactions (`1,008`-block delay) at all times.
3. **Cross-Station Payment Mesh:** Public Stations prove a 3-confirmation Bitcoin Vault bond (`>= 100,000,000 nah` and `>= 50,000 sats` default) and connect automatically across Stations via bonded locked-payment connectors — no central coordinator or custodial hub.
4. **Hands-Off Satoshi & `nah` Harvest (`99.77%+` Retention):** Ceremony fees (`330 sats` default on shared account opens and Bitcoin exits) piggyback directly onto the Station's existing Vault `nah` change outputs (`0` extra output bytes) until peeling cleanly at `25,000 sats`. All surplus `nah` and `BTC` sats above your working reserves sweep automatically to your offline Cold Savings Wallet when Bitcoin feerates are low (`<= 5 sat/vB` default).

---

## Operator Guide: Run Your Own Micro-Bank Station

### Step 1 — Run the 3-Step Setup Wizard

```bash
python3 nah_back_station.py --setup
```

The wizard creates `nah_station.env`, locks your master key (`nah_station.key`) to `0600` permissions, initializes `nah_station.sqlite` in WAL mode, and asks three plain-English questions:
1. **Cold Savings Wallet (`bc1p...`):** Your offline hardware or cold self-custody address where 100% of surplus harvested `nah` and `BTC` sats sweep automatically (must be separate from your Station keys).
2. **Public HTTPS URL (optional):** Your public domain (for example `https://station.yourdomain.com`) and connection mode (`cloudflare`, `caddy`, or `direct`), or `none` for local/private operation.
3. **Explorer URL:** Press Enter to use the default `https://api.nahkahmotors.com` (with automatic `https://mempool.space` failover), or type `none` for air-gapped local node mode.

### Step 2 — Save an Offline Encrypted Backup (`NAHBKP80`)

Back up your master key and SQLite ledger immediately with a 12+ character passphrase and store `station.nahbkp` offline:

```bash
python3 nah_back_station.py --backup station.nahbkp
```

*(You can also run `--backup` safely at any time while the Station server is live.)*

### Step 3 — Fund Your Station Vault Address

`--setup` prints your **Vault Address (`bc1p...`)**. Send two things to that address on Bitcoin:
* **Working `nah` Liquidity:** At least `100,000,000 nah` to qualify for the public peer Station directory (or `10,000,000,000+ nah` if you want to lease deep upfront receiving room to 2-of-2 accounts and earn `nah` fees on zero-BTC withdrawals).
* **Plain `BTC` Fee Reserve:** At least `100,000` to `250,000 sats` in a plain `0-nah` Bitcoin transaction. The Station permanently protects a `50,000-sat` emergency reserve floor for timechain breach/recovery defense and uses surplus sats above that floor for packet splits, zero-BTC withdrawals, and automatic Cold sweeps.

> **Important Vault Top-Up Rule (Day 1 vs. Steady State):**
> * **On Day 1** (before any user Pockets or 2-of-2 accounts exist), you can fund your Vault Address from **any** wallet in one or multiple transactions — 100% of it activates immediately at 3 confirmations.
> * **Once users are active**, send future Vault top-ups that are `<= MAX_POCKET_NAHS` (`100B nah` default) from your configured `STATION_COLD_ADDRESS` (or in batches larger than `MAX_POCKET_NAHS`). Unattributed `<= MAX_POCKET_NAHS` inflows from unknown addresses are intentionally held out of 2-of-2 leasing and Cold sweeps for 7 days so an offline user's un-registered Bitcoin deposit is always protected until their wallet reconnects.

### Step 4 — Check Status & Launch 24/7

```bash
# Verify Bitcoin sync, 1-for-1 Vault backing & fee reserves
python3 nah_back_station.py --status

# Start the 24/7 hands-off Station server (default bind: 127.0.0.1:8787)
python3 nah_back_station.py
```

#### Exposing a Public Station Over HTTPS (Cloudflare Tunnel or Caddy)

By default, `nah_back_station.py` binds to `127.0.0.1:8787` and exposes **zero `/admin/*` HTTP endpoints** (all operator commands run locally via CLI over the filesystem).
* **Cloudflare Tunnel:** Point `cloudflared` at `http://127.0.0.1:8787` and choose `cloudflare` during `--setup`.
* **Caddy Reverse Proxy:** Run `caddy reverse-proxy --from station.yourdomain.com --to 127.0.0.1:8787` and choose `caddy` during `--setup`.

#### Running as a 24/7 Linux `systemd` Service

Create `/etc/systemd/system/nah-station.service` (replace `nahop` and `/opt/nah-core` with your Linux user and folder):

```ini
[Unit]
Description=nah Micro-Bank Station v8.0
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=nahop
WorkingDirectory=/opt/nah-core
ExecStart=/usr/bin/python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env
Restart=always
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now nah-station
```

---

## Everyday CLI Commands & Tuning

All economic floors, caps, and fee rates live in `nah_station.env` and can be adjusted anytime as `nah` appreciates in purchasing power (existing user Pockets automatically keep grandfathered fee rates on their existing balances if you raise fees later):

```bash
# Live Vault backing, BTC reserves, peer mesh & 30-day / lifetime harvest report
python3 nah_back_station.py --status

# Audit 1-for-1 Sparse Merkle-Sum proof + on-chain Bitcoin Vault backing for any bc1p wallet
python3 nah_back_station.py --verify-backing bc1p...
python3 nah_back_station.py --verify-backing bc1p... --station-url [https://station.yourdomain.com](https://station.yourdomain.com)

# Save an online encrypted backup (safe while server is running)
python3 nah_back_station.py --backup station.nahbkp

# Restore an encrypted backup (server must be stopped; arms +1,024 replay jump & 24h sweep hold)
python3 nah_back_station.py --restore station.nahbkp --force

# Sweep all unreserved Vault nah & BTC sats to your Cold Savings Wallet (server must be stopped)
python3 nah_back_station.py --withdraw-all
```

### Optional Air-Gapped Local Node Mode (`bitcoind` + `nah_core.py`)

To run with zero external explorer dependencies on a home server, Umbrel, or VPS running pruned Bitcoin Core (`prune=550`, `server=1`):

1. Run `nah_core.py` against your local Bitcoin Core `.cookie` file to maintain a local `< 10 MB` verified `nah_core.sqlite` state.
2. In `nah_station.env`, set:
   ```ini
   EXPLORER_API=none
   NAH_CORE_DB=/path/to/nah_core.sqlite
   BTC_RPC_URL=[http://127.0.0.1:8332](http://127.0.0.1:8332)
   BTC_RPC_COOKIE=/path/to/bitcoin/.cookie
   ```

---

## Public HTTP/1.1 API (`/station/v1`)

| Method & Path | Purpose |
|---|---|
| `GET /healthz` (`HEAD` supported) | Live solvency, timechain sync, safety watcher, and background worker health check. |
| `GET /station/v1/info` | Public Station pubkeys, Vault address, signed Sparse Merkle-Sum root, fee schedule, and receiving-room headroom. |
| `GET /station/v1/quote` (`POST` supported) | Pre-flight fee, `nah:` QR decoding, and readiness quote across all instant, locked, cross-Station, and Bitcoin rails. |
| `GET /station/v1/state/<bc1p_addr>` | Atomic wallet snapshot + Vault-bound 1-for-1 Merkle-Sum balance proof, 2-of-2 accounts, and recent transfers. |
| `GET /station/v1/coins/<bc1p_addr>` | Confirmed unspent Bitcoin `nah` and plain-BTC fee coins available for deposits, opens, or withdrawals. |
| `GET /station/v1/receipt/<transfer_id>` | Station-signed Schnorr payment or deposit receipt. |
| `GET /station/v1/peers` · `POST .../peers/announce` | Anti-Sybil 3-conf Vault-bonded peer Station directory and dual-signed peer announcements. |
| `GET /station/v1/bridges` · `POST .../register` · `POST .../accept` | Cross-Station locked-payment connector quotes and destination lock-receipt registration. |
| `POST /station/v1/pocket/pay` · `.../deposit` | Instant 1-tap Pocket transfer and 0s/3-conf Bitcoin Vault deposit registration. |
| `POST /station/v1/pocket/htlc/lock` · `.../claim` · `.../cancel` | Local and cross-Station Pocket locked-payment escrow, unlock-code settlement, and expiry refund. |
| `POST /station/v1/pocket/withdraw/prepare` · `.../finalize` · `.../cancel` | Carrier-accreting 2-round user-paid Bitcoin Layer 1 withdrawal. |
| `POST /station/v1/pocket/withdraw/sponsored` | 1-round zero-BTC Bitcoin Layer 1 withdrawal (miner fee paid in `nah`). |
| `POST /station/v1/channel/presign_open` · `.../dual_open` · `.../confirm_open` | Single-funded and shared-funding (upfront receiving-room) 2-of-2 Taproot account opens. |
| `POST /station/v1/channel/session` · `.../pay` · `.../refill` | Zero-nonce-reuse MuSig2 session creation, instant 2-of-2-to-Pocket payments, and 0-fee Pocket refills. |
| `POST /station/v1/channel/htlc/add` · `.../htlc/resolve` | 2-of-2 locked-payment forwarding, unlock-code claims, and anti-jamming releases/refunds. |
| `POST /station/v1/channel/close` · `.../refund` · `.../backups` | 0-delay fee-bumpable mutual Bitcoin close, unactivated deposit refund, and signed recovery kit export. |

---

## Protocol Constants & Genesis Reference

* **Asset:** `NAH•SOVEREIGN•DIAMOND` (`Rune ID: 946855:118` · Divisibility: `0` · Open Mint / Inflation: `0%`)
* **Supply Accounting:** Verified directly from Bitcoin block `946,855` (`tx 118`) via `nah_core.py` — `148,300,000,000,000` etched → `63,000,000,000,000` permanently immobilized at Satoshi's Genesis address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` → `85,300,000,000,000` circulating (`~63T` cold reserve + `~22.3T` Genesis distribution pool & market float).
* **Genesis Floor Reference:** `0.000001 sat/nah` (`100,000,000,000 nah` standard builder lot = `100,000 sats` / `0.001 BTC`)
* **Technical Specification & Web Wallet:** [Whitepaper & Economic Bounds (Stacker News Archive)](https://stacker.news/items/1622422) · [nahkahmotors.com](https://nahkahmotors.com)
* **Open L1 PSBT Orderbook:** [Satflow — NAH•SOVEREIGN•DIAMOND](https://www.satflow.com/runes/NAH%E2%80%A2SOVEREIGN%E2%80%A2DIAMOND)

## License

Released under the MIT License.
