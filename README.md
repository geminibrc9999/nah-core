# nah-core

[![nah-core CI](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml/badge.svg)](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml)

Zero-dependency Bitcoin Layer 1 state verifier (`nah_core.py` v2.2.1) and Sovereign-First Merchant Micro-Bank & Free-Speech Forum Station (`nah_back` v8.0) for **NAH•SOVEREIGN•DIAMOND (`Bitcoin Block 946,855 : Tx 118`)**.

Runs on Python 3.10+ using **only Python's built-in standard library** — `0` external `pip` packages, `0` external database servers, `0` HTTP admin endpoints, `0` multi-hop routing channels, `0` peer-gossip routes, and roughly `25 MB` of RAM.

> **Simple Rule of Thumb (Spending Cash vs. Savings):**
> * **Daily Store Counter Cash (`< 100 ms`):** Customers keep small, capped daily spending balances ("Pockets") at shops they visit regularly for instant `< 100 ms` taps with `0 sats` required in their phone wallet.
> * **Savings, Online Orders & Cross-Shop Payments (`~10–30 min` Bitcoin L1):** Keep long-term savings and settle large or cross-shop payments directly on the Bitcoin Layer 1 timechain via offline self-custody at **[https://nahkahmotors.com](https://nahkahmotors.com)**.

---

## 1. How Independent Merchant Stations Scale Past Visa on Bitcoin

Bitcoin solved the hardest problem in money: a fixed `21,000,000` reserve asset secured by Proof-of-Work without a central bank. Because Layer 1 block space is scarce, however, eight billion people cannot put every daily coffee, grocery run, or gas fill-up directly onto the main chain one tap at a time — nor can a shopper wait 10 to 30 minutes at a physical register for the next Bitcoin block.

At the same time, **sub-second speed is only needed at a physical checkout counter**. When Alice in Miami pays Bob in Tokyo for an online order, invoice, or cross-shop transfer, nobody is holding up a checkout line — waiting ~10–30 minutes for a direct 1-hop Bitcoin Layer 1 confirmation works cleanly without complex multi-hop routing graphs.

`nah_back` v8.0 turns every participating shop into an **independent local cash register backed 1-for-1 on Bitcoin Layer 1**, where Stations do not gossip with, route through, or trust other Stations.

### A. The `2 Quadrillion sats + 85.3 Trillion nahs` Bitcoin Unit Math

* **`sat` (`21M BTC` cap) Is Savings & Global Settlement:** Layer 1 deposits, Vault packet splits, cross-shop payouts, and merchant profit sweeps settle directly on Bitcoin Layer 1 in `sats`, paying Bitcoin miners.
* **`nah` (`NAH•SOVEREIGN•DIAMOND`, Block `946,855 : Tx 118`) Is Whole-Number Daily Cash:** Fixed circulating supply of `85,300,000,000,000` whole-number `nahs` (`0` decimals, `0%` inflation, verified directly from raw Proof-of-Work block `946,855` by `nah_core.py`). Everyday items price in clean whole numbers instead of `0.00003150 BTC`, and scarce `sats` stay in cold storage instead of hot retail wallets.
* **Fitting Inside Bitcoin's `2.1 Quadrillion` Integer Ceiling:**
  * Bitcoin's protocol caps supply at **`2,100,000,000,000,000` (`2.1 quadrillion`)** discrete integer units (`21,000,000 BTC × 10^8 sats`).
  * With roughly one million or more early coins widely estimated to be unrecoverable (`>= 100 trillion sats`), reachable `sat` supply sits near **`~2,000,000,000,000,000` (`2 quadrillion`)**.
  * Pairing `~2 quadrillion` reachable `sats` with `85.3 trillion` circulating `nahs` yields **`~2,085,300,000,000,000` (`2.0853 quadrillion`)** combined integer units — staying **`14.7 trillion` units inside Bitcoin's `2.1 quadrillion` ceiling** and exact 64-bit integer precision budget.

### B. How Keyless Counter Checkout, Cross-Shop Clearing & Your Built-In Forum Work

A merchant sets up a Station in ~15 minutes (plus 3 Bitcoin confirmations on Day-1 funding) and displays a static or dynamic counter QR code pointing straight to the merchant's offline Cold Wallet (`STATION_COLD_ADDRESS`) — **requiring `0` private keys on the counter tablet**:

`nah:<STATION_COLD_ADDRESS>?amount=250000&station=https://pay.myshop.com&memo=Latte`

1. **Regular Customers (`< 100 ms` Local Tap -> Automatic Cold Sweep):** When a customer with a Pocket on `pay.myshop.com` scans the QR, `/station/v1/quote` selects `POCKET_TO_POCKET` and clears the payment in one local disk commit (`1 ppm` = `0.0001%` default fee, or `0` for free counter checkout). Because the recipient is `STATION_COLD_ADDRESS`, the customer's Pocket liability is extinguished straight into available Vault surplus and automatically swept on-chain to the merchant's offline Cold Wallet when Bitcoin fees are quiet (`<= 5 sat/vB` default).
2. **Visitors From Any Other Station (`~10–30 min` Direct 1-Hop Bitcoin L1):** When a visitor whose Pocket lives on a different Station (or an L1 self-custody wallet) scans that exact same QR, their wallet sees a different Station URL and sends a **1-hop Bitcoin Layer 1 transaction** directly to `<STATION_COLD_ADDRESS>` (either attaching a BTC fee coin or using an opt-in `0-sat` sponsored withdrawal paid in `nahs`).
3. **Built-In Free-Speech Forum & Starter Faucet (`0` Extra Setup):** Every Station also hosts its own plain-text Proof-of-Zap forum (`/station/v1/board` and `/p/<post_id>` share links) plus an automatic `150,000-nah` Proof-of-Work starter Faucet whenever unallocated Vault surplus exceeds `100,000,000 nahs`. Community members open your forum at `https://pay.nahkahmotors.com/#forum` via **🌐 SWITCH HOST** (or any `/p/<post_id>` share link); `1,000-nah` comments and `100,000-nah` topic stamps credit your Cold Wallet surplus, while peer zaps go straight to authors with no downvotes.

### C. Visa vs. Lightning vs. Chaumian Ecash vs. `nah_back` v8.0

Architectural trade-offs across retail payment designs (operational traits vary by implementation and L1 fee conditions):

| Feature | Visa / Card Networks | Lightning / Multi-Hop Channels | Chaumian Ecash Mints (Cashu / Fedimint) | `nah_back` v8.0 Merchant Stations |
|---|---|---|---|---|
| **Merchant Cost & Finality** | `1.5% – 3.5%` + chargebacks & frozen accounts | Sub-second when routes succeed; liquidity & channel management overhead | Sub-second inside one mint; relies on Lightning gateways across mints | **`< 100 ms` local taps (`0% – 0.0001%`) + automatic L1 sweeps to offline Cold Wallet** |
| **Bitcoin L1 UTXOs per User** | None (fiat bank IOU) | Typically `1+` L1 UTXO (`~120–170 vB`) + watchtower / anchor reserve | Pooled mint UTXOs | **Pooled merchant Taproot Vault (`0` L1 UTXOs or `sats` needed for local Pocket users)** |
| **Solvency & Supply Audit** | Opaque commercial bank credit | Self-custodial scripts, exposed to high-fee force-closes during L1 fee spikes | **Unprovable total liabilities** (blind signatures hide unbacked mint inflation) | **1-for-1 Sparse Merkle-Sum Proof-of-Reserves signed by the L1 `vault_address` key** |
| **Cross-Shop Clearing** | Central corporate switch | Multi-hop HTLC routing & locked inbound capital | Inter-mint Lightning melts | **Direct 1-hop Bitcoin L1 settlement to merchant Cold Wallet (`0` inter-Station gossip)** |
| **Bitcoin Miner Alignment** | `0 sats` to Bitcoin miners | Channel opens, splices & closes | Mint funding & withdrawals | **Deposits, parallel Vault splits, cross-shop payouts & Cold sweeps pay miners in `sats`** |

### D. Scaling to `20,000` Independent Stations (`~1.3M – 4M+ TPS`)

In `nah_back` v8.0, **20,000 Stations are 20,000 independent shop registers, not a 20,000-node routing mesh**. A coffee purchase in Miami puts zero CPU, network, or database load on a bookstore in Tokyo.

Each local counter tap performs **1.0** `SQLite WAL + synchronous=FULL` hardware `fsync()` commit before returning a Schnorr-signed receipt. Under modeled single-Station NVMe throughput (`~65–140 TPS` on standard `python3` with `~85–100 TPS` midpoint, or `~180–500+ TPS` on `pypy3` with `~250–350 TPS` midpoint; actual throughput varies with SSD `fsync()` latency and CPU speed):

| Benchmark | Modeled Global Retail TPS | Independent NVMe Stations (`python3`) | Independent NVMe Stations (`pypy3`) | How It Clears |
|---|---|---|---|---|
| **Visa Global Daily Average** | **`~8,500 TPS`** | **`~90 – 130` Stations** | **`~25 – 45` Stations** | Local 1-for-1 PoR Pockets + 1-hop Bitcoin L1 clearing |
| **Visa Holiday Peak** | **`~30,000 TPS`** | **`~300 – 460` Stations** | **`~85 – 165` Stations** | Local 1-for-1 PoR Pockets + 1-hop Bitcoin L1 clearing |
| **VisaNet Lab Stress Peak** | **`~65,000 TPS`** | **`~650 – 1,000` Stations** | **`~180 – 360` Stations** | Local 1-for-1 PoR Pockets + 1-hop Bitcoin L1 clearing |
| **`20,000` Independent Merchant Stations** | **`~1,300,000 – 4,000,000+ TPS`** | **`20,000` Stations** | **`20,000` Stations** | Independent local WAL ledgers; counter QR + L1 Cold sweeps |

**Hands-Off Day-1 Merchant Economics:** Customer deposits bring their own 1-for-1 Vault `nah` (`+X` Vault `nah`, `+X` Pocket balance), standard L1 withdrawals reduce both sides equally (`-X`) while adding **`+330 sats`** (`L1_EXIT_FEE_SATS`) to your Vault fee reserve, and local counter sales (`STATION_COLD_ADDRESS`), `SEND_FEE_PPM` micro-fees, and opt-in `0-sat` sponsored exits increase your available Vault `nah` for automatic Cold Wallet sweeps.

---

## 2. Two-Tier Custody Model & Honest Risk Disclosure

`nah_back` v8.0 separates cold Bitcoin savings from walking-around store Pocket cash with transparent trade-offs (key control and failure behavior vary by tier as summarized below):

| Tier | Who Holds the Keys? | What Happens if a Station Goes Offline Permanently? | Best Used For |
|---|---|---|---|
| **Layer 1 Cold Self-Custody** (`https://nahkahmotors.com`) | **Your Keys on Bitcoin L1** | No Station dependency — your `sats` and `nahs` sit directly on confirmed Bitcoin Taproot UTXOs. | **Savings, treasury holdings & cross-Station / remote global payments (~10–30 min L1 finality).** |
| **Customer Daily Pocket** (`nah_back` v8.0) | **Merchant / Operator Hot Vault Key**, backed **1-for-1** on Bitcoin L1 with per-request Sparse Merkle-Sum proofs (`/station/v1/por/proof`) | **Carries hot-Station crash/key risk** on that shop's Station. Capped by `MAX_POCKET_NAHS` and audited 1-for-1 on-chain, without unilateral L1 exit scripts. | **Instant physical & recurring local spending cash** (`< 100 ms`) at shops you visit regularly, with `0 sats` required. |
| **Self-Hosted Merchant Station** (`nah_back_pocket.py`) | **Your Station Key + Offline Cold Wallet** (`0` keys on counter tablet) | Your `nah_station.sqlite` ledger + 64-char `nah_station.key` live on your own machine, sweeping net sales to your offline `bc1p` Cold Wallet. | **Merchants, cafes, grocers & local vendor groups** clearing counter checkouts directly. |

* **Public 1-for-1 Auditability & Fresh `bc1p` Addresses:** `GET /station/v1/state/<addr>` and `GET /station/v1/por/proof/<addr>` are public and unauthenticated so wallets and auditors can verify 1-for-1 Vault reserve proofs anonymously. Because `/state/<addr>` shows pseudonymous address balances and recent transfers, use separate `bc1p` addresses across unrelated contexts.

---

## 3. Choose Your Setup Path & Day-1 Funding

Both paths run the exact same Python code (`--setup` auto-detects your environment, and `--doctor` checks all 7 readiness gates in one command; hardware and operational traits vary by path below):

| Path | Best For | Hardware & Sync Mode | Backup Routine |
|---|---|---|---|
| **Path 1: Sovereign Hardware (Recommended)** | Brick-and-mortar shops & community operators wanting local Proof-of-Work verification, NVMe speed & no third-party explorer APIs | Mini-PC, Linux box, Umbrel, or Raspberry Pi 4/5 (NVMe SSD) running pruned **Bitcoin Core** (`prune=5000`, `< 15 GB` total disk) + local `nah_core.py` (`< 10 MB`) + Cloudflare Tunnel | Crash-safe `SQLite WAL` on NVMe + **copy 64-char `nah_station.key` offline once on Day 1**. |
| **Path 2: Free-Tier Cloud VM Starter** | Testing a `$0/month` starter Station in ~15 minutes from a laptop or phone SSH app before buying hardware | **Google Cloud `e2-micro` Free Tier** (or ~$5 Linux VPS) using `EXPLORER_API` (`api.nahkahmotors.com` + `mempool.space/api` quorum/failover) + Cloudflare Tunnel | Copy `nah_station.key` offline once on Day 1, keep a modest working float on the VM & auto-sweep revenue to Cold Storage. |

### Three Things to Have Ready on Day 1:

1. **Offline Cold Wallet Address (`bc1p...`):** Generate a fresh Taproot address (`bc1p...`) offline at **[https://nahkahmotors.com](https://nahkahmotors.com)** or on a hardware wallet. This single address serves as **both** your counter checkout QR recipient and your automatic Cold Sweep destination.
2. **Starting Hot Vault Funding:**
   * **Plain Bitcoin Fee Reserve (`75,000 – 100,000 sats` in ONE single transaction, carrying `0 nahs`):** `StationWorker` automatically fans this coin into `4` parallel fee UTXOs (`~18,750–25,000 sats` each) so `3` confirmed coins (`>= 56,250 sats`) stay above the `50,000-sat` `VAULT_EMERGENCY_SATS` safety floor whenever `1` coin is busy in the mempool.
   * **Working `nah` Float (in a separate transaction):** Send whatever working `nah` buffer fits your shop (for example, `100,000,000+ nahs` to clear the default `LOW_FREE_NAHS_ALERT` warning and split into `6` parallel withdrawal packets).
3. **Optional Checkout Domain on Free Cloudflare Tunnel:** Any domain on a free [Cloudflare](https://www.cloudflare.com) account (e.g. `https://pay.yourshop.com`) gives customer phones an HTTPS checkout URL with **no open router or firewall ports**.

---

## 4. Path 1: Sovereign Node Setup (Own Hardware + Pruned Bitcoin Core)

### Step 1 — Configure Pruned Bitcoin Core (`bitcoin.conf`)

Add these lines to `bitcoin.conf` and restart `bitcoind` (`prune=5000` uses `< 15 GB` total disk and retains ~3 weeks of raw blocks; `prune=550` `< 10 GB` minimum and full `txindex=1` also work):

~~~ini
server=1
daemon=1
prune=5000
txindex=0
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpccookieperms=group
~~~

Wait until `bitcoin-cli getblockchaininfo` shows `"initialblockdownload": false` at the current Bitcoin tip (`>= 946,855`).

### Step 2 — Create `nahop` Service User, Clone & Run Offline Self-Tests

~~~bash
sudo apt update && sudo apt install -y python3 git curl && (id -u nahop >/dev/null 2>&1 || sudo adduser --system --group --home /opt/nah-core nahop) && sudo mkdir -p /opt/nah-core && sudo chown -R nahop:nahop /opt/nah-core
~~~

Grant `nahop` read access to Bitcoin Core's `.cookie` file (adjust `bitcoin` if `bitcoind` runs under another group), clone, and run both offline test suites (~2 seconds):

~~~bash
sudo usermod -aG bitcoin nahop
sudo -H -u nahop git clone https://github.com/geminibrc9999/nah-core.git /opt/nah-core && cd /opt/nah-core && sudo -H -u nahop python3 nah_core.py --selftest && sudo -H -u nahop python3 nah_back_test.py
~~~

### Step 3 — Start Local `nah_core.py` v2.2.1 Verifier (`< 10 MB` SQLite)

Adjust `BTC_RPC_COOKIE` if your `.cookie` file lives at `/data/bitcoin/.cookie` or `/home/bitcoin/.bitcoin/.cookie`:

~~~bash
sudo tee /etc/systemd/system/nah-core.service >/dev/null <<'EOF'
[Unit]
Description=nah-core v2.2.1 Pruned Bitcoin L1 Verifier (NAH•SOVEREIGN•DIAMOND 946855:118)
After=network-online.target bitcoind.service
Wants=network-online.target

[Service]
Type=simple
User=nahop
WorkingDirectory=/opt/nah-core
Environment=NAH_DB_PATH=/opt/nah-core/nah_core_pruned.sqlite
Environment=BTC_RPC_URL=http://127.0.0.1:8332
Environment=BTC_RPC_COOKIE=/var/lib/bitcoind/.cookie
ExecStart=/usr/bin/python3 /opt/nah-core/nah_core.py sync
Restart=always
RestartSec=5
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now nah-core
~~~

### Step 4 — Run `--setup` & Copy `nah_station.key` Offline Once

~~~bash
cd /opt/nah-core && sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --setup --env /opt/nah-core/nah_station.env
sudo cat /opt/nah-core/nah_station.key
~~~

Enter your offline `bc1p...` Cold Wallet address and optional `https://pay.yourshop.com` URL (or pass `--non-interactive --cold-address bc1p... --public-url https://pay.yourshop.com` in automated provisioning scripts), then save the 64-character `nah_station.key` offline once.

### Step 5 — Start `nah-station`, Route Cloudflare Tunnel, Fund Vault & Run `--doctor`

~~~bash
sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --print-systemd | sudo tee /etc/systemd/system/nah-station.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now nah-station
~~~

1. **Cloudflare Tunnel (Public URLs Only):** In **Cloudflare Zero Trust -> Networks -> Tunnels**, route `pay.yourshop.com` -> **`HTTP`** `127.0.0.1:8090`.
2. **Fund Hot Vault:** Send **`75,000–100,000` plain `sats` in ONE transaction** + your working **`nah` float** (in a second transaction) to the **`Hot Vault Address`** printed by `--setup`.
3. **Check Readiness:**
   ~~~bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --doctor
   ~~~
   Once `--doctor` prints **`READY FOR PAYMENTS`**, your counter is live.

---

## 5. Path 2: Cloud VM Starter Setup (Google Cloud `e2-micro` + Cloudflare)

1. **Create & SSH Into VM:** Launch a Google Cloud **`e2-micro`** VM (Debian 12 or Ubuntu 24.04 LTS, `10 GB` standard disk, HTTP/HTTPS firewall boxes **unchecked**) and open SSH.
2. **Install, Clone & Self-Test:**
   ~~~bash
   sudo apt update && sudo apt install -y python3 git curl && (id -u nahop >/dev/null 2>&1 || sudo adduser --system --group --home /opt/nah-core nahop) && sudo mkdir -p /opt/nah-core && sudo chown -R nahop:nahop /opt/nah-core
   sudo -H -u nahop git clone https://github.com/geminibrc9999/nah-core.git /opt/nah-core && cd /opt/nah-core && sudo -H -u nahop python3 nah_core.py --selftest && sudo -H -u nahop python3 nah_back_test.py
   ~~~
3. **Run `--setup` & Save `nah_station.key` Offline:**
   ~~~bash
   cd /opt/nah-core && sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --setup --env /opt/nah-core/nah_station.env
   sudo cat /opt/nah-core/nah_station.key
   ~~~
4. **Start Service, Route Cloudflare Tunnel (`HTTP` -> `127.0.0.1:8090`), Fund Hot Vault & Verify:**
   ~~~bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --print-systemd | sudo tee /etc/systemd/system/nah-station.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now nah-station
   sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --doctor
   ~~~

---

## 6. 5-Action Merchant CLI & Live Appreciation Tuning

~~~bash
# 1. 7-point readiness check with plain-English next steps (add --json for LLMs/scripts)
sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --doctor

# 2. Non-blocking live Vault backing, sync mode, active Pockets & earnings summary (add --json for scripts)
sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --status

# 3. Watch live Station logs (Ctrl+C to exit)
sudo journalctl -u nah-station -f

# 4. Print systemd service unit
sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --print-systemd

# 5. Pre-heal 3-conf L1 state & sweep operator surplus nahs/sats to Cold Wallet (preserves 1-for-1 customer backing; add --yes for scripts)
sudo systemctl stop nah-station && sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --withdraw-all && sudo systemctl start nah-station
~~~

### Zero-Restart Block 2 Tuning as `nah` Appreciates Against `sat`

Every **20 seconds**, `StationWorker` checks `nah_station.env` and applies edits to **Block 2** live without restarting (keeping the last valid config if a typo is saved). Illustrative Block 2 presets across exchange-rate eras (tune to match your shop's ticket sizes, keeping `VAULT_KEEP_NAHS >= MAX_POCKET_NAHS`):

| Market Era (`nah` vs. `sat`) | `MIN_TRANSFER_NAH` | `MIN_POCKET_BALANCE_NAH` / `MIN_L1_WITHDRAW_NAH` | `MAX_POCKET_NAHS` / `MAX_PAYMENT_NAHS` | `VAULT_KEEP_NAHS` | `COLD_SWEEP_MIN_NAHS` |
|---|---|---|---|---|---|
| **`~1,000,000 nahs / sat` (Default)** | `100` | `100,000` | `100,000,000,000` | `100,000,000,000` | `1,000,000,000` |
| **`~1,000 nahs / sat`** | `10` | `1,000` | `100,000,000` | `100,000,000` | `1,000,000` |
| **`~1 nah / sat`** | `1` | `100` | `500,000` | `1,000,000` | `25,000` |
| **`~3 sats / nah`** | `1` | `50` | `150,000` | `300,000` | `10,000` |

---

## 7. Everyday Merchant FAQ

* **Q1: Can I run `nah-station` on the same mini-PC or server as my shop's website or POS?**
  Yes. It uses ~25 MB of RAM and binds privately to `127.0.0.1:8090`. If port `8090` is already taken (`sudo ss -tlnp | grep 8090`), set `STATION_PORT=8091` in `nah_station.env`, restart `nah-station`, and point your tunnel to `127.0.0.1:8091`.
* **Q2: Can I use Caddy or Nginx directly instead of Cloudflare Tunnel?**
  Yes. Point your domain's DNS `A` record at your server, keep `TRUST_PROXY_HEADERS=true`, set `PROXY_IP_HEADER=X-Forwarded-For` when not behind Cloudflare (adding any container proxy subnet to `TRUSTED_PROXY_IPS`), proxy `pay.yourshop.com` to `127.0.0.1:8090`, and restart both services.
* **Q3: How does my counter tablet verify a payment with `0` private keys on the tablet?**
  Display `nah:<STATION_COLD_ADDRESS>?amount=<nahs>&station=https://pay.yourshop.com&memo=<order>` on your counter screen. Poll `GET /station/v1/state/<STATION_COLD_ADDRESS>` (`"is_cold_register": true`, `recent_transfers`) or verify `GET /station/v1/receipt/<transfer_id>` using `station_pubkey_hex` from `/station/v1/info`. No wallet seed needs to be stored on the counter device.
* **Q4: How do visitors access my Station's built-in Forum?**
  Every Station hosts its own independent forum out of the box. Once `STATION_PUBLIC_URL` is set (e.g. `https://pay.yourshop.com`), visitors can load your forum at `https://pay.nahkahmotors.com/#forum` by tapping **🌐 SWITCH HOST** (or by opening any `https://pay.yourshop.com/p/<post_id>` share link). Comment (`1,000 nahs`) and topic (`100,000 nahs`) stamps add directly to your sweepable Cold Wallet surplus, and the `150,000-nah` starter Faucet runs automatically whenever available Vault surplus sits above `100,000,000 nahs`.

---

## 8. Bitcoin OG & Protocol Engineering Deep-Dives

### 8.1 Why Multi-Hop Channel Graphs & Auto-Ranked Peer Directories Fail at Retail Turnstiles

1. **Per-User UTXO Footprint & Fee-Spike Exposure:** Self-custodial channels typically require dedicated L1 UTXOs (`~120–170 vB`), watchtowers, and anchor reserves; during `50–200 sat/vB` spikes, a single channel open or stuck-HTLC force-close can burn `7,000–30,000+ sats`. Pooling recurring neighborhood counter traffic into a 1-for-1 Taproot Vault amortizes L1 block space across dense splits and Cold sweeps while preserving direct L1 self-custody for savings and cross-shop clearing.
2. **Sybil Directory Honeypot Defense:** Auto-ranked custodial peer directories invite well-funded attackers to spin up hundreds of zero-fee cloud VMs, capture top routing rankings, and sweep auto-routed deposits. `nah_back` v8.0 exposes **no `/peers` list, no `/peers/announce` gossip, and no L1 directory beacons**: wallets connect to a Station only when a user scans a real physical shop's counter QR or enters an explicit URL, while verifying 1-for-1 L1 Vault reserves on-chain.

### 8.2 Hardware `fsync()` Throughput Tiers (`SQLite WAL + synchronous=FULL`) & `pypy3`

Each `/station/v1/pocket/send` call executes **1.0** serialized `BEGIN IMMEDIATE ... COMMIT` under `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = FULL`, issuing a physical storage `fsync()` before returning a signed receipt. Because 256-bit Sparse Merkle-Sum root signing runs lazily off the write lock (cached for 60s across `512` MVCC snapshots), total liabilities update in $O(1)$ via SQLite triggers, and HTTP/1.1 Keep-Alive reuses sockets (`max=64`), single-Station write TPS tracks `secp256k1` verification plus disk `fsync()` latency:
* **Cloud VM Network Disk (`e2-micro` `pd-standard` / `pd-balanced`, `~8–20 ms` `fsync`):** `~45 – 90 TPS`.
* **Consumer M.2 NVMe (`~1.5–4 ms` `fsync`):** `~65 – 120 TPS` on `python3` · `~180 – 300+ TPS` on `pypy3` (`400 – 800+ req/s` concurrent read-only `/quote`, `/state` & `/info`).
* **Enterprise PLP NVMe (`< 0.2–0.8 ms` power-loss-protected `fsync`):** `~90 – 140 TPS` on `python3` · **`~300 – 500+ TPS` on `pypy3`**.
* **Zero-Code `pypy3` Upgrade:** Install `pypy3` (`sudo apt install -y pypy3`), point `ExecStart` in `nah-station.service` to `/usr/bin/pypy3`, and raise `WALLET_TX_LIMIT_PER_MIN` / `POCKET_MICRO_TX_LIMIT_PER_MIN` up to `10,000`/min live in `nah_station.env`.

### 8.3 Sparse Merkle-Sum Proof-of-Reserves, Co-Spend Quarantine & Equivocation Proofs

1. **Strict Integer Invariant & Parent-Revert Purge:** Each leaf in `IncrementalPorMerkleTree` equals `pockets.nah_balance` and the root sum equals `station_metrics.total_pocket_nah_balance`. User-funded 0-conf withdrawal change stays isolated (`trusted_internal = 0`) until 3 confirmations, internal Vault change stays gated behind `BROADCASTING` -> `COMPLETED` / `MEMPOOL` broadcast acceptance before chaining, and reverting an evicted unconfirmed parent immediately disarms and purges descendant unconfirmed outputs in the same SQLite transaction (preventing co-spend over-counting while reserving pending refunds from Cold sweeps).
2. **Split-View Equivocation Detection:** Each `por_root` commits to `(vault_address, por_root_hex, por_total_liabilities_nah, por_leaf_count, por_root_ts)` and carries both `por_sig_hex` (Station key) and `vault_bind_sig_hex` (proving ownership of the L1 `vault_address`). Wallets verify `verify_por_merkle_sum_proof(..., require_vault_bind=True)`, check on Bitcoin L1 that `vault_address` holds `>= por_total_liabilities_nah` in confirmed `nahs`, and cross-check `(por_seq, por_root_hex, por_total_liabilities_nah)` against public `GET /station/v1/info`. Two distinct signed roots at the same `por_seq` form a self-contained cryptographic proof of equivocation.

### 8.4 Auth-First Pre-DB Deposits, Atomic WAL-Snapshot Burn Guard & Pruned `chainstate` Finalization

* **Auth-First Pre-DB Broadcast & 14-Day Mempool Retention:** `/station/v1/pocket/deposit` verifies BIP-340 Schnorr auth before raw-tx lookups, enforces 4-hop confirmed `nah` input backing (rejecting Station-owned inputs and ambiguous unconfirmed open-pointer Runestones), and broadcasts unbroadcast transactions to Bitcoin *before* opening `write_tx()` — so invalid or already-spent deposits fail at the mempool gate with zero SQLite writes. Accepted mempool deposits retain for 14 days (`CONFIRMING_DEPOSIT_TTL_SECONDS = 1,209,600`) to weather multi-day fee spikes.
* **Atomic WAL-Snapshot Burn Guard & `gettxspendingprevout`:** `_LocalNahSqliteReader.get_outpoint_nah_snapshot` reads `(nah_record, snap_tip)` in one `BEGIN DEFERRED` WAL snapshot bounded by the fork-hash-locked `effective_tip` (with fail-closed `spent_in_height` resolution and `HYBRID_NODE` `chainstate` checks) so plain-BTC fee coins require `nah_known == True` and `nah_amount == 0`. On Bitcoin Core 24+, `gettxspendingprevout` detects mempool spends of confirmed UTXOs in one RPC call.
* **Vault + External Pruned `chainstate` Disambiguation:** When a pruned Sovereign node (`txindex=0`) resumes after `> 144` blocks of downtime — once raw blocks and `nah_core` undo rows have aged out — `verify_pruned_3conf_finalization` probes both expected Vault change outputs and external non-`OP_RETURN` outputs (such as withdrawal `vout 1`) against unpruned Bitcoin `chainstate` and `nah_core` records, finalizing confirmed 0-change withdrawals via their live external output while reverting evicted conflicting spends cleanly.

---

## 9. LLM-Assisted Troubleshooting & 5-Point Security Audit Guide

`nah-core` consists of **7 pure-stdlib Python files** (`nah_core.py` at ~645 lines + 5 `nah_back_*.py` production modules + `nah_back_test.py` at ~1,195 lines) arranged in a strict acyclic DAG (`Layer 0 -> Layer 6`) with `LLM Architectural Contract` headers on each file.

### A. 7 Checkpoints Verified by `--doctor [--json]`

Running `python3 nah_back_pocket.py --env nah_station.env --doctor` (safe in read-only mode while the daemon is live) checks:
1. **`config_file`:** `nah_station.env` syntax, bounds, non-symlink path & `0600` permissions.
2. **`master_key`:** 64-hex `nah_station.key` (`0600`), non-symlink path & `nah/master/v8` Vault/Station derivation.
3. **`cold_wallet`:** Personal `bc1p` `STATION_COLD_ADDRESS` distinct from Vault, signing key, NUMS placeholder & active customer Pockets.
4. **`sqlite_ledger`:** Read-only `PRAGMA quick_check(1)`, `.lock` daemon probe & live Vault-bound PoR signature verification.
5. **`timechain_sync`:** Local `bitcoind` + `nah_core.py` block-hash fork lock (`SOVEREIGN_NODE`) or `EXPLORER_API` + `FALLBACK_MEMPOOL_API` tip quorum (`CLOUD_EXPLORER`).
6. **`vault_reserves`:** 1-for-1 Vault `nah` backing (`vault_nahs >= pocket_liabilities_nahs`) + plain-`sat` fee reserve (scanning live L1 Vault UTXOs if the daemon has not started yet).
7. **`public_endpoint`:** Optional DNS-pinned HTTPS probe of `STATION_PUBLIC_URL/station/v1/info` verifying tunnel routing, pubkey match & Vault-bound PoR signatures.

### B. 5-Point Security Audit Checklist for Protocol Reviewers

1. **Zero-Dependency Surface, `0600` WAL Precreation & Strict Acyclic DAG (`test.yml` Gate):** Imports restricted to `sys.stdlib_module_names` and lower DAG layers (`0 -> 1 -> 2 -> 3 -> 4 -> 5 -> 6`); zero `eval`/`exec`/`pickle`/`ctypes`/`subprocess`; `ensure_0600_db_files(precreate=True)` and `nah_core.init_db` create SQLite files at `0600` (`O_NOFOLLOW`) prior to WAL initialization.
2. **1-for-1 Solvency, Keyless Cold Checkout, PoW Starter Faucet, Atomic Forum Stamps, Sybil-Proof Earned-Zap Topic Unlock, `PREPARED` Grief Guard & Proportional Full-Sweep Surge Absorption (`nah_back_bank.py`, `nah_back_station.py`, `nah_back_pocket.py`):** SQLite triggers maintain `total_pocket_nah_balance` in $O(1)$ synced to `IncrementalPorMerkleTree` on `COMMIT`; outflows and starter faucet claims enforce `tot_l <= eff_v` (with faucet grants bounded by a `100,000,000-nah` unallocated Vault surplus floor, `20`-bit SHA-256 PoW, and IP + `/24` and `/48` subnet rate limits); `/station/v1/pocket/send` and 1-step atomic `board_post_pay` / `board_comment_pay` to `STATION_COLD_ADDRESS` extinguish liability into sweepable surplus (validating topic unlock via either 1 credited L1 Top-Up or `100,000+ nahs` net earned from L1-backed Pockets minus non-Cold outflows, rolling back cleanly on validation errors with `0 nahs` burned, and preserving `signal_zaps` receipts across 7-day micro-receipt pruning); `assert_recipient_pocket_can_receive_ro` blocks sub-floor dust griefing against active `PREPARED` full-sweep withdrawals; and `execute_sponsored_withdrawal` absorbs sub-floor surge-decay remainders strictly on full sweeps (`rem_bal <= max(10, spons_fee_nah * 3)` within signed `max_sponsored_fee_nah`).
3. **Runestone `0x6a5d` Conservation, `ord` `Flag::Etching`/`Flag::Terms` Tag Parity & Atomic WAL-Snapshot Burn Guard (`nah_core.py`, `nah_back_keys.py`, `nah_back_bank.py`, `nah_back_node.py`):** First-match `0x6a5d` decoding and strict `Flag::Etching` (`tags 1, 3, 4, 5, 6`) / `Flag::Terms` (`tags 8, 10, 12, 14, 16, 18`) consumption match canonical `ord` and `nah_core.py` v2.2.1; L1 builders and `verify_and_assemble_signed_withdrawal` pass `verify_nah_conservation_gate`; and plain-BTC fee coins require `nah_known == True` and `nah_amount == 0` within an atomic `BEGIN DEFERRED` WAL snapshot.
4. **Pre-DB Deposit Broadcast, Zombie Disarming, Co-Spend Purge & Pruned `chainstate` Finalization (`nah_back_node.py`, `nah_back_station.py`, `nah_back_pocket.py`):** Unbroadcast deposits pass `broadcast_raw_tx` before writing to SQLite; rejected withdrawal broadcasts disarm `raw_tx_hex = ''` before HTTP `400`; parent reverts purge descendant unconfirmed outputs without penalizing innocent users; and `verify_pruned_3conf_finalization` probes both Vault and external outputs on unpruned `chainstate`.
5. **RFC 9112/9110 HTTP/1.1, Proxy-Aware Per-IP Concurrency, `CF-Connecting-IP` Priority, CSP-Nonced `/p/<post_id>` Cards, `scantxoutset` Gating & DNS-Pinned SSRF (`nah_back_keys.py`, `nah_back_node.py`, `nah_back_pocket.py`):** Single `Host`, zero-body `HEAD` (including error and `/p/<post_id>` HTML responses), `Transfer-Encoding` presence rejection, ASCII-digit `Content-Length`, gated `100-continue`, loopback-scoped PNA `OPTIONS`, `PROXY_IP_HEADER`-first IP extraction with active per-IP request concurrency (`_per_ip_conn_cap` -> HTTP `429`), `12`/min gated `/station/v1/coins` scans, `30`/min forum search rate limit, strict-escaped CSP-nonced `/p/<post_id>` OpenGraph preview cards, and DNS-pinned `_PinnedHTTPConnection` blocking private, loopback, CGNAT, link-local, and IPv6 NAT64/6to4/Teredo targets.

---

## 10. Complete Constants Reference: Configurable vs. Immutable

### A1. Configurable Constants — Hot-Reloaded Live Within 20s (`nah_station.env` Block 2 — 33 Keys)

| Constant (`nah_station.env`) | Default | Valid Bounds | Behavior |
|---|---|---|---|
| **Identity & Checkout URLs** | | | |
| `STATION_COLD_ADDRESS` | *(Set in `--setup`)* | Personal `bc1p...` | Offline Cold Wallet for keyless counter QR checkouts, forum stamps, automatic Cold sweeps & `--withdraw-all`. |
| `STATION_PUBLIC_URL` | `""` *(private)* | `https://...` (`<= 160` chars) | Optional public HTTPS checkout URL bound into `vault_bind_sig_hex`, `/p/<post_id>` `og:url` & `nah:` QR quotes. |
| `COLD_WALLET_URL` | `https://nahkahmotors.com` | `https://...` URL | Direct Bitcoin L1 Cold Wallet URL cited when transfers exceed Pocket caps. |
| `PAY_APP_URL` | `https://pay.nahkahmotors.com` | `https://...` URL | Public `nah-pay` web app shell URL targeted by `/p/<post_id>` OpenGraph/iMessage social share redirects. |
| **Fee Schedule** | | | |
| `SEND_FEE_PPM` | `1` | `0 .. 50,000` | Local Pocket payment fee in `nahs` per `1,000,000 nahs` (`1 ppm = 0.0001%`; `0` = free counter taps). |
| `L1_EXIT_FEE_SATS` | `330` | `0` or `330 .. 50,000` | Service fee (`sats`) harvested on Layer 1 Pocket withdrawals & cross-Station L1 payouts. |
| `SPONSORED_NAH_PER_KSAT` | `0` *(opt-in)* | `0 .. 10,000,000,000` | Base price in `nahs` per `1,000 sats` for 1-round `0-sat` sponsored L1 withdrawals (`0` = disabled). |
| `SPONSORED_MAX_FEERATE` | `25.0` | `0.1 .. 1,000.0` sat/vB | Maximum 30-min Bitcoin feerate at which `0-sat` sponsored withdrawals remain active. |
| `MIN_RELAY_FEERATE` | `0.1` | `0.1 .. 1,000.0` sat/vB | Minimum Bitcoin relay feerate floor enforced across L1 withdrawals & treasury txs. |
| **Pocket & Micro-Transaction Bounds** | | | |
| `MIN_TRANSFER_NAH` | `100` | `1 .. 85.3T` | Minimum local Pocket transfer or keyless counter QR sale size (`nahs`). |
| `MIN_L1_WITHDRAW_NAH` | `100000` | `1 .. 85.3T` | Minimum Bitcoin Layer 1 withdrawal or cross-Station L1 payout size (`nahs`). |
| `MIN_POCKET_BALANCE_NAH` | `100000` | `1 .. 85.3T` | Base non-zero customer Pocket balance floor in `nahs` (full sweeps to `0` absorb `<= 2 nahs` dust). |
| `MAX_POCKET_NAHS` | `100000000000` | `MIN_POCKET .. 85.3T` | Maximum single customer Pocket balance (`100B nahs` default). |
| `MAX_PAYMENT_NAHS` | `100000000000` | `MIN_TRANSFER .. 85.3T` | Maximum single local Pocket transfer (`nahs`). |
| `MAX_ACTIVE_POCKETS` | `100000` | `1 .. 50,000,000` | Maximum simultaneous non-zero customer Pockets on this Station. |
| `POCKET_MICRO_TX_THRESHOLD_NAH` | `10000` | `1 .. 85.3T` | Threshold (`nahs`) below which non-forum transfers count as micro-receipts (pruned after 7 days; `signal_zaps` preserved). |
| `POCKET_MICRO_TX_LIMIT_PER_MIN` | `20` | `1 .. 10,000` | Per-wallet rate limit (tx/min) for micro-transfers below `POCKET_MICRO_TX_THRESHOLD_NAH`. |
| `WALLET_TX_LIMIT_PER_MIN` | `60` | `1 .. 10,000` | Per-wallet overall rate limit (req/min); scales per-IP HTTP ceilings (`3x` POST / `6x` GET). |
| `MAX_TRANSFERS_RING_BUFFER` | `100000` | `1,000 .. 10,000,000` | Maximum signed payment receipts retained in SQLite. |
| `PREP_LOCK_SECONDS` | `120` | `30 .. 3,600` | Coin reservation lock lifetime (seconds) for prepared 2-round L1 withdrawals. |
| **Vault Harvest & Parallel Splits** | | | |
| `VAULT_KEEP_NAHS` | `100000000000` | `0 .. 85.3T` | Available operator `nahs` kept in Hot Vault above 1-for-1 Pocket backing before Cold sweeps. |
| `COLD_SWEEP_MIN_NAHS` | `1000000000` | `1 .. 85.3T` | Minimum surplus batch of `nahs` swept to Cold Storage (`1B nahs` default). |
| `VAULT_KEEP_SATS` | `100000` | `50,000 .. 2.1Q` | Working plain-`sat` reserve ceiling (`sats`) kept in Hot Vault on `sat` Cold sweeps. |
| `COLD_SWEEP_MIN_SATS` | `25000` | `546 .. 2.1Q` | Minimum surplus batch of `sats` swept to Cold Storage (`25,000 sats` default). |
| `MIN_NAH_SWEEP_GAS_SATS` | `60000` | `50,000 .. 2.1Q` | Minimum liquid Vault `sats` required before executing a `nah`-only Cold sweep. |
| `COLD_SWEEP_MAX_FEERATE` | `5.0` | `0.1 .. 1,000.0` sat/vB | Maximum economy feerate allowed for automatic Cold Wallet profit sweeps. |
| `AUTO_SPLIT_MAX_FEERATE` | `5.0` | `0.1 .. 1,000.0` sat/vB | Maximum economy feerate for routine packet splits, fee-coin fanouts & consolidations. |
| `BOOTSTRAP_SPLIT_MAX_FEERATE` | `15.0` | `0.1 .. 1,000.0` sat/vB | Higher feerate ceiling allowed when splitting a single initial lump UTXO on Day 1. |
| `TARGET_VAULT_PACKETS` | `6` | `1 .. 28` | Target parallel 3-conf Vault `nah` packets maintained for concurrent L1 withdrawals. |
| `TARGET_SAT_UTXOS` | `4` | `1 .. 28` | Target parallel 3-conf plain-`sat` fee coins maintained in the Vault. |
| `MIN_LUMP_SPLIT_NAHS` | `100000000` | `2 .. 85.3T` | Minimum Vault packet size (`nahs`) eligible for automatic parallel splitting. |
| `LOW_FREE_NAHS_ALERT` | `100000000` | `0 .. 85.3T` | Available Vault `nahs` warning threshold for `LOW_FREE_NAH` status (`0` disables warning). |
| `LOW_USABLE_SATS_ALERT` | `50000` | `50,000 .. 2.1Q` | Usable plain-`sat` reserve warning threshold for `LOW_FEE_SATS` status. |

### A2. Configurable Constants — Boot-Only (`nah_station.env` Block 1; Require `systemctl restart nah-station`)

| Constant (`nah_station.env`) | Default | Behavior |
|---|---|---|
| `STATION_HOST` / `STATION_PORT` | `127.0.0.1` / `8090` | Local Keep-Alive HTTP/1.1 bind address (IPv4 or IPv6 `::1`) and port behind Cloudflare Tunnel, Caddy, or Nginx. |
| `MAX_HTTP_WORKERS` | `32` | Bounded HTTP worker thread-pool size (`2 .. 256`; inflight socket semaphore = `2x`; Keep-Alive active up to `75%` load). |
| `TRUST_PROXY_HEADERS` | `false` (`true` if public URL set) | Trusts forwarded client IP headers from `TRUSTED_PROXY_IPS` so tunnel users do not share `127.0.0.1`'s rate bucket. |
| `TRUSTED_PROXY_IPS` | `127.0.0.1,::1` | Comma-separated proxy IP/CIDR allowlist authorized to supply forwarded client IPs. |
| `PROXY_IP_HEADER` | `CF-Connecting-IP` | Primary forwarded client-IP header checked first (`CF-Connecting-IP`, with `X-Forwarded-For` right-to-left fallback). |
| `STATION_DB_PATH` | `nah_station.sqlite` | Exclusive-locked WAL `synchronous=FULL` Station SQLite database (`0600`, precreated prior to WAL sidecars). |
| `STATION_KEY_PATH` | `nah_station.key` | 64-hex-character (`32-byte`) Station master private key file (`0600`). |
| `NAH_CORE_DB` | Auto-detected or `none` | Local `nah_core.py` v2.2.1 SQLite path (`nah_core_pruned.sqlite`) in Sovereign mode. |
| `BTC_RPC_URL` | `http://127.0.0.1:8332` or `none` | Local Bitcoin Core JSON-RPC endpoint in Sovereign mode (`none` in Cloud Explorer mode). |
| `BTC_RPC_COOKIE` | `~/.bitcoin/.cookie` or `none` | Bitcoin Core `.cookie` file path for passwordless local RPC authentication. |
| `BTC_RPC_USER` / `BTC_RPC_PASS` | `""` / `""` | Optional Bitcoin Core RPC username/password when not using `.cookie` auth. |
| `EXPLORER_API` | `none` (Sovereign) / `https://api.nahkahmotors.com` (VM) | Remote `nah` + Esplora REST endpoint (`none` disables third-party explorer queries). |
| `FALLBACK_MEMPOOL_API` | `none` (Sovereign) / `https://mempool.space/api` (VM) | Secondary Esplora failover & 60s tip-stall quorum endpoint when `EXPLORER_API` is enabled. |
| `ALLOW_LOOPBACK_HTTP` | `false` *(optional)* | Permits `http://127.0.0.1` Station URLs and loopback PNA `OPTIONS` headers strictly for local wallet testing. |

### B. Immutable Protocol & Timechain Consensus Constants

| Category | Immutable Constants & Values |
|---|---|
| **Rune & Supply Anchors** | `NAH_RUNE_NAME = "NAH•SOVEREIGN•DIAMOND"`, `RUNE_BLOCK = 946,855`, `RUNE_TX = 118`, Etched Premine `= 148,300,000,000,000 nahs` (`63,000,000,000,000 nahs` sitting at the unspent 2009 Bitcoin Genesis coinbase address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`), `MAX_CIRCULATING_NAHS = 85,300,000,000,000`, `MAX_SATS_SUPPLY = 2,100,000,000,000,000`, `STATION_VERSION = "8.0"`, `PROTOCOL_TAG_V = "v80"`, `SQLITE_SCHEMA_VERSION = 800` (15 SQLite tables). |
| **Finality, Cooldown & Retention Windows** | `MIN_L1_CONFIRMATIONS = 3` (uniform across deposits, fee coins, user-funded withdrawal change isolation via `trusted_internal = 0`, single unconfirmed standard withdrawal cap per wallet, and `SPENT_3CONF` Vault UTXO tombstoning), `REORG_SAFETY_DEPTH = 144` blocks (`nah_core.py`), `QUORUM_MAX_TIP_DELTA_BLOCKS = 2` (exact `eff_tip` block-hash fork lock between `bitcoind` and `nah_core.py`, plus 60s `FALLBACK_QUORUM_TTL_SEC` tip-stall check pausing Explorer-mode writes if `FALLBACK_MEMPOOL_API` leads by `> 4` blocks), `MAX_SPENT_DEPOSIT_REGISTER_CONFS = 1,008` (7d spent-deposit recovery window), `CONFIRMING_DEPOSIT_TTL_SECONDS = 1,209,600` (14d mempool deposit retention), `DEPOSIT_LOCK_TTL_SECONDS = 900`, `DEPOSIT_MISSING_TTL_SECONDS = 1,800`, `WITHDRAW_MISSING_REVERT_GRACE_SEC = 60`, `EVICTION_PENALTY_SECONDS = 900` (scoped strictly to user BTC fee-coin double-spends), `EXPIRED_PREP_COOLDOWN_SECONDS = 300`, `CANCEL_WITHDRAW_COOLDOWN_SECONDS = 30`, `SPONSORED_WITHDRAW_COOLDOWN_SECONDS = 15`, `POR_PROOF_MAX_AGE_SEC = 900`, `POR_ROOT_MAX_CACHE_AGE_SEC = 60`, `MICRO_RECEIPT_RETENTION_SECONDS = 604,800` (7d; preserves `signal_zaps` forum receipts), `TERMINAL_RETENTION_SECONDS = 2,592,000` (30d), `FAUCET_RETENTION_SECONDS = 7,776,000` (90d), `SIGNAL_POST_RECEIPT_MAX_AGE_SEC = 900`, `SIGNAL_POST_COOLDOWN_SECONDS = 600`, `SIGNAL_COMMENT_COOLDOWN_SECONDS = 15`. |
| **Bitcoin Relay, Carrier, Surge & Faucet/Board Floors** | `VAULT_EMERGENCY_SATS = 50,000` (single plain-`sat` Vault operational floor), `INTERNAL_CARRIER_SATS = 330`, `EXTERNAL_CARRIER_SATS = 546`, `BIP125_MIN_RBF_DELTA = 150`, `MAX_OP_RETURN_RELAY_BYTES = 83`, `CARRIER_PEEL_STEADY_SATS = 25,000`, `CARRIER_PEEL_LOW_RESERVE_SATS = 5,000`, `MIN_VAULT_FEE_SATS = 22`, `MIN_WITHDRAW_FEE_SATS = 30`, `MIN_USER_SAT_UTXO = 1,000`, `MAX_SAFE_FEE_SATS = 500,000`, `USER_FEE_JITTER_RATIO = 0.85`, `SURGE_BASE_BPS = 10,000`, `SURGE_RATCHET_STEP_BPS = 1,500`, `SURGE_MAX_BPS = 100,000`, `SURGE_DECAY_HALF_LIFE_SEC = 300`, `FAUCET_CLAIM_AMOUNT_NAH = 150,000`, `FAUCET_MIN_SURPLUS_FLOOR_NAH = 100,000,000`, `FAUCET_POW_DIFFICULTY_BITS = 20`, `FAUCET_CHALLENGE_TTL_SEC = 120`, `FAUCET_MAX_CLAIMS_PER_IP_24H = 1`, `FAUCET_MAX_CLAIMS_PER_SUBNET_24H = 3`, `FAUCET_MAX_CLAIMS_PER_HOUR = 30`, `SIGNAL_POST_MIN_ZAP_NAH = 100,000`, `SIGNAL_COMMENT_MIN_ZAP_NAH = 1,000`, `SIGNAL_POST_MAX_BODY_CHARS = 50,000`, `SIGNAL_COMMENT_MAX_BODY_CHARS = 17,000`, `SIGNAL_POST_PREVIEW_CHARS = 2,400`, `SIGNAL_POST_MAX_PER_HOUR = 12`, `SIGNAL_COMMENT_MAX_PER_HOUR = 180`, `SIGNAL_BOARD_MAX_POSTS = 60`, `SIGNAL_THREAD_MAX_COMMENTS = 500`, `SIGNAL_MAX_COMMENT_DEPTH = 6`. |
| **Batch, RPC, MVCC & HTTP Topology Caps** | `MVCC_MAX_SNAPSHOTS = 512`, `READONLY_POOL_MAX = 8`, `MAX_SPLIT_PACKETS = 7` (fits `<= 83`-byte `OP_RETURN`), `MAX_CONSOLIDATE_INPUTS = 12`, `MAX_TREASURY_SWEEP_INPUTS = 12`, `MAX_VAULT_INPUTS_PER_WITHDRAW = 12`, `MAX_USER_SAT_INPUTS_PER_WITHDRAW = 4`, `MAX_WITHDRAW_CHANGE_PACKETS = 2`, `MAX_VAULT_MEMPOOL_DEPTH = 4`, `MAX_RPC_RESP_BYTES = 16,777,216` (`16 MB` full 4MW block RPC cap), `MAX_OUTPOINT_HINTS = 32`, `MAX_DEPOSIT_ANCESTOR_FETCHES = 64`, `COIN_SCAN_IP_LIMIT_PER_MIN = 12`, `FAUCET_REQ_IP_LIMIT_PER_MIN = 15`, `BOARD_POST_IP_LIMIT_PER_MIN = 6`, `BOARD_COMMENT_IP_LIMIT_PER_MIN = 24`, `BOARD_SEARCH_IP_LIMIT_PER_MIN = 30`, `MAX_FORUM_JSON_BODY_BYTES = 524,288`, `HTTP_REQUEST_DEADLINE_SEC = 15.0`, `HTTP_MAX_HEADERS = 48`, `HTTP_MAX_HEADER_LINE_BYTES = 8,192`, `HTTP_MAX_KEEPALIVE_REQS = 64`, `HTTP_KEEPALIVE_IDLE_SEC = 4.0`. |
| **Cryptography & Signature Domains** | Hedged constant-step BIP-340 Schnorr signing (`secrets.token_bytes(32)` `aux_rand`); NUMS `DEFAULT_COLD_ADDRESS` (`nah/nums/v8`); `nah/master/v8` subkey derivation (preserving existing 64-char `nah_station.key` Vault and Station addresses); `nah/por_blind/v8`, `nah/por_leaf/v8`, `nah/por_node/v8`, `nah/por_root/v8`, `nah/vault_bind/v8`, `nah/station_auth/v8`, `nah/payment_receipt/v8`, and `nah/faucet_chal/v8` cryptographic domains. |

---

## 11. Reference Architecture, Public HTTP/1.1 API & Cryptographic Spec

### A. 7-Module Acyclic DAG Architecture

~~~bash
git clone https://github.com/geminibrc9999/nah-core.git
cd nah-core
python3 nah_core.py --selftest
python3 nah_back_test.py
~~~

| Module | Technical Scope |
|---|---|
| **`nah_core.py` (v2.2.1)** | **Layer 1 Pruned Verifier (DAG Layer 0):** Anchors at block `946,855` (`tx 118`) to verify fixed `nah` supply, `0` divisibility, and `0%` inflation from on-chain data; enforces canonical `ord` `Flag::Etching` / `Flag::Terms` Runestone tag gating; verifies 80-byte PoW headers and `CVE-2012-2459` Merkle trees on pruned Bitcoin Core (`prune=5000` recommended, `txindex=0`) in `< 10 MB` `0600` non-symlink SQLite (`nah_utxos`, `indexed_blocks`, `nah_meta`). |
| **`nah_back_keys.py` (v8.0)** | **Keys, Signatures, Codecs, SQLite Primitives & Config (DAG Layer 1 — `0` internal imports):** Constant-step 64-window `secp256k1`, Bech32m `bc1p` & NUMS `DEFAULT_COLD_ADDRESS` (`nah/nums/v8`), hedged BIP-340 Schnorr, zero-wipe `0600` `nah/master/v8` key derivation, SegWit `v2` codec & `TapSighashMidstate`, 83-byte `ord` first-match `0x6a5d` Runestone codec (with `Flag::Etching`/`Flag::Terms` gating) & conservation gate, signed auth/receipt (`station_fee_sats`)/PoR/Vault-bind envelopes, IPv6 tunnel SSRF & `PROXY_IP_HEADER`-first IP validators (`resolve_client_ip`), IPv6 `/64` `BoundedLRUBuckets`, precreated `0600` SQLite WAL/lockfile & read-only snapshot helpers, and 2-block `StationConfig` (`PAY_APP_URL`) + `.env` & `systemd` renderers. |
| **`nah_back_bank.py` (v8.0)** | **Pocket Rules, QR URIs, Vault PoR Tree & L1 Planners (DAG Layer 2):** Pure-function Pocket fee/floor/spendable-bound transitions (`<= 2-nah` full-sweep dust absorption), single-floor `50,000-sat` (`VAULT_EMERGENCY_SATS`) reserve & carrier-peel math, surge-priced exit quotes & `nah:` QR URI decoder; thread-safe 256-bit `512`-snapshot MVCC Sparse Merkle-Sum 1-for-1 backing tree (`IncrementalPorMerkleTree` + `verify_por_merkle_sum_proof`) with blinded leaves & Vault-bind signatures; `TapSighash`-verified 2-round standard & 1-round `0-sat` sponsored L1 withdrawal builders (`recipient_address`); and self-funding 7-way packet splits & `>= 50%` yield-gated consolidations (with plain-`sat` fee-coin fallback), fee-coin fanouts, hands-off Cold sweeps & Cold evacuation planners. |
| **`nah_back_node.py` (v8.0)** | **Timechain & Public Self-Probe Transport (`StationNodeClient` — DAG Layer 3):** Auto-detected Sovereign pruned Bitcoin Core JSON-RPC client (`16 MB` 4MW-block cap, `height_hint` `getrawtransaction`, `gettxspendingprevout` mempool spend lookup, `vout 0..63` `get_tx_status` probes, fail-closed `bestblock` `gettxout` & `get_tx_undo_prevouts` heights, `CACHED_ONLY`/`NONBLOCKING` `(tip, block_hash)`-cached `scantxoutset`, pre-`946,855` BTC fee-coin support) + fork-hash-locked atomic `BEGIN DEFERRED` WAL-snapshot `nah_core.py` adapter; DNS-pinned SSRF-safe Cloud Explorer HTTP client (trailing-slash-safe 3xx redirects, `FALLBACK_MEMPOOL_API` failover & 60s tip-stall quorum) + `probe_public_station_info`; Runestone burn-guarded coin scanner & 4-hop deposit verifier. |
| **`nah_back_station.py` (v8.0)** | **`StationDB` WAL/RO Persistence & Single-Thread `StationWorker` (DAG Layer 4):** Exclusive-locked `0600` `WAL + synchronous=FULL` `StationDB` (`schema 800`, 15 tables) with pooled concurrent read-only snapshots, trigger-driven $O(1)$ `total_pocket_nah_balance` & `por_dirty_addrs` MVCC staging, broadcast-staged `EFFECTIVE_VAULT_V_SQL`, `PREPARED` full-sweep dust-grief guard, 14-day mempool deposit retention, descendant unconfirmed-output purge & pending-refund sweep protection on parent revert, `150,000-nah` `20`-bit PoW starter faucet & Proof-of-Zap Free-Speech Forum persistence (Sybil-proof Earned-Zap topic unlock, pre-debit validators, `SUBSTR` feed projection, `comment_offset` pagination, `forum_refs` & 7-day `signal_zaps` receipt preservation), and 30-day L1 reconciliation; plus single-thread `StationWorker` (20s `.env` hot-reloader, depth-ordered 3-conf `heal_inflight_l1()`, Vault+external `chainstate` pruned finalization, 60s L1 sync & treasury upkeep cascade). |
| **`nah_back_pocket.py` (v8.0)** | **Merchant Pocket API Service, 5-Action CLI & HTTP/1.1 Server (DAG Layer 5):** `StationBank` (`/info`, `/healthz`, `/state` with `forum_refs`, `scantxoutset`-gated `/coins`, `/por/proof`, `/receipt`, single-snapshot `/quote` with `direct_to_cold_register` & `max_withdraw_nah`, auth-first pre-DB-broadcast `/pocket/deposit`, instant `/pocket/send` with keyless `STATION_COLD_ADDRESS` liability extinguishment & atomic `board_post_id` / `board_comment_id` forum zap tallying, 2-round `/pocket/withdraw/*` with zombie-rebroadcast disarming, 1-round `0-sat` `/pocket/withdraw/sponsored`, stateless HMAC + SHA-256 PoW `/faucet/*`, atomic 1-step `/board/post` + `/board/comment`, `/board` with `?author=`, and CSP-nonced `/p/<post_id>` OpenGraph preview cards); 5-action CLI (`--setup`, `--status`, `--doctor`, `--print-systemd`, `--withdraw-all`); and RFC 9112/9110 Keep-Alive `StationHTTPServer` (zero-body `HEAD`, single `Host`, `Transfer-Encoding` rejection, ASCII-digit `Content-Length`, proxy-aware `acquire_active_ip_slot` per-IP cap, loopback PNA `OPTIONS` & `100-continue` gate). |
| **`nah_back_test.py` (v8.0)** | **5-Stage Offline Verification Suite (DAG Layer 6):** Covers `secp256k1` / BIP-340 Schnorr, `ord` first-Runestone & non-etching/non-terms Cenotaph parity, `station_fee_sats` receipt binding, MVCC Sparse Merkle-Sum PoR proofs (+ 250-step multi-Pocket fuzz), co-spend parent-revert purge, `0600` WAL/lockfile permissions, atomic WAL-snapshot burn guard, fail-closed undo heights, Explorer trailing-slash redirects, keyless `100-nah` `STATION_COLD_ADDRESS` checkout + Cold evacuation, `PREPARED` grief guard, partial/full `0-sat` surge decay, pruned 0-change finalization, `--doctor`, `.env` hot-reload, proxy per-IP HTTP `429` caps, RFC 9112/9110 HTTP/1.1 framing, zero-downtime forum schema migration, PoW faucet, Sybil-proof Earned-Zap topic unlock + wash-back revocation, 1-step atomic `50,000`-char posts & `17,000`-char comments, `/p/<post_id>` OpenGraph cards, comment pagination & 7-day `signal_zaps` retention. |

### B. Zero-Admin Public HTTP/1.1 Pocket API (`/station/v1` — 13 Endpoint Groups)

| Method & Path | Purpose |
|---|---|
| `GET /healthz` · `GET /station/v1/healthz` · `HEAD /healthz` | Live 1-for-1 solvency, timechain sync & background worker health check (`200` / `503`; zero-body on `HEAD`). |
| `GET /station/v1/info` · `GET /info` · `GET /` · `HEAD /station/v1/info` | Public Station pubkey, Hot Vault address, `cold_address` counter QR target, `pay_app_url`, signed PoR root, `vault_bind_sig_hex`, fee schedule, treasury policy & starter faucet availability. |
| `GET /station/v1/quote` · `POST /station/v1/quote` | Read-only single-snapshot fee quote, `nah:` QR URI decoder, `direct_to_cold_register` flag, `max_withdraw_nah` `0-sat` ceiling & local-vs-L1 rail selector. |
| `GET /station/v1/state/<bc1p_addr>` | Atomic wallet (or keyless `is_cold_register` POS) snapshot + Vault-bound Sparse Merkle-Sum proof, `next_auth_nonce`, spendable bounds, starter faucet & Earned-Zap topic-unlock status, recent transfers & `forum_refs`. |
| `GET /station/v1/coins/<bc1p_addr>` | Verified 3-conf `nah_coins`, Runestone-burn-guarded `btc_fee_coins` & `confirming_coins` (pass `?sat_hints=txid:vout,...` for 0-scan fee-coin or PSBT sponsor lookup; blocked on `cold_address`). |
| `GET /station/v1/por/proof/<bc1p_addr>` | Standalone Vault-bound 256-bit Sparse Merkle-Sum inclusion/non-inclusion proof & Pocket liability breakdown. |
| `GET /station/v1/receipt/<transfer_id>` | Station-signed BIP-340 Schnorr payment, faucet, deposit, or L1 withdrawal/payout receipt (`404` if unknown). |
| `POST /station/v1/pocket/deposit` | Auth-first, pre-DB-broadcast, Station-input, 4-hop confirmed `nah`-input & multi-party PSBT-guarded Bitcoin Layer 1 Vault deposit registration. |
| `POST /station/v1/pocket/send` | Instant (`< 100 ms`) 1-tap flat-fee local Pocket transfer (keyless counter QR checkout to `STATION_COLD_ADDRESS`, or atomic forum post/comment zap via optional `board_post_id` or `board_comment_id`). |
| `POST /station/v1/pocket/withdraw/prepare` · `POST /station/v1/pocket/withdraw/confirm` · `POST /station/v1/pocket/withdraw/cancel` · `POST /station/v1/pocket/withdraw/sponsored` | Carrier-accreting 2-round user-fee-coin L1 withdrawal (`prepare` / `confirm` / `cancel`) or opt-in 1-round `0-sat` sponsored L1 withdrawal (`sponsored`) to self or any `bc1p` `recipient_address`. |
| `GET /station/v1/faucet/challenge` · `GET /station/v1/faucet/challenge/<bc1p_addr>` · `POST /station/v1/faucet/challenge` · `POST /station/v1/faucet/claim` | Stateless HMAC-bound `20`-bit SHA-256 Proof-of-Work challenge & Schnorr-authenticated `150,000-nah` starter faucet grant (`POCKET_FAUCET` receipt) for brand-new `0-balance` Pockets. |
| `GET /station/v1/board` · `GET /station/v1/board/post/<post_id>` · `POST /station/v1/board/post` · `POST /station/v1/board/comment` | Proof-of-Zap Free-Speech Forum feed (`hot`/`new`/`top`/`genesis` sorting, `?author=<bc1p_addr>`, search & pagination), full-text thread & paginated nested comments (`?comment_offset=`, `<= 50,000`-char posts, `<= 17,000`-char comments up to `depth 6`), 1-step atomic `100,000+ nah` topic publication (unlocked by 1 L1 Top-Up or `100,000+ nahs` in net Earned Zaps from L1-backed members) & 1-step atomic `1,000+ nah` comment publication. |
| `GET /p/<post_id>` · `GET /station/v1/p/<post_id>` · `HEAD /p/<post_id>` | Read-only OpenGraph / iMessage social preview card (`?c=<comment_id>` optional; strict-escaped HTML5 with CSP-nonced redirect to `PAY_APP_URL/#post:<post_id>[:<comment_id>]`, `404` if unknown, zero-body on `HEAD`). |

### C. Byte-Exact BIP-340 Transcripts & Sparse Merkle-Sum Verification Spec (`nah pay` & OG Auditors)

Signatures use standard BIP-340 `tagged_hash(tag, data) = SHA256(SHA256(utf8(tag)) || SHA256(utf8(tag)) || data)` and x-only `secp256k1` Schnorr verification. Transcripts format `bc1p` addresses and hex IDs (`txid`, `withdrawal_id`, `transfer_id`, `por_root_hex`, `station_pubkey_hex`) in lowercase ASCII and integers in base-10 ASCII without commas or leading zeros:

1. **Wallet `POST` Authentication (`auth_sig_hex`, signed by caller's `bc1p` x-only pubkey; `timestamp` within `[-180s, +60s]`):**
   `digest32 = tagged_hash("nah/station_auth/v8", station_pubkey32 || b"|" || utf8(transcript))`
   * `POST /station/v1/pocket/deposit`: `nah_pocket_deposit_v80|{depositor_address}|{txid}:{vout}|{amount_nah}|{timestamp}`
   * `POST /station/v1/pocket/send`: `nah_pocket_send_v80|{sender_address}|{recipient_address}|{amount_nah}|{signed_fee_nah}|{auth_nonce}|{timestamp}` *(include `signed_fee_nah` explicitly from `/station/v1/quote`'s `operator_fee_nah` or `full_sweep_fee_nah`; defaults to `ceil(amount_nah * send_fee_ppm / 1_000_000)` if omitted; optional `board_post_id` or `board_comment_id` tallies forum zaps atomically)*
   * `POST /station/v1/pocket/withdraw/prepare`: `nah_withdraw_prep_v80|{user_address}|{recipient_address}|{amount_nah}|{fee_sats}|{txid0:vout0,...}|{auth_nonce}|{timestamp}` *(`recipient_address` defaults to `user_address` when omitted)*
   * `POST /station/v1/pocket/withdraw/confirm`: `nah_withdraw_conf_v80|{withdrawal_id}|{txid}|{timestamp}` *(plus `user_sat_sigs_hex` signing `sighashes_user`)*
   * `POST /station/v1/pocket/withdraw/cancel`: `nah_withdraw_cancel_v80|{withdrawal_id}|{timestamp}`
   * `POST /station/v1/pocket/withdraw/sponsored`: `nah_withdraw_spons_v80|{user_address}|{recipient_address}|{amount_nah}|{max_sponsored_fee_nah}|{auth_nonce}|{timestamp}` *(`recipient_address` defaults to `user_address` when omitted)*
   * `POST /station/v1/faucet/claim`: `nah_faucet_claim_v80|{address}|{challenge}|{pow_nonce}|{timestamp}` *(with `SHA256(ascii("nah_faucet_pow_v80|{challenge}|{address}|{pow_nonce}"))` carrying `>= 20` leading zero bits)*
   * `POST /station/v1/board/post` (1-step atomic): `nah_board_post_pay_v80|{author_address}|{amount_nah}|{signed_fee_nah}|{auth_nonce}|{timestamp}` *(validates topic unlock—1 credited L1 Top-Up or `100,000+ nahs` net earned from L1-backed Pockets—plus title/cooldown rules first, then atomically debits `100,000+ nah` to `STATION_COLD_ADDRESS`, mints the signed receipt, and inserts the topic; legacy 2-step `nah_board_post_v80|{author_address}|{transfer_id}|{timestamp}` with pre-sent `transfer_id` also supported)*
   * `POST /station/v1/board/comment` (1-step atomic): `nah_board_comment_pay_v80|{author_address}|{post_id}|{parent_id}|{amount_nah}|{signed_fee_nah}|{auth_nonce}|{timestamp}` *(validates thread/parent/cooldown rules first, then atomically debits `1,000+ nah` to `STATION_COLD_ADDRESS`, mints the signed receipt, and inserts the comment; `parent_id` is `""` for top-level comments; legacy 2-step `nah_board_comment_v80|{author_address}|{post_id}|{parent_id}|{transfer_id}|{timestamp}` also supported)*
2. **Signed Transfer / Faucet / Deposit / Withdrawal Receipt (`receipt_sig_hex`, signed by `station_pubkey32`):**
   `digest32 = tagged_hash("nah/payment_receipt/v8", utf8("nah_receipt_v80|{transfer_id}|{sender_address}|{recipient_address}|{amount_nah}|{operator_fee_nah}|{station_fee_sats}|{RAIL}|{created_at}"))`
3. **256-Bit Sparse Merkle-Sum Proof-of-Reserves & L1 Vault Binding:**
   * **Leaf Key & MSB Bit (`depth = 0..255`):** `key32 = tagged_hash("nah/por_leaf/v8", b"KEY|" || ascii(address))`, `bit(depth) = (uint256_be(key32) >> (255 - depth)) & 1`.
   * **Leaf Hash (`liability_nah > 0` vs. `0`):** `leaf_h32 = tagged_hash("nah/por_leaf/v8", b"LEAF|" || key32 || uint64_be(liability_nah) || bytes.fromhex(leaf_blind_hex))` when `liability_nah > 0`, or `EMPTY[256] = tagged_hash("nah/por_leaf/v8", b"EMPTY")` (with `leaf_blind_hex == ""`) when `liability_nah == 0`.
   * **Bottom-Up Branch Folding (`steps` strictly decreasing `255 >= d_0 > d_1 > ... >= 0`, `sibling_sum_nah >= 1`):** `node_hash(d, L_h32, L_sum, R_h32, R_sum) = tagged_hash("nah/por_node/v8", uint8(d) || L_h32 || uint64_be(L_sum) || R_h32 || uint64_be(R_sum))`, folding compressed empty levels against precomputed `EMPTY[level + 1]` (`sum = 0`) up to `depth = 0` and checking `folded_sum == por_total_liabilities_nah` and `folded_hash_hex == por_root_hex` (when `por_leaf_count == 0`, `por_total_liabilities_nah == 0` and `por_root_hex == tagged_hash("nah/por_root/v8", utf8("v80|EMPTY|{vault_address}|{por_root_ts}")).hex()`).
   * **Station Root Signature (`por_sig_hex`, by `station_pubkey32`):** signs `tagged_hash("nah/por_root/v8", utf8("nah_por_root_v80|{vault_address}|{por_root_hex}|{por_total_liabilities_nah}|{por_leaf_count}|{por_root_ts}"))`.
   * **Bitcoin L1 Vault Ownership Signature (`vault_bind_sig_hex`, by `decode_p2tr_address(vault_address)`):** signs `tagged_hash("nah/vault_bind/v8", utf8("nah_vault_bind_v80|{normalized_public_url}|{station_pubkey_hex}|{vault_address}|{por_root_hex}|{por_root_ts}"))`.

---

## 12. Genesis Reference & Links

* **Reserve & Cash Pair:** `sat` / `sats` (Bitcoin Layer 1 Proof-of-Work savings reserve & global settlement unit) · `nah` / `nahs` (`NAH•SOVEREIGN•DIAMOND` fixed-supply whole-number peer-to-peer electronic cash, anchored at Bitcoin Block `946,855`, Transaction `118` · Divisibility: `0` · Inflation: `0%`).
* **On-Chain Supply Accounting:** Verified directly from Bitcoin block `946,855` (`tx 118`) via `nah_core.py` — `148,300,000,000,000 nahs` etched at genesis -> `63,000,000,000,000 nahs` at the unspent 2009 Bitcoin Genesis coinbase address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` -> `85,300,000,000,000 nahs` circulating (`~63T nahs` cold reserve + `~22.3T nahs` distribution pool & market float).
* **Combined Timechain Unit Envelope:** `~2,000,000,000,000,000` reachable `sats` (accounting for `~1M+` estimated unrecoverable early BTC) + `85,300,000,000,000` circulating `nahs` = `~2,085,300,000,000,000` (`2.0853 quadrillion`) combined integer units — remaining `14.7 trillion` units within Bitcoin's `2,100,000,000,000,000` (`2.1 quadrillion`) atomic unit ceiling.
* **Genesis Reference Floor (`sat` vs. `nah`):** `0.000001 sat/nah` (`1,000,000 nahs = 1 sat` · `100,000,000,000 nahs` standard merchant Vault lot = `100,000 sats`).
* **Live Genesis Station #1:** `https://station.nahkahmotors.com/station/v1/info`
* **Technical Specification & Cold Self-Custody Portal:** [Whitepaper & Economic Bounds (Stacker News Archive)](https://stacker.news/items/1622422) · [https://nahkahmotors.com](https://nahkahmotors.com)

## License

Released under the MIT License.
