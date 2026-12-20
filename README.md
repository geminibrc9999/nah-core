# nah-core

[![nah-core CI](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml/badge.svg)](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml)

Zero-dependency Bitcoin Layer 1 state verifier (`nah_core.py` v2.2) and Sovereign-First Merchant Micro-Bank Station (`nah_back` v8.0) for **NAH•SOVEREIGN•DIAMOND (`Bitcoin Block 946,855 : Tx 118`)**.

Runs on Python 3.10+ using **only Python's built-in standard library** — no external `pip` packages, no external database servers, no HTTP admin endpoints, no multi-hop channel routing, no peer-gossip attack surface, and roughly 25 MB of memory across 6 balanced, LLM-auditable production files plus an offline 4-stage verification suite.

> **Scope & Cold Self-Custody Rule:** Micro-Bank Stations are designed for **instant physical & recurring local daily micro-transactions** (`< 100 ms` at the checkout counter). Settle **cross-Station payments, remote online orders, large holdings, and long-term savings** directly on the Bitcoin Layer 1 timechain via 1-hop `recipient_address` withdrawals or offline/cold self-custody at **[https://nahkahmotors.com](https://nahkahmotors.com)**.

---

## 1. How Independent Merchant Stations Scale Past Visa on Bitcoin

Bitcoin solved the hardest problem in monetary history: a fixed 21,000,000 reserve asset secured by Proof-of-Work without a central issuer. Because Layer 1 block space is scarce, however, eight billion people cannot settle every daily coffee, grocery basket, or fuel purchase directly on the main chain one tap at a time.

Multi-hop payment-channel networks (Lightning, state-channel meshes, and cross-hub HTLC routers) tried to turn off-chain payment rails into a single global routing graph, running into three structural realities:

1. **One Layer 1 UTXO per User & Watchtower Overhead:** Self-custodial channels typically require a dedicated Layer 1 coin (`~120–170 vBytes`) per user, penalty revocation trees, continuous watchtowers, and anchor fee reserves. During `50–200 sats/vB` fee spikes, opening one channel or force-closing one stuck HTLC can burn `7,000–30,000+ sats` in miner fees.
2. **Gresham's Law & Unit Friction (`sat` vs. `nah`):** Because `sats` are scarce long-term collateral, holders naturally hoard them rather than spend them at retail counters — while newcomers hesitate to price everyday items in long decimals (`0.00003150 BTC`) or acquire Layer 1 `sats` before receiving their first payment.
3. **Sub-Second Finality Is a Physical Turnstile Problem, Not a Global Routing Problem:** Waiting 10–30 minutes for a Bitcoin block is unworkable when a customer is standing at a grocery checkout or gas pump. By contrast, when Alice in Miami pays Bob in Tokyo for an online invoice, software order, or wholesale shipment — or moves funds between two unrelated shops — nobody is blocking a physical register. Waiting ~10–30 minutes for direct 1-hop settlement on the Bitcoin timechain is practical and sidesteps multi-hop HTLC failures, locked routing liquidity, and timelock griefing.

### The `v8.0` Architecture: Effortless Merchant Stations + Direct Timechain Clearing

`nah_back` v8.0 pairs Proof-of-Work savings (`sat`) with whole-number daily spending cash (`nah`), stripped down to auditable primitives where **Stations do not gossip with, route through, or extend credit to other Stations**:

* **`sat` (`21M` BTC cap) Is the Proof-of-Work Reserve & Universal Clearing Layer:** Layer 1 Pocket deposits, cross-Station payouts, Vault packet splits, consolidations, and operator profit sweeps settle directly on Bitcoin Layer 1 in `sats`, paying Bitcoin miners.
* **`nah` (`NAH•SOVEREIGN•DIAMOND`, Block `946,855 : Tx 118`) Is Whole-Number Daily Cash:** Fixed circulating supply of `85,300,000,000,000` whole-number `nahs` (`0` decimals, `0%` inflation). Customers receive and spend whole-number `nahs` locally in `< 100 ms` even with `0 sats` in their wallet.
* **Conserving Bitcoin's `2.1 Quadrillion` Unit Envelope:** Bitcoin's protocol upper-bounds supply at `2,100,000,000,000,000` (`2.1 quadrillion`) discrete integer units (`21,000,000 BTC × 10^8 sats`). With roughly one million or more early coins widely estimated to be unrecoverable (`>= 100 trillion sats`), reachable `sat` supply sits near `2,000,000,000,000,000` (`2 quadrillion`). Pairing `~2 quadrillion` reachable `sats` with `85.3 trillion` circulating `nahs` yields `~2,085,300,000,000,000` (`2.0853 quadrillion`) combined integer units — staying `14.7 trillion` units inside Bitcoin's `2.1 quadrillion` ceiling and `int64` / IEEE-754 exact-integer precision budget.
* **Real Commerce Clusters Around Recurring Local Places (< 3 Days for a Merchant, < 1 Hour for a Customer):** Everyday retail spending is habitual — people buy coffee, groceries, haircuts, and fuel at the same neighborhood merchants week after week:
  * **Merchants spin up a Station in under 3 days** (typically ~15 minutes of terminal setup guided by `--doctor` or an LLM, plus 3 Bitcoin confirmations on Day-1 Vault funding).
  * **Customers set up a Pocket where they regularly shop in under an hour** (3 Bitcoin confirmations on a Layer 1 deposit, or under a second when receiving a local Pocket transfer).
  * Both sides share a direct incentive: sub-second `< 100 ms` counter taps at `1 ppm` (`0.0001%` default, or `0 ppm` if a merchant sets free local checkout for regulars) instead of `1.5%–3.5%` card-network fees.
* **Two Clean Payment Rails (`POCKET_TO_POCKET` Locally, 1-Hop Bitcoin L1 Everywhere Else):**
  1. **Same-Station Counter Checkout (`< 100 ms`):** The merchant displays a standard QR code (`nah:bc1p...?amount=250000&station=https://pay.myshop.com&memo=Latte`). When a regular customer with a Pocket on `pay.myshop.com` scans it, `/station/v1/quote` selects `POCKET_TO_POCKET` and clears the tap in one local `SQLite WAL + synchronous=FULL` disk commit.
  2. **Cross-Station, Remote & Savings Settlement (~10–30 min Direct Bitcoin L1):** If a visitor whose Pocket lives on a different Station scans `pay.myshop.com`'s QR (or pays a remote online merchant or sweeps to Cold Storage), `/station/v1/quote` sees `is_local_station == False` and quotes a **1-hop Bitcoin Layer 1 withdrawal** (`POCKET_WITHDRAW` with a personal BTC fee coin, or opt-in `0-sat` `SPONSORED_WITHDRAW` paying the fee in `nahs`) directly to the merchant's `bc1p` `recipient_address`. Bitcoin Layer 1 itself clears cross-Station transfers without inter-Station credit exposure.
* **Physical Counter QR Discovery Blocks Bankster Sybil Honeypots:** Open, auto-ranked custodial peer leaderboards invite Sybil attacks: a well-funded adversary could buy cheap `nahs`, deploy hundreds of zero-fee cloud VMs to claim top directory rankings, and sweep auto-routed user deposits. `nah_back` v8.0 contains **no `/peers` directory, no `/peers/announce` gossip, and no Layer 1 directory beacons**. Wallets connect to a Station only when a user scans a real-world merchant's QR code or enters an explicit Station URL — forcing custodial trust to follow real physical businesses while auditing 1-for-1 Vault reserves on Bitcoin Layer 1.

### Why Bitcoin OGs Should Care: Miner Fee Alignment & Honest Trade-Offs vs. Lightning and Chaumian Ecash

Skeptical Bitcoiners ask two fair questions of any retail payment layer: *Does it feed or starve Bitcoin miners?* and *Can a compromised operator silently inflate the supply?*

1. **Miner-Aligned Taproot UTXOs (No Sidechain, No Bridge, No Admin Mint Key):** `nah` has no separate blockchain, no validator token, no federation multisig bridge, and no issuer mint key. `nah_core.py` verifies `mintable == False`, `divisibility == 0`, and the fixed supply split directly from raw Proof-of-Work block `946,855` (`tx 118`) header and Merkle bytes. Every `nah` packet lives inside a standard Bitcoin Taproot UTXO (`330–546+ sats`) and pays Bitcoin miners in `sats` on every Pocket deposit, Vault packet split, consolidation, cross-Station L1 payout, and Cold sweep — turning millions of daily retail counter taps into dense, high-value L1 settlement batches as block subsidies halve, while keeping users' scarce `BTC` savings off hot retail servers.
2. **Public L1 Solvency Auditability vs. Blinded Chaumian Mints & Channel Graphs:** Blinded Chaumian ecash mints (Cashu / Fedimint) gain payer unlinkability by giving up **total-liability auditability** — if a mint key is compromised, the mint can silently issue unbacked tokens until a bank run exposes the hole. Multi-hop channel networks preserve unilateral exit scripts at the cost of per-user L1 UTXOs, locked inbound capital, watchtowers, and high-feerate force-close risk. `nah_back` v8.0 makes the opposite, explicit engineering trade: small, capped daily store Pockets (`MAX_POCKET_NAHS`) backed **1-for-1** by public Bitcoin L1 `vault_address` UTXOs, where every response carries a dual-signed 256-bit Sparse Merkle-Sum Proof-of-Reserves inclusion proof (`por_sig_hex` + `vault_bind_sig_hex`) with `HMAC-SHA256`-blinded sibling leaves.

Architectural trade-offs across retail payment designs (operational traits vary by implementation and L1 fee environment):

| Dimension | Visa / Card Rails | Multi-Hop Channels (Lightning / LSPs) | Chaumian Ecash Mints (Cashu / Fedimint) | `nah_back` v8.0 Merchant Stations |
|---|---|---|---|---|
| **L1 Footprint per Retail User** | Off-chain fiat bank ledger | Typically `1+` L1 UTXO (`~120–170 vB`) + anchor/watchtower reserve | Pooled mint UTXOs | **Pooled merchant Taproot Vault (`0` L1 UTXOs or `sats` needed for local Pocket users)** |
| **Supply & Solvency Auditability** | Opaque commercial bank credit | Self-custodial channel scripts; high-fee force-close risk during L1 spikes | **Unprovable total liabilities** (blind signatures hide unbacked inflation) | **1-for-1 Sparse Merkle-Sum PoR dual-signed by L1 `vault_address` key (`tot_l <= eff_v`)** |
| **Cross-Merchant Clearing** | Central card switch (`1.5%–3.5%` + chargebacks) | Multi-hop HTLC routing & locked inbound liquidity | Inter-mint swaps or Lightning gateway dependency | **Direct 1-hop Bitcoin L1 Taproot settlement (`~10–30 min`, no inter-Station gossip)** |
| **Bitcoin Miner Fee Alignment** | None (`0 sats` to Bitcoin miners) | Channel opens, splices & force-closes | Mint funding & Lightning melts | **Deposits, parallel Vault splits, cross-Station payouts & hands-off Cold sweeps pay miners in `sats`** |

### What "20,000 Independent Stations vs. Visa" Means Mathematically

Card networks like Visa clear high volume by routing revocable credit IOUs through a central switch, charging merchants `1.5%–3.5%` to fund chargebacks, fraud departments, and corporate overhead.

In `nah_back` v8.0, **20,000 Stations are not a 20,000-node routing mesh**. Each Station is an **independent local register** (a grocery store, cafe chain, gas station, campus, or local vendor coalition) running on a pruned mini-PC (`< 15 GB` disk, `~25 MB` RAM) or free-tier Cloud VM with **no shared lock-step state and no peer-gossip traffic** between Stations:

* **Pure 1-for-1 Solvency Math:** Total Station liability is strictly the $O(1)$ SQLite trigger-maintained sum of active user Pocket balances (`vault_nahs >= sum(pockets.nah_balance)`), committed to a 256-bit Sparse Merkle-Sum Proof-of-Reserves root dual-signed by the Station key and the public Bitcoin Layer 1 Vault key (`vault_bind_sig_hex`).
* **Single-Commit Hardware `fsync()` Throughput:** Every local counter tap executes **1.0** serialized `SQLite WAL + synchronous=FULL` commit (`fsync()` to physical storage before returning a Schnorr-signed receipt). A single home NVMe Station typically clears **`~65 – 140 TPS`** on standard `python3` — or **`~180 – 500+ TPS`** under `pypy3` (and `~45 – 90 TPS` on a free-tier Cloud VM network disk).

Because a checkout at a Miami coffee shop places zero CPU, network, or database load on a Tokyo bookstore, aggregate retail throughput scales horizontally across active merchant Stations. Under modeled local Pocket throughput assumptions (`~85–100 TPS` midpoint per home NVMe Station on `python3` and `~250–350 TPS` on `pypy3`; actual throughput varies with SSD `fsync()` latency and CPU speed):

| Network Benchmark | Modeled Global Retail TPS | Independent NVMe Stations (`python3`) | Independent NVMe Stations (`pypy3`) | Clearing & Custody Model |
|---|---|---|---|---|
| **Visa Global Daily Average** | **`~8,500 TPS`** | **`~90 – 130` Stations** | **`~25 – 45` Stations** | Local 1-for-1 PoR Pockets + direct 1-hop Bitcoin L1 clearing |
| **Visa Holiday Peak** | **`~30,000 TPS`** | **`~300 – 460` Stations** | **`~85 – 165` Stations** | Local 1-for-1 PoR Pockets + direct 1-hop Bitcoin L1 clearing |
| **VisaNet Lab Stress Peak** | **`~65,000 TPS`** | **`~650 – 1,000` Stations** | **`~180 – 360` Stations** | Local 1-for-1 PoR Pockets + direct 1-hop Bitcoin L1 clearing |
| **`20,000` Independent Merchant Stations** | **`~1,300,000 – 4,000,000+ TPS`** | **`20,000` Stations** | **`20,000` Stations** | Independent local WAL ledgers; counter QR discovery + L1 Cold sweeps |

### Merchant & Operator Economics: Fund Once on Day 1, Harvest Hands-Off

Unlike payment-channel hubs that lock up fresh inbound capital whenever customer volume grows, a 1-for-1 Micro-Bank Station's free operator `nah` buffer (`vault_nahs - pocket_liabilities_nahs`) is **not drained by customer traffic**: customer Layer 1 deposits bring their own 1-for-1 Vault `nah` (`+X` Vault `nah` and `+X` Pocket liability), standard Layer 1 withdrawals reduce both sides equally (`-X`) while adding `+330 sats` to the Vault fee reserve, and local transfers or sponsored exits *increase* free operator `nah`:

* **Direct Counter Checkout With No Card-Network Cut:** Accept customer Pocket taps locally in `< 100 ms` and let net revenue above `VAULT_KEEP_NAHS` sweep automatically to your offline `bc1p` Cold Wallet when Bitcoin feerates are quiet (`<= 5 sat/vB` default).
* **`330 sats` per Layer 1 Withdrawal / Cross-Station Payout:** Harvested directly in `sats` on standard Layer 1 withdrawals (`L1_EXIT_FEE_SATS=330`) and piggybacked onto existing Vault change carriers at zero extra output byte cost until `25,000+ sats` accumulate.
* **Micro-Fees in `nahs` on Local Taps & Opt-In `0-sat` Exits:** Collect `1 nah` per `1,000,000 nahs` on local transfers (`SEND_FEE_PPM=1`, configurable down to `0` for zero-fee store loyalty counters). Merchants who opt in to `0-sat` sponsored withdrawals (`SPONSORED_NAH_PER_KSAT`, `0` = off by default) earn `nahs` for covering Bitcoin miner fees on 1-tap `0-sat` exits — pausing automatically at the `50,000-sat` `VAULT_EMERGENCY_SATS` floor so the Vault fee reserve stays healthy.

---

## 2. Two-Tier Custody Model & Honest Risk Disclosure

`nah_back` v8.0 separates long-term self-custody from walking-around store Pocket cash without hiding custody trade-offs behind complex channel states (key control and failure behavior vary by tier as summarized below):

| Mode / Tier | Who Holds the Keys? | Behavior if a Station Goes Offline Permanently | Intended Use Case |
|---|---|---|---|
| **Layer 1 Cold Self-Custody** (`https://nahkahmotors.com`) | **Your Keys on Bitcoin L1** | No Station involvement; your `sats` and `nahs` sit directly on confirmed Bitcoin Taproot UTXOs. | **Savings, treasury holdings & cross-Station / remote global settlements (~10–30 min L1 finality).** |
| **Customer Daily Pocket** (`nah_back` v8.0) | **Merchant / Operator Hot Vault Key**, backed **1-for-1** on Bitcoin L1 with per-request Sparse Merkle-Sum proofs (`/station/v1/por/proof`) | **Carries hot-Station crash/key risk** on that shop's Station. Bounded by `MAX_POCKET_NAHS` and audited 1-for-1 on-chain, without unilateral L1 exit scripts. | **Instant physical & recurring local spending cash** (`< 100 ms`) at shops you visit regularly, with `0 sats` required. |
| **Self-Hosted Merchant Station** (`nah_back_pocket.py`) | **Your Own Station Key + Offline Cold Sweep Wallet** | Your `nah_station.sqlite` WAL ledger + 64-char `nah_station.key` live on your own hardware, sweeping surplus funds to your offline `bc1p` Cold Wallet. | **Merchants, cafes, grocers & local vendor coalitions** clearing counter checkouts directly. |

### Verifiable 1-for-1 Backing & Pseudonymous Address Hygiene

* **Cryptographic Proof-of-Reserves & Solvency Circuit-Breaker:** Every `/station/v1/state/<addr>` and `/station/v1/por/proof/<addr>` response includes a Schnorr-signed 256-bit Sparse Merkle-Sum inclusion (or `0`-balance non-inclusion) proof bound to the Station's public Bitcoin Layer 1 Vault address (`vault_bind_sig_hex`). Wallets can verify directly on Bitcoin Layer 1 that confirmed `vault_address` UTXOs cover `por_total_liabilities_nah`, and every outflow enforces `tot_l <= eff_v` as a hard circuit breaker.
* **Public Auditability & Fresh `bc1p` Rotation:** Like Bitcoin Layer 1, `GET /station/v1/por/proof/<addr>` and `GET /station/v1/state/<addr>` are public and unauthenticated so wallets and auditors can verify inclusion proofs anonymously without revealing which accounts are being checked. Because `/state/<addr>` returns pseudonymous address balances and recent transfers, customers should use distinct `bc1p` addresses across separate contexts, and busy merchants should run their own Station rather than sharing a third-party counter ledger.

---

## 3. Effortless Setup: Choose Your Path & Day-1 Vault Funding

Both paths run the exact same standard-library Python code (`--setup` auto-detects your environment, and `--doctor` checks all 7 readiness gates in one command; hardware and operational traits vary by path as outlined below):

| Path | Best For | Hardware & Sync Mode | Backup & Operating Routine |
|---|---|---|---|
| **Path 1: The Sovereign Path (Recommended)** | Brick-and-mortar merchants and community operators wanting local Proof-of-Work verification, NVMe speed, and no third-party explorer APIs | Mini-PC, Linux server, Umbrel, or Raspberry Pi 4/5 (NVMe SSD) running pruned **Bitcoin Core** (`prune=5000` recommended, `< 15 GB` total disk; `prune=550` `< 10 GB` minimum; or archival `txindex=1`) + local `nah_core.py` (`< 10 MB`) + Cloudflare Tunnel | Crash-safe `SQLite WAL` on your NVMe disk + **copy 64-char `nah_station.key` offline once on Day 1**. |
| **Path 2: The Cloud VM Starter Path** *(Phone + Cloud VPS)* | Merchants testing a `$0/month` starter Station in ~15 minutes from a laptop or phone SSH terminal before buying hardware | **Google Cloud `e2-micro` Free Tier** (or ~$5 Linux VPS) using `EXPLORER_API` (`api.nahkahmotors.com` + `mempool.space/api` tip-quorum & failover) + Cloudflare Tunnel | Copy `nah_station.key` offline once on Day 1, keep a modest hot working float on the VM, and auto-sweep surplus revenue to your offline `nahkahmotors.com` Cold Wallet. |

### Three Things to Have Ready on Day 1:

1. **A Personal Offline Cold Savings Address (`bc1p...`):**
   * Copy a fresh Taproot receiving address (`bc1p...`) from your offline Cold Wallet at **[https://nahkahmotors.com](https://nahkahmotors.com)** or hardware wallet. Surplus revenue above your keep thresholds sweeps here automatically.
2. **Starting Hot Vault Capital (No Artificial Directory Bond Minimums):**
   > **DAY-1 PLAIN-`SAT` FUNDING RULE:** Send **`75,000` to `100,000` plain `sats`** (`0.00075` – `0.001 BTC`, carrying **`0 nahs`**) **in ONE single transaction** to your Hot Vault Address.
   > * **Why `75,000–100,000` plain `sats` in one transaction works smoothly:** `StationWorker` automatically fans that coin into `4` parallel fee UTXOs (`TARGET_SAT_UTXOS=4`, `~18,750–25,000 sats` each). Whenever `1` coin is in the mempool funding a split or sponsored withdrawal, the other `3` confirmed coins still hold **`>= 56,250` confirmed `sats`** — staying above the `50,000-sat` `VAULT_EMERGENCY_SATS` operational floor, clearing `MIN_NAH_SWEEP_GAS_SATS=60,000`, and staying below `VAULT_KEEP_SATS=100,000` while `+330-sat` withdrawal fees replenish your reserve over time.
   * **Working `nah` Float Sized to Your Shop:** Send whatever working `nah` liquidity fits your counter volume in a separate transaction to the same Hot Vault Address (for example, `100,000,000+ nahs` to clear the default `LOW_FREE_NAHS_ALERT` threshold and split into `6` parallel withdrawal packets via `TARGET_VAULT_PACKETS=6`, or up to `100,000,000,000 nahs` to match the default `VAULT_KEEP_NAHS = MAX_POCKET_NAHS` ceiling).
3. **Optional Checkout Domain on Free Cloudflare Tunnel:**
   * Any domain on a free [Cloudflare](https://www.cloudflare.com) account (e.g. `https://pay.yourshop.com`) gives customer phones an HTTPS checkout URL with **no open router or inbound firewall ports**.

---

## 4. Path 1: Sovereign Node Setup (Own Hardware + Pruned Bitcoin Core)

`nah_back` v8.0 runs directly on a standard **pruned** Bitcoin Core node (`prune=5000` recommended, `txindex=0`), needing under `15 GB` of total disk space instead of `750+ GB`.

### Step 1 — Configure Pruned Bitcoin Core (`bitcoin.conf`)

Add these lines to `bitcoin.conf` and restart `bitcoind`:

~~~ini
server=1
daemon=1
prune=5000
txindex=0
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpccookieperms=group
~~~

* **`prune=5000` (`~5 GB` blocks, `< 15 GB` total disk — Recommended):** Retains ~3 weeks of raw blocks so `height_hint` `getrawtransaction(..., blockhash)` lookups resolve multi-day deposit ancestors directly while `chainstate` and `nah_core_pruned.sqlite` stay unpruned. (`prune=550` `< 10 GB` minimum and full archival `txindex=1` are also supported.)
* Wait until `bitcoin-cli getblockchaininfo` shows `"initialblockdownload": false` at the current Bitcoin tip (`>= 946,855`).

### Step 2 — Create `nahop` Service Account, Clone & Run Offline Verification

~~~bash
sudo apt update && sudo apt install -y python3 git curl && (id -u nahop >/dev/null 2>&1 || sudo adduser --system --group --home /opt/nah-core nahop) && sudo mkdir -p /opt/nah-core && sudo chown -R nahop:nahop /opt/nah-core
~~~

Grant `nahop` read access to Bitcoin Core's `.cookie` file (adjust `bitcoin` if `bitcoind` uses a different group):

~~~bash
sudo usermod -aG bitcoin nahop
~~~

Clone `nah-core` and run both offline verification suites (~2 seconds):

~~~bash
sudo -H -u nahop git clone https://github.com/geminibrc9999/nah-core.git /opt/nah-core && cd /opt/nah-core && sudo -H -u nahop python3 nah_core.py --selftest && sudo -H -u nahop python3 nah_back_test.py
~~~

### Step 3 — Start Local `nah_core.py` v2.2 Verifier (`< 10 MB` SQLite)

Install and enable `nah-core.service` (adjust `BTC_RPC_COOKIE` if your `.bitcoin` folder lives elsewhere, such as `/data/bitcoin/.cookie`):

~~~bash
sudo tee /etc/systemd/system/nah-core.service >/dev/null <<'EOF'
[Unit]
Description=nah-core v2.2 Pruned Bitcoin L1 Verifier (NAH•SOVEREIGN•DIAMOND 946855:118)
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
~~~

~~~bash
sudo systemctl daemon-reload && sudo systemctl enable --now nah-core
~~~

### Step 4 — Run `--setup` & Save `nah_station.key` Offline Once

~~~bash
cd /opt/nah-core && sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --setup --env /opt/nah-core/nah_station.env
~~~

`--setup` detects `/opt/nah-core/nah_core_pruned.sqlite` + Bitcoin Core RPC, configures **`SOVEREIGN_NODE`** mode (`EXPLORER_API=none`), and prompts for:
1. **Offline Cold Wallet `bc1p...` address** (from `https://nahkahmotors.com`).
2. **Optional Public HTTPS Checkout URL** (e.g. `https://pay.yourshop.com`, or **Enter** for local/private mode).

Print your 64-hex-character (`32-byte`) master key once and store a copy offline on paper or an encrypted USB drive:

~~~bash
sudo cat /opt/nah-core/nah_station.key
~~~

### Step 5 — Start `nah-station`, Connect Cloudflare Tunnel, Fund Vault & Run `--doctor`

1. **Install and start `nah-station`:**
   ~~~bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --print-systemd | sudo tee /etc/systemd/system/nah-station.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now nah-station
   ~~~
2. **Connect Cloudflare Tunnel (Public Checkout URLs Only — No Open Router Ports):**
   In **Cloudflare Dashboard -> Zero Trust -> Networks -> Tunnels**, add a **Published application** route pointing `pay.yourshop.com` to **Service Type `HTTP`** -> **URL `127.0.0.1:8090`**.
3. **Fund Your Hot Vault:**
   Send **`75,000` to `100,000` plain `sats` in ONE single transaction** (`0 nahs`) plus your working **`nah` float** (in a separate `nah` transaction) to the **`Hot Vault Address (bc1p...)`** printed by `--setup`. After 3 Bitcoin confirmations, `StationWorker` automatically fans out `4` parallel fee coins (`SAT_FANOUT`), splits your `nah` lump into `6` parallel packets (`SPLIT`), and transitions to **`HEALTHY`**.
4. **Verify Everything With `--doctor`:**
   ~~~bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --doctor
   ~~~
   Once `--doctor` prints **`READY FOR PAYMENTS`**, your counter is live. *(If any step is still pending, paste the `--doctor` output into any LLM for exact next-step commands.)*

---

## 5. Path 2: Cloud VM Starter Setup (Google Cloud `e2-micro` + Cloudflare)

Spin up a `$0/month` starter Station in ~15 minutes from a browser or phone SSH terminal without home hardware:

1. **Create & SSH Into Your VM:** Create a Google Cloud Compute Engine **`e2-micro`** VM (Debian 12 or Ubuntu 24.04 LTS, `10 GB` standard disk, HTTP/HTTPS firewall boxes **unchecked**) and connect via SSH.
2. **Create `nahop`, Clone & Run Offline Self-Tests:**
   ~~~bash
   sudo apt update && sudo apt install -y python3 git curl && (id -u nahop >/dev/null 2>&1 || sudo adduser --system --group --home /opt/nah-core nahop) && sudo mkdir -p /opt/nah-core && sudo chown -R nahop:nahop /opt/nah-core
   ~~~
   ~~~bash
   sudo -H -u nahop git clone https://github.com/geminibrc9999/nah-core.git /opt/nah-core && cd /opt/nah-core && sudo -H -u nahop python3 nah_core.py --selftest && sudo -H -u nahop python3 nah_back_test.py
   ~~~
3. **Run `--setup` (Auto-Detects `CLOUD_EXPLORER` Mode) & Back Up `nah_station.key` Offline:**
   ~~~bash
   cd /opt/nah-core && sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --setup --env /opt/nah-core/nah_station.env
   ~~~
   Enter your offline `https://nahkahmotors.com` Cold Wallet `bc1p...` address and optional `https://pay.yourshop.com` checkout URL, then record your 64-character key offline once (`sudo cat /opt/nah-core/nah_station.key`).
4. **Enable `nah-station`, Route Cloudflare Tunnel, Fund Vault & Run `--doctor`:**
   ~~~bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --print-systemd | sudo tee /etc/systemd/system/nah-station.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now nah-station
   ~~~
   Route Cloudflare Tunnel (`HTTP` -> `127.0.0.1:8090`), send **`75,000` to `100,000` plain `sats` in one transaction** plus a modest starter `nah` float to your Hot Vault Address, and confirm readiness with:
   ~~~bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --doctor
   ~~~

---

## 6. 5-Action Merchant CLI & Zero-Restart Appreciation Tuning

### Everyday Merchant CLI Commands

~~~bash
# 1. 7-point readiness diagnostic with plain-English remediation steps (add --json for LLMs/scripts)
sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --doctor

# 2. Live non-blocking Vault backing, sync mode, active Pockets & harvest dashboard (add --json for scripts)
sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --status

# 3. Tail live Station logs (Ctrl+C to exit)
sudo journalctl -u nah-station -f

# 4. Print systemd service unit
sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --print-systemd

# 5. Pre-heal 3-conf L1 state & evacuate operator surplus Vault nahs/sats to Cold Wallet (preserves 1-for-1 Pocket backing + pending refunds; add --yes for scripts)
sudo systemctl stop nah-station && sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --withdraw-all && sudo systemctl start nah-station
~~~

### Live Hot-Reload Tuning as `nah` Appreciates Against `sat` (`1M nahs/sat` -> `3 sats/nah`)

Every **20 seconds**, `StationWorker` checks `/opt/nah-core/nah_station.env` (`mtime` / `size`). Edits to **Block 2** apply live in memory with zero restarts (if a typo is saved mid-edit, the Station logs a warning and keeps the previous valid config). Keeping `VAULT_KEEP_NAHS >= MAX_POCKET_NAHS` allows max-Pocket withdrawals to clear smoothly while surplus revenue sweeps hands-off to Cold Storage.

Illustrative Block 2 `nah`-denominated bounds across exchange-rate eras (merchants can tune these live to match counter ticket sizes):

| Market Era (`nah` vs. `sat`) | `MIN_TRANSFER_NAH` | `MIN_POCKET_BALANCE_NAH` / `MIN_L1_WITHDRAW_NAH` | `MAX_POCKET_NAHS` / `MAX_PAYMENT_NAHS` | `VAULT_KEEP_NAHS` | `COLD_SWEEP_MIN_NAHS` |
|---|---|---|---|---|---|
| **`~1,000,000 nahs / sat` (Default)** | `100` | `100,000` | `100,000,000,000` | `100,000,000,000` | `1,000,000,000` |
| **`~1,000 nahs / sat`** | `10` | `1,000` | `100,000,000` | `100,000,000` | `1,000,000` |
| **`~1 nah / sat`** | `1` | `100` | `500,000` | `1,000,000` | `25,000` |
| **`~3 sats / nah`** | `1` | `50` | `150,000` | `300,000` | `10,000` |

---

## 7. LLM-Assisted Merchant Setup & Security Audit Guide

`nah-core` is intentionally engineered for the LLM era: the entire repository consists of **7 pure-stdlib Python files** (`nah_core.py` at ~600 lines + 5 `nah_back_*.py` production modules of ~1,040–1,210 lines each + `nah_back_test.py` at ~830 lines) ordered in a strict acyclic DAG (`Layer 0 -> Layer 6`) with explicit `LLM Architectural Contract` docstrings at the top of every module. Any merchant or developer can drop the codebase — plus `--doctor --json` output — straight into an LLM context window without hidden framework magic or third-party dependency trees.

### A. Merchant Troubleshooting With Any LLM

Run `--doctor` and paste the output (along with `README.md` if helpful) into your preferred LLM:

~~~bash
sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --doctor
~~~

`--doctor` runs non-blockingly in read-only mode (safe while `nah-station` is running) and verifies 7 concrete checkpoints:
1. **`config_file`:** `nah_station.env` syntax, value bounds, non-symlink path, and `0600` POSIX permissions.
2. **`master_key`:** 64-hex `nah_station.key` (`0600`), non-symlink path, and deterministic `nah/master/v8` Vault/Station address derivation.
3. **`cold_wallet`:** Verifies `STATION_COLD_ADDRESS` is a personal `bc1p` Cold Wallet distinct from the Station's hot Vault, signing key, and NUMS placeholder.
4. **`sqlite_ledger`:** Non-blocking read-only SQLite `PRAGMA quick_check(1)`, `.lock` daemon detection, and live 1-for-1 Sparse Merkle-Sum PoR + `vault_bind_sig_hex` signature verification.
5. **`timechain_sync`:** Local `bitcoind` + `nah_core.py` block-hash fork lock (`SOVEREIGN_NODE`) or `EXPLORER_API` + `FALLBACK_MEMPOOL_API` quorum (`CLOUD_EXPLORER`).
6. **`vault_reserves`:** 1-for-1 Vault `nah` backing (`vault_nahs >= pocket_liabilities_nahs`) plus plain-`sat` fee reserve readiness (scanning live L1 Vault UTXOs directly if the daemon has not started yet).
7. **`public_endpoint`:** Optional DNS-pinned HTTPS probe of `STATION_PUBLIC_URL/station/v1/info` confirming tunnel routing, Station pubkey match, and Vault-bound PoR signatures.

### B. 5-Point Security Audit Checklist for LLMs & Protocol Reviewers

When auditing `nah-core` with an LLM or automated static analyzer, verify these five end-to-end invariants across the 7 modules:

1. **Zero-Dependency Surface, `0600` WAL Precreation & Strict Acyclic DAG (`test.yml` Gate):** Every import belongs to `sys.stdlib_module_names` or a lower-numbered local DAG layer (`nah_core [0] -> keys [1] -> bank [2] -> node [3] -> station [4] -> pocket [5] -> test [6]`), with zero `eval`, `exec`, `pickle`, `ctypes`, `subprocess`, HTTP admin endpoints, or peer-gossip endpoints, and `ensure_0600_db_files(precreate=True)` creates `nah_station.sqlite` at `0600` (`O_NOFOLLOW`) prior to `PRAGMA journal_mode = WAL` so `-wal`, `-shm`, and `.lock` sidecars inherit `0600`.
2. **1-for-1 Solvency, `PREPARED` Grief Guard & Dual-Signed Sparse Merkle-Sum PoR (`nah_back_bank.py`, `nah_back_station.py`):** SQLite triggers (`trg_pockets_ai/au/ad`) maintain `total_pocket_nah_balance` and `por_dirty_addrs` in $O(1)$, staging updates into `IncrementalPorMerkleTree` inside `write_tx()` on `COMMIT`. Every `por_root` carries `por_sig_hex` (Station key) and `vault_bind_sig_hex` (Bitcoin L1 `vault_address` key), every outflow calls `assert_vault_por_solvent_ro` (`tot_l <= eff_v`), and `assert_recipient_pocket_can_receive_ro` rejects sub-floor dust credits that would strand an active `PREPARED` full-balance withdrawal.
3. **Runestone `0x6a5d` Conservation & Atomic WAL-Snapshot Burn Guard (`nah_back_keys.py`, `nah_back_bank.py`, `nah_back_node.py`):** All L1 builders and `verify_and_assemble_signed_withdrawal` pass `verify_nah_conservation_gate` (matching `nah_core.parse_runestone` consensus rules and rejecting Cenotaphs or `< 330`/`546`-sat carriers); `_LocalNahSqliteReader.get_outpoint_nah_snapshot` reads `(nah_record, snap_tip)` inside a single `BEGIN DEFERRED` WAL snapshot bounded by `min(snap_tip, effective_tip)` (with fail-closed `spent_in_height` and `HYBRID_NODE` `chainstate` verification) so plain-BTC fee coins require `nah_known == True` and `nah_amount == 0`.
4. **Auth-First Pre-DB Deposits, Zombie-Rebroadcast Disarming, Multi-Hop Quarantine & Pruned `chainstate` Disambiguation (`nah_back_node.py`, `nah_back_station.py`, `nah_back_pocket.py`):** `/pocket/deposit` verifies BIP-340 auth before raw-tx lookups, enforces 4-hop confirmed `nah` backing, and broadcasts unbroadcast deposits before opening `write_tx()`; rejected withdrawal broadcasts disarm `raw_tx_hex = ''` before returning HTTP `400`; reverting an unconfirmed parent quarantines descendant withdrawals, reserves pending refunds from Cold sweeps, and unwinds co-spent coins without penalizing innocent users; and `verify_pruned_3conf_finalization` probes both expected Vault change outputs and external recipient/change outputs on unpruned `chainstate` so `> 144`-block pruned 0-change confirmations finalize accurately without blind-confirming evicted transactions.
5. **RFC 9112 HTTP/1.1 Framing, `scantxoutset` Gating & DNS-Pinned SSRF Transport (`nah_back_keys.py`, `nah_back_node.py`, `nah_back_pocket.py`):** `StationRequestHandler` requires a single valid `Host` header on `HTTP/1.1`, rejects any `Transfer-Encoding` header presence, enforces strict ASCII-digit `Content-Length` (`-0`, duplicate, and non-`POST` body rejection), caps `48` headers (`431`) / `8 KB` request lines (`414`), and gates `Expect: 100-continue` (`400`/`404`/`413`); `GET /coins` gates uncached `scantxoutset` behind funded Station/indexer state and `12`/min per-IP buckets; and `_PinnedHTTPConnection` pins validated public DNS socket addresses across redirects while blocking loopback, RFC1918, CGNAT, link-local, and IPv6 NAT64/6to4/Teredo ranges.

---

## 8. Complete Constants Reference: Configurable vs. Immutable

### A1. Configurable Constants — Hot-Reloaded Live Within 20s (`nah_station.env` Block 2 — 32 Keys)

| Constant (`nah_station.env`) | Default | Valid Bounds | Behavior |
|---|---|---|---|
| **Identity & Checkout URLs** | | | |
| `STATION_COLD_ADDRESS` | *(Set in `--setup`)* | Personal `bc1p...` | Offline Cold Wallet receiving automatic surplus sweeps & `--withdraw-all`. |
| `STATION_PUBLIC_URL` | `""` *(private)* | `https://...` (`<= 160` chars) | Optional public HTTPS checkout URL bound into `vault_bind_sig_hex` & `nah:` QR quotes. |
| `COLD_WALLET_URL` | `https://nahkahmotors.com` | `https://...` URL | Direct Bitcoin L1 Cold Wallet URL cited when transfers exceed Pocket caps. |
| **Fee Schedule** | | | |
| `SEND_FEE_PPM` | `1` | `0 .. 50,000` | Local Pocket payment fee in `nahs` per `1,000,000 nahs` (`1 ppm = 0.0001%`; `0` = free counter taps). |
| `L1_EXIT_FEE_SATS` | `330` | `0` or `330 .. 50,000` | Service fee (`sats`) harvested on Layer 1 Pocket withdrawals & cross-Station L1 payouts. |
| `SPONSORED_NAH_PER_KSAT` | `0` *(opt-in)* | `0 .. 10,000,000,000` | Base price in `nahs` per `1,000 sats` for 1-round `0-sat` sponsored L1 withdrawals (`0` = disabled). |
| `SPONSORED_MAX_FEERATE` | `25.0` | `0.1 .. 1,000.0` sat/vB | Maximum 30-min Bitcoin feerate at which `0-sat` sponsored withdrawals remain active. |
| `MIN_RELAY_FEERATE` | `0.1` | `0.1 .. 1,000.0` sat/vB | Minimum Bitcoin relay feerate floor enforced across L1 withdrawals & treasury txs. |
| **Pocket & Micro-Transaction Bounds** | | | |
| `MIN_TRANSFER_NAH` | `100` | `1 .. 85.3T` | Minimum local Pocket-to-Pocket transfer size (`nahs`). |
| `MIN_L1_WITHDRAW_NAH` | `100000` | `1 .. 85.3T` | Minimum Bitcoin Layer 1 withdrawal or cross-Station L1 payout size (`nahs`). |
| `MIN_POCKET_BALANCE_NAH` | `100000` | `1 .. 85.3T` | Base non-zero Pocket balance floor in `nahs` (full-balance sweeps to `0` absorb `<= 2 nahs` dust). |
| `MAX_POCKET_NAHS` | `100000000000` | `MIN_POCKET .. 85.3T` | Maximum single Pocket balance (`100B nahs` default — enforced on local transfers & L1 deposits). |
| `MAX_PAYMENT_NAHS` | `100000000000` | `MIN_TRANSFER .. 85.3T` | Maximum single local Pocket transfer (`nahs`). |
| `MAX_ACTIVE_POCKETS` | `100000` | `1 .. 50,000,000` | Maximum simultaneous non-zero Pockets on this Station. |
| `POCKET_MICRO_TX_THRESHOLD_NAH` | `10000` | `1 .. 85.3T` | Threshold (`nahs`) below which transfers count as micro-receipts (pruned after 7 days). |
| `POCKET_MICRO_TX_LIMIT_PER_MIN` | `20` | `1 .. 10,000` | Per-wallet rate limit (tx/min) for micro-transfers below `POCKET_MICRO_TX_THRESHOLD_NAH`. |
| `WALLET_TX_LIMIT_PER_MIN` | `60` | `1 .. 10,000` | Per-wallet overall rate limit (req/min); scales per-IP HTTP ceilings (`3x` POST / `6x` GET). |
| `MAX_TRANSFERS_RING_BUFFER` | `100000` | `1,000 .. 10,000,000` | Maximum signed payment receipts retained in SQLite. |
| `PREP_LOCK_SECONDS` | `120` | `30 .. 3,600` | Coin reservation lock lifetime (seconds) for prepared 2-round L1 withdrawals. |
| **Vault Harvest & Parallel Splits** | | | |
| `VAULT_KEEP_NAHS` | `100000000000` | `0 .. 85.3T` | Free working `nahs` kept in Hot Vault above 1-for-1 Pocket backing before Cold sweeps. |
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
| `LOW_FREE_NAHS_ALERT` | `100000000` | `0 .. 85.3T` | Free Vault `nahs` warning threshold for `LOW_FREE_NAH` status (`0` disables warning). |
| `LOW_USABLE_SATS_ALERT` | `50000` | `50,000 .. 2.1Q` | Usable plain-`sat` reserve warning threshold for `LOW_FEE_SATS` status. |

### A2. Configurable Constants — Boot-Only (`nah_station.env` Block 1; Require `systemctl restart nah-station`)

| Constant (`nah_station.env`) | Default | Behavior |
|---|---|---|
| `STATION_HOST` / `STATION_PORT` | `127.0.0.1` / `8090` | Local Keep-Alive HTTP/1.1 bind address (IPv4 or IPv6 `::1`) and port behind Cloudflare Tunnel, Caddy, or Nginx. |
| `MAX_HTTP_WORKERS` | `32` | Bounded HTTP worker thread-pool size (`2 .. 256`; inflight socket semaphore = `2x`; Keep-Alive active up to `75%` load). |
| `TRUST_PROXY_HEADERS` | `false` (`true` if public URL set) | Trusts forwarded client IP headers from `TRUSTED_PROXY_IPS` so tunnel users do not share `127.0.0.1`'s rate bucket. |
| `TRUSTED_PROXY_IPS` | `127.0.0.1,::1` | Comma-separated proxy IP/CIDR allowlist authorized to supply forwarded client IPs. |
| `PROXY_IP_HEADER` | `CF-Connecting-IP` | Primary forwarded client-IP header (`CF-Connecting-IP` or `X-Forwarded-For` fallback). |
| `STATION_DB_PATH` | `nah_station.sqlite` | Exclusive-locked WAL `synchronous=FULL` Station SQLite database (`0600`, precreated prior to WAL sidecars). |
| `STATION_KEY_PATH` | `nah_station.key` | 64-hex-character (`32-byte`) Station master private key file (`0600`). |
| `NAH_CORE_DB` | Auto-detected or `none` | Local `nah_core.py` v2.2 SQLite path (`nah_core_pruned.sqlite`) in Sovereign mode. |
| `BTC_RPC_URL` | `http://127.0.0.1:8332` or `none` | Local Bitcoin Core JSON-RPC endpoint in Sovereign mode (`none` in Cloud Explorer mode). |
| `BTC_RPC_COOKIE` | `~/.bitcoin/.cookie` or `none` | Bitcoin Core `.cookie` file path for passwordless local RPC authentication. |
| `BTC_RPC_USER` / `BTC_RPC_PASS` | `""` / `""` | Optional Bitcoin Core RPC username/password when not using `.cookie` auth. |
| `EXPLORER_API` | `none` (Sovereign) / `https://api.nahkahmotors.com` (VM) | Remote `nah` + Esplora REST endpoint (`none` disables third-party explorer queries). |
| `FALLBACK_MEMPOOL_API` | `none` (Sovereign) / `https://mempool.space/api` (VM) | Secondary Esplora failover & 60s tip-stall quorum endpoint when `EXPLORER_API` is enabled. |
| `ALLOW_LOOPBACK_HTTP` | `false` *(optional)* | Permits `http://127.0.0.1` Station URLs strictly for local test harnesses and frontend dev. |

### B. Immutable Protocol & Timechain Consensus Constants

| Category | Immutable Constants & Values |
|---|---|
| **Rune & Supply Anchors** | `NAH_RUNE_NAME = "NAH•SOVEREIGN•DIAMOND"`, `RUNE_BLOCK = 946,855`, `RUNE_TX = 118`, Etched Premine `= 148,300,000,000,000 nahs` (`63,000,000,000,000 nahs` immobilized at Bitcoin Genesis `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`), `MAX_CIRCULATING_NAHS = 85,300,000,000,000`, `MAX_SATS_SUPPLY = 2,100,000,000,000,000`, `STATION_VERSION = "8.0"`, `PROTOCOL_TAG_V = "v80"`, `SQLITE_SCHEMA_VERSION = 800` (11 SQLite tables). |
| **Finality, Cooldown & Retention Windows** | `MIN_L1_CONFIRMATIONS = 3` (uniform across deposits, fee coins, user-funded withdrawal change isolation via `trusted_internal = 0`, single unconfirmed standard withdrawal cap per wallet, and `SPENT_3CONF` Vault UTXO tombstoning), `REORG_SAFETY_DEPTH = 144` blocks (`nah_core.py`), `QUORUM_MAX_TIP_DELTA_BLOCKS = 2` (exact `eff_tip` block-hash fork lock between `bitcoind` and `nah_core.py`, plus 60s `FALLBACK_QUORUM_TTL_SEC` tip-stall check pausing Explorer-mode writes if `FALLBACK_MEMPOOL_API` leads by `> 4` blocks), `MAX_SPENT_DEPOSIT_REGISTER_CONFS = 1,008` (7d spent-deposit recovery window), `CONFIRMING_DEPOSIT_TTL_SECONDS = 1,209,600` (14d mempool deposit retention matching Bitcoin Core's default `-mempoolexpiry`), `DEPOSIT_LOCK_TTL_SECONDS = 900`, `DEPOSIT_MISSING_TTL_SECONDS = 1,800`, `WITHDRAW_MISSING_REVERT_GRACE_SEC = 60`, `EVICTION_PENALTY_SECONDS = 900` (scoped strictly to user BTC fee-coin double-spends), `EXPIRED_PREP_COOLDOWN_SECONDS = 300`, `CANCEL_WITHDRAW_COOLDOWN_SECONDS = 30`, `SPONSORED_WITHDRAW_COOLDOWN_SECONDS = 15`, `POR_PROOF_MAX_AGE_SEC = 900`, `POR_ROOT_MAX_CACHE_AGE_SEC = 60`, `MICRO_RECEIPT_RETENTION_SECONDS = 604,800` (7d), `TERMINAL_RETENTION_SECONDS = 2,592,000` (30d). |
| **Bitcoin Relay, Carrier & Surge Pricing Floors** | `VAULT_EMERGENCY_SATS = 50,000` (single plain-`sat` Vault operational floor), `INTERNAL_CARRIER_SATS = 330`, `EXTERNAL_CARRIER_SATS = 546`, `BIP125_MIN_RBF_DELTA = 150`, `MAX_OP_RETURN_RELAY_BYTES = 83`, `CARRIER_PEEL_STEADY_SATS = 25,000`, `CARRIER_PEEL_LOW_RESERVE_SATS = 5,000`, `MIN_VAULT_FEE_SATS = 22`, `MIN_WITHDRAW_FEE_SATS = 30`, `MIN_USER_SAT_UTXO = 1,000`, `MAX_SAFE_FEE_SATS = 500,000`, `USER_FEE_JITTER_RATIO = 0.85`, `SURGE_BASE_BPS = 10,000`, `SURGE_RATCHET_STEP_BPS = 1,500`, `SURGE_MAX_BPS = 100,000`, `SURGE_DECAY_HALF_LIFE_SEC = 300`. |
| **Batch, RPC, MVCC & HTTP Topology Caps** | `MVCC_MAX_SNAPSHOTS = 512`, `READONLY_POOL_MAX = 8`, `MAX_SPLIT_PACKETS = 7` (fits `<= 83`-byte `OP_RETURN`), `MAX_CONSOLIDATE_INPUTS = 12`, `MAX_TREASURY_SWEEP_INPUTS = 12`, `MAX_VAULT_INPUTS_PER_WITHDRAW = 12`, `MAX_USER_SAT_INPUTS_PER_WITHDRAW = 4`, `MAX_WITHDRAW_CHANGE_PACKETS = 2`, `MAX_VAULT_MEMPOOL_DEPTH = 4`, `MAX_RPC_RESP_BYTES = 16,777,216` (`16 MB` full 4MW block RPC cap), `MAX_OUTPOINT_HINTS = 32`, `MAX_DEPOSIT_ANCESTOR_FETCHES = 64`, `COIN_SCAN_IP_LIMIT_PER_MIN = 12`, `HTTP_REQUEST_DEADLINE_SEC = 15.0`, `HTTP_MAX_HEADERS = 48`, `HTTP_MAX_HEADER_LINE_BYTES = 8,192`, `HTTP_MAX_KEEPALIVE_REQS = 64`, `HTTP_KEEPALIVE_IDLE_SEC = 4.0`. |
| **Cryptography & Signature Domains** | Hedged constant-step BIP-340 Schnorr signing (`secrets.token_bytes(32)` `aux_rand`); NUMS `DEFAULT_COLD_ADDRESS` (`nah/nums/v8`); `nah/master/v8` subkey derivation (preserving existing 64-char `nah_station.key` Vault and Station addresses); `nah/por_blind/v8`, `nah/por_leaf/v8`, `nah/por_node/v8`, `nah/por_root/v8`, `nah/vault_bind/v8`, `nah/station_auth/v8`, and `nah/payment_receipt/v8` tagged-hash domains. |

---

## 9. Merchant FAQ & Technical Deep-Dives (For Bitcoin OGs)

### Merchant Setup Questions

#### Q1: Can I run my Station on the same server or mini-PC as my shop's website or POS?
**Yes.** `nah-station` uses roughly 25 MB of RAM and binds privately to `127.0.0.1:8090`.
* Check if port `8090` is free: `sudo ss -tlnp | grep 8090`
* **If empty:** Add a Published application route (`pay.yourshop.com` -> `HTTP` `127.0.0.1:8090`) to your Cloudflare Tunnel.
* **If `8090` is in use:** Set `STATION_PORT=8091` in `/opt/nah-core/nah_station.env`, run `sudo systemctl restart nah-station`, and route your tunnel to `127.0.0.1:8091`.

#### Q2: Can I use Caddy or Nginx directly instead of Cloudflare Tunnel?
Yes. Point a DNS `A` record at your server IP, verify `TRUST_PROXY_HEADERS=true` in `/opt/nah-core/nah_station.env` (`--setup` enables this when a public URL is set; set `PROXY_IP_HEADER=X-Forwarded-For` when not behind Cloudflare, and add any container proxy IP to `TRUSTED_PROXY_IPS`), open ports `80` and `443`, set `/etc/caddy/Caddyfile` to `pay.yourshop.com { reverse_proxy 127.0.0.1:8090 }`, and run `sudo systemctl restart caddy && sudo systemctl restart nah-station`.

#### Q3: Without a peer list, how do customers connect to my Station and pay at checkout?
Through your shop's link or counter QR code: `nah:<your_merchant_bc1p>?amount=<nahs>&station=https://pay.yourshop.com&memo=<order>`. Regulars bookmark your Station URL once in their Pocket wallet, fund a Pocket in under an hour (3 Bitcoin confirmations, or instant local transfer), and tap through future checkouts in `< 100 ms`. Visitors who keep their Pocket on a different Station (or use Layer 1 Cold Self-Custody at `https://nahkahmotors.com`) scan the exact same QR code and settle directly to `<your_merchant_bc1p>` on Bitcoin Layer 1.

---

### Bitcoin OG & Protocol Engineering Deep-Dives

#### Q4: What are the disk `fsync()` mechanics behind single-Station TPS (`WAL + synchronous=FULL`), and how do busy merchants scale it?
Every local Pocket transfer executes **1.0** atomic SQLite `BEGIN IMMEDIATE ... COMMIT` with `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = FULL`, issuing a hardware `fsync()` before returning a Schnorr-signed receipt so committed receipts survive power loss.

Because 256-bit Sparse Merkle-Sum root signing runs lazily off the SQLite write lock (cached for 60s across `512` MVCC snapshots), total liabilities update in $O(1)$ via SQLite triggers, and HTTP/1.1 Keep-Alive reuses persistent sockets (`max=64`), single-Station write throughput is governed by `secp256k1` Schnorr verification plus storage `fsync()` latency:
* **Cloud VM Network Disk (`e2-micro` `pd-standard` / `pd-balanced`, `~8–20 ms` `fsync`):** `~45 – 90 TPS`.
* **Consumer M.2 NVMe SSD (`~1.5–4 ms` `fsync`):** `~65 – 120 TPS` on `python3` · `~180 – 300+ TPS` on `pypy3` (`400 – 800+ req/s` concurrent read-only `/quote`, `/state` & `/info`).
* **Enterprise PLP NVMe (`< 0.2–0.8 ms` power-loss-protected `fsync`):** `~90 – 140 TPS` on `python3` · **`~300 – 500+ TPS` on `pypy3`**.
* **Zero-Code Acceleration:** Install `pypy3` (`sudo apt install -y pypy3`), point `ExecStart` in `nah-station.service` to `/usr/bin/pypy3`, and raise `WALLET_TX_LIMIT_PER_MIN` / `POCKET_MICRO_TX_LIMIT_PER_MIN` up to `10,000`/min live in `nah_station.env`.

#### Q5: How does the Sparse Merkle-Sum Proof-of-Reserves tree prevent 0-conf inflation and expose split-view equivocation?
1. **Pure Integer Invariant & Broadcast-Staged Change:** With no channels or multi-hop HTLCs in SQLite, every leaf in `IncrementalPorMerkleTree` equals `pockets.nah_balance` and the root sum equals `station_metrics.total_pocket_nah_balance`. User-funded 0-conf withdrawal change is isolated (`trusted_internal = 0`) until 3 confirmations, internal Vault change outputs remain gated behind `BROADCASTING` -> `COMPLETED` / `MEMPOOL` broadcast acceptance before chaining, and reverting an evicted unconfirmed parent immediately quarantines descendant unconfirmed outputs in the same SQLite transaction.
2. **Split-View Equivocation Detection:** Every `por_root` commits to `(vault_address, por_root_hex, por_total_liabilities_nah, por_leaf_count, por_root_ts)` and carries both `por_sig_hex` and `vault_bind_sig_hex`. Client wallets verify `verify_por_merkle_sum_proof(..., require_vault_bind=True)` locally, check that `vault_address` holds `>= por_total_liabilities_nah` in confirmed Layer 1 `nahs`, and cross-check that their proof's `(por_seq, por_root_hex, por_total_liabilities_nah)` matches public `GET /station/v1/info`. Any two distinct signed roots at the same `por_seq` constitute a self-signed cryptographic proof of equivocation.

#### Q6: How do pre-DB deposit broadcast, atomic WAL-snapshot burn guards, and `chainstate`-verified pruned L1 finalization work?
* **Auth-First Pre-DB Broadcast & 14-Day Mempool Deposit Retention:** `/pocket/deposit` verifies BIP-340 Schnorr auth before raw-tx lookups, checks 4-hop confirmed `nah` input backing (rejecting Station-owned inputs and ambiguous unconfirmed open-pointer Runestones), and broadcasts unbroadcast transactions to the Bitcoin network *before* opening `write_tx()` — so spent or invalid transactions fail at the mempool gate with zero SQLite writes. Valid mempool deposits retain for up to 14 days (`CONFIRMING_DEPOSIT_TTL_SECONDS = 1,209,600`) to survive multi-day fee spikes.
* **Atomic WAL-Snapshot Burn Guard & `gettxspendingprevout` Fast-Path:** `_LocalNahSqliteReader.get_outpoint_nah_snapshot` reads `(nah_record, snap_tip)` inside one `BEGIN DEFERRED` WAL snapshot bounded by the fork-hash-locked `effective_tip` so a lagged indexer or tip-cache race cannot misclassify a `nah` UTXO as `0 nah`. On Bitcoin Core 24+, `_LocalBitcoinRpcClient` queries `gettxspendingprevout` to detect mempool spends of confirmed UTXOs in one lightweight RPC call.
* **Vault + External Pruned `chainstate` Disambiguation:** If a pruned Sovereign node (`txindex=0`) comes back online after `> 144` blocks of downtime — once raw blocks and `nah_core` undo records have aged out — `verify_pruned_3conf_finalization` probes expected Vault change outputs *and* external non-`OP_RETURN` outputs (such as withdrawal `vout 1`) against unpruned Bitcoin `chainstate` and `nah_core` records, finalizing confirmed 0-change withdrawals via their live external output while reverting evicted conflicting spends without false confirmations.

---

## 10. Reference Architecture (6 Pure-Stdlib Production Modules + Test Suite)

~~~bash
git clone https://github.com/geminibrc9999/nah-core.git
cd nah-core
python3 nah_core.py --selftest
python3 nah_back_test.py
~~~

| Module | Technical Scope |
|---|---|
| **`nah_core.py` (v2.2)** | **Layer 1 Pruned Verifier (DAG Layer 0):** Anchors at block `946,855` (`tx 118`) to verify fixed `nah` supply, `0` divisibility, and `0%` inflation from on-chain data; verifies 80-byte PoW headers and `CVE-2012-2459` Merkle trees on pruned Bitcoin Core (`prune=5000` recommended, `prune=550` minimum, `txindex=0`) in `< 10 MB` SQLite (`nah_utxos`, `indexed_blocks`, `nah_meta`). |
| **`nah_back_keys.py` (v8.0)** | **Keys, Signatures, Codecs, SQLite Primitives & Config (DAG Layer 1 — `0` internal imports):** Constant-step 64-window `secp256k1`, Bech32m `bc1p` & NUMS `DEFAULT_COLD_ADDRESS` (`nah/nums/v8`), hedged BIP-340 Schnorr (`secrets.token_bytes(32)` `aux_rand`), zero-wipe `0600` `nah/master/v8` master key derivation, SegWit `v2` wire codec & `TapSighashMidstate`, 83-byte `ord` `0x6a5d` Runestone codec & conservation gate, signed auth/receipt (including `station_fee_sats`)/PoR/Vault-bind envelopes, IPv6 NAT64/6to4/Teredo SSRF & trusted-proxy IP validators (`resolve_client_ip`), IPv6 `/64` `BoundedLRUBuckets`, precreated `0600` SQLite WAL/lockfile & read-only snapshot helpers (`ensure_0600_db_files`, `open_readonly_sqlite_conn`), and declarative 2-block `StationConfig` + `.env` & `systemd` renderers. |
| **`nah_back_bank.py` (v8.0)** | **Pocket Policy Rules, QR URIs, Vault PoR Tree & L1 Planners (DAG Layer 2):** Pure-function Pocket fee/floor/spendable-bound transitions (`<= 2-nah` full-sweep dust absorption), single-floor `50,000-sat` (`VAULT_EMERGENCY_SATS`) reserve & carrier-peel math, surge-priced exit quotes & `nah:` QR URI decoder; thread-safe 256-bit `512`-snapshot MVCC Sparse Merkle-Sum 1-for-1 backing tree (`IncrementalPorMerkleTree` + `verify_por_merkle_sum_proof`) with blinded leaves, lazy 60s-cached root signing & Vault-bind signatures; Vault packet selector; `TapSighash`-verified 2-round standard & 1-round `0-sat` sponsored L1 withdrawal builders (`recipient_address`); and self-funding 7-way packet splits & `>= 50%` yield-gated consolidations (with plain-`sat` fee-coin fallback for `330-sat` carriers), fee-coin fanouts, hands-off Cold sweeps (`VAULT_KEEP_NAHS`) & multi-batch Cold evacuation planners. |
| **`nah_back_node.py` (v8.0)** | **Timechain & Public Self-Probe Transport (`StationNodeClient` — DAG Layer 3):** Auto-detected Sovereign pruned Bitcoin Core JSON-RPC client (`16 MB` 4MW-block response buffer, `height_hint` `getrawtransaction(..., blockhash)` fast-path, `gettxspendingprevout` $O(1)$ mempool spend lookup, fail-closed `bestblock` `gettxout` & `get_tx_undo_prevouts` height resolution, `.cookie` + user/pass, `Decimal` `sat` conversion, compact 48-block tx/outspend index, `CACHED_ONLY`/`NONBLOCKING` `(tip, block_hash)`-cached `scantxoutset`, pre-`946,855` BTC fee-coin support) + fork-hash-locked atomic `BEGIN DEFERRED` WAL-snapshot `nah_core.py` v2.2 SQLite adapter; DNS-pinned SSRF-safe Cloud Explorer HTTP client (redirect query validation, `FALLBACK_MEMPOOL_API` failover, 60s tip-stall quorum & non-latching `/nah/outpoint` lookup) + `probe_public_station_info` for `--doctor`; Runestone burn-guarded coin scanner; depth-memoized 4-hop confirmed `nah` deposit verifier & `<= 1,008`-block spent-deposit verifier. |
| **`nah_back_station.py` (v8.0)** | **`StationDB` WAL/RO Persistence & Single-Thread `StationWorker` (DAG Layer 4):** Exclusive-locked `0600` `WAL + synchronous=FULL` `StationDB` (`schema 800`, 11 tables) with pooled concurrent read-only snapshots, `quick_check_ro`, SQLite trigger-driven $O(1)$ `total_pocket_nah_balance` & `por_dirty_addrs` MVCC staging, broadcast-staged `EFFECTIVE_VAULT_V_SQL`, `PREPARED` full-sweep dust-grief guard, 14-day mempool deposit retention (with `created_at` refresh on revived `'FAILED'` deposits), descendant quarantine & pending-refund sweep protection on parent revert, user-scoped double-spend eviction penalties, active-tx `spent_outpoints` retention, and 30-day L1 reconciliation; plus single-thread `StationWorker` (20s zero-restart `.env` hot-reloader, depth-ordered 3-conf `heal_inflight_l1()`, Vault+external `chainstate`-verified pruned `> 144`-block finalization, 60s L1 Vault sync, treasury upkeep cascade & Cold evacuation). |
| **`nah_back_pocket.py` (v8.0)** | **Merchant Pocket API Service, 5-Action CLI & HTTP/1.1 Server (DAG Layer 5):** Flattened `StationBank` (`/info`, `/healthz`, `/state`, `scantxoutset`-gated `/coins`, `/por/proof`, `/receipt`, single-snapshot zero-probe `/quote`, auth-first pre-DB-broadcast `/pocket/deposit` with concurrent RBF retry, instant `< 100 ms` `/pocket/send`, DB-first 2-round `/pocket/withdraw/*` with zombie-rebroadcast disarming, and 1-round `0-sat` `/pocket/withdraw/sponsored`); 5-action Merchant & LLM CLI (`--setup`, `--status [--json]`, `--doctor [--json]`, `--print-systemd`, pre-healed `--withdraw-all [--yes]`); and RFC 9112 Keep-Alive `StationHTTPServer` (single `Host`, `Transfer-Encoding` presence rejection, ASCII-digit `Content-Length`, `Expect: 100-continue` gate, header/deadline/per-IP caps & quiet disconnects). |
| **`nah_back_test.py` (v8.0)** | **4-Stage Offline Verification Suite (DAG Layer 6):** Stage 1 (`nah/*/v8` constant-step `secp256k1` & hedged BIP-340 Schnorr, `station_fee_sats` receipt tamper rejection, `"-0"` rejection, IPv6 host/tunnel SSRF guards, `0600` key/config tightening, 7-way `85.3T` L1/L2 `ord` Runestone parity & `nah:` QR URIs); Stage 2 (`512`-snapshot MVCC Sparse Merkle-Sum PoR proofs/forgery rejection, `0600` WAL/lockfile `StationDB` & single-floor split/fanout/consolidate/Cold-sweep/evacuation cascade); Stage 3 (Sovereign pruned RPC + atomic WAL-snapshot burn guard + fail-closed undo heights + `gettxspendingprevout` + fork-hash lock, Cloud Explorer failover/tip-quorum & 4-hop open-Runestone deposit guard); and Stage 4 (Pockets, `PREPARED` full-sweep dust-grief guard, multi-party PSBT anti-hijacking, revived `'FAILED'` deposit refresh, zombie-rebroadcast disarming, multi-hop parent-revert unwinding, 0-change pruned `chainstate` finalization, `--doctor`, `.env` hot-reload & RFC 9112 `Host` / `Transfer-Encoding` / `Content-Length` Keep-Alive HTTP/1.1). |

---

## 11. Zero-Admin Public HTTP/1.1 Pocket API & Cryptographic Verification Spec

### A. Public Endpoint Summary (`/station/v1` — 10 Endpoint Groups)

Customer Pocket frontends interact exclusively through 10 unprivileged JSON endpoint groups (`0` admin endpoints, `0` peer-gossip routes; RFC 9112 HTTP/1.1 Keep-Alive, `15s` request deadlines, `48`-header / `8 KB`-line caps, strict body byte caps, dynamic IPv6 `/64` rate buckets, CORS `OPTIONS` preflight, and `431` / `414` / `413` / `429` / `404` / `400` JSON errors):

| Method & Path | Purpose |
|---|---|
| `GET /healthz` · `GET /station/v1/healthz` | Live 1-for-1 solvency, timechain sync, and background worker health check (`200` / `503`). |
| `GET /station/v1/info` · `GET /info` · `GET /` | Public Station pubkey, Vault address, signed Sparse Merkle-Sum root, `vault_bind_sig_hex`, fee schedule, treasury policy & sync mode. |
| `GET /station/v1/quote` · `POST /station/v1/quote` | Read-only single-snapshot zero-probe fee quote, `nah:` QR URI decoder, and automatic local-Pocket vs. 1-hop Bitcoin L1 rail selector. |
| `GET /station/v1/state/<bc1p_addr>` | Atomic wallet snapshot + Vault-bound 1-for-1 Sparse Merkle-Sum balance proof, `next_auth_nonce`, spendable Pocket bounds, pending deposits/withdrawals & recent transfers. |
| `GET /station/v1/coins/<bc1p_addr>` | Verified 3-conf `nah_coins`, Runestone-burn-guarded `btc_fee_coins`, and 0-to-2-conf `confirming_coins` (pass `?sat_hints=txid:vout,...` for instant 0-scan fee-coin lookup or `0-nah` multi-party PSBT fee sponsors in Sovereign mode). |
| `GET /station/v1/por/proof/<bc1p_addr>` | Standalone Vault-bound 256-bit Sparse Merkle-Sum inclusion/non-inclusion proof & Pocket liability breakdown. |
| `GET /station/v1/receipt/<transfer_id>` | Station-signed BIP-340 Schnorr payment, deposit, or L1 withdrawal/payout receipt (`404` if unknown). |
| `POST /station/v1/pocket/deposit` | Auth-first, pre-DB-broadcast, Station-input, 4-hop confirmed `nah`-input & multi-party PSBT-guarded 0s/3-conf Bitcoin Layer 1 Vault deposit registration. |
| `POST /station/v1/pocket/send` | Instant (`< 100 ms`) 1-tap flat-fee local Pocket-to-Pocket transfer (`action = "pocket_send"`). |
| `POST /station/v1/pocket/withdraw/prepare` · `POST /station/v1/pocket/withdraw/confirm` · `POST /station/v1/pocket/withdraw/cancel` · `POST /station/v1/pocket/withdraw/sponsored` | Carrier-accreting 2-round user-fee-coin L1 withdrawal (`prepare` / `confirm` / `cancel`) or opt-in 1-round `0-sat` sponsored L1 withdrawal (`sponsored`) to self or direct to any remote `bc1p` `recipient_address`. |

### B. Byte-Exact BIP-340 Transcripts & Sparse Merkle-Sum PoR Verification Spec

Independent wallets and auditors can verify every Station signature and Merkle-Sum proof from scratch using standard BIP-340 `tagged_hash(tag, data) = SHA256(SHA256(tag) || SHA256(tag) || data)` and x-only `secp256k1` Schnorr verification:

1. **Wallet `POST` Authentication (`auth_sig_hex`, signed by caller's `bc1p` x-only pubkey; `timestamp` within `[-180s, +60s]`):**
   `digest32 = tagged_hash("nah/station_auth/v8", station_pubkey32 || b"|" || utf8(transcript))`
   * `POST /pocket/deposit`: `nah_pocket_deposit_v80|{depositor_address}|{txid}:{vout}|{amount_nah}|{timestamp}`
   * `POST /pocket/send`: `nah_pocket_send_v80|{sender_address}|{recipient_address}|{amount_nah}|{signed_fee_nah}|{auth_nonce}|{timestamp}`
   * `POST /pocket/withdraw/prepare`: `nah_withdraw_prep_v80|{user_address}|{recipient_address}|{amount_nah}|{fee_sats}|{txid0:vout0,...}|{auth_nonce}|{timestamp}` *(where `recipient_address` defaults to `user_address` when omitted)*
   * `POST /pocket/withdraw/confirm`: `nah_withdraw_conf_v80|{withdrawal_id}|{txid}|{timestamp}`
   * `POST /pocket/withdraw/cancel`: `nah_withdraw_cancel_v80|{withdrawal_id}|{timestamp}`
   * `POST /pocket/withdraw/sponsored`: `nah_withdraw_spons_v80|{user_address}|{recipient_address}|{amount_nah}|{max_sponsored_fee_nah}|{auth_nonce}|{timestamp}`
2. **Signed Transfer / Deposit / Withdrawal Receipt (`receipt_sig_hex`, signed by `station_pubkey32`):**
   `digest32 = tagged_hash("nah/payment_receipt/v8", utf8("nah_receipt_v80|{transfer_id}|{sender_address}|{recipient_address}|{amount_nah}|{operator_fee_nah}|{station_fee_sats}|{RAIL}|{created_at}"))`
3. **256-Bit Sparse Merkle-Sum Proof-of-Reserves & L1 Vault Binding:**
   * **Leaf Key & Path Bit (`depth = 0..255`, MSB-first):** `key32 = tagged_hash("nah/por_leaf/v8", b"KEY|" || ascii(address))`, `bit(depth) = (uint256_be(key32) >> (255 - depth)) & 1`.
   * **Leaf Hash (`liability_nah > 0` vs. `0`):** `leaf_h32 = tagged_hash("nah/por_leaf/v8", b"LEAF|" || key32 || uint64_be(liability_nah) || leaf_blind32)` when `liability_nah > 0`, or `EMPTY[256] = tagged_hash("nah/por_leaf/v8", b"EMPTY")` when `liability_nah == 0`.
   * **Branch Hash (`depth = 255..0`):** `node_hash(d, L_h32, L_sum, R_h32, R_sum) = tagged_hash("nah/por_node/v8", uint8(d) || L_h32 || uint64_be(L_sum) || R_h32 || uint64_be(R_sum))`, folding compressed empty levels against precomputed `EMPTY[d + 1]` (`sum = 0`) up to `depth = 0` and verifying `folded_sum == por_total_liabilities_nah` and `folded_hash_hex == por_root_hex` (when `por_leaf_count == 0`, `por_root_hex = tagged_hash("nah/por_root/v8", utf8("v80|EMPTY|{vault_address}|{por_root_ts}")).hex()`).
   * **Station Root Signature (`por_sig_hex`, by `station_pubkey32`):** signs `tagged_hash("nah/por_root/v8", utf8("nah_por_root_v80|{vault_address}|{por_root_hex}|{por_total_liabilities_nah}|{por_leaf_count}|{por_root_ts}"))`.
   * **Bitcoin L1 Vault Ownership Signature (`vault_bind_sig_hex`, by `decode_p2tr_address(vault_address)`):** signs `tagged_hash("nah/vault_bind/v8", utf8("nah_vault_bind_v80|{normalized_public_url}|{station_pubkey_hex}|{vault_address}|{por_root_hex}|{por_root_ts}"))`.

---

## 12. Genesis Reference & Links

* **Reserve & Cash Pair:** `sat` / `sats` (Bitcoin Layer 1 Proof-of-Work savings reserve & global settlement unit) · `nah` / `nahs` (`NAH•SOVEREIGN•DIAMOND` fixed-supply whole-number peer-to-peer electronic cash, anchored at Bitcoin Block `946,855`, Transaction `118` · Divisibility: `0` · Inflation: `0%`).
* **On-Chain Supply Accounting:** Verified directly from Bitcoin block `946,855` (`tx 118`) via `nah_core.py` — `148,300,000,000,000 nahs` etched at genesis -> `63,000,000,000,000 nahs` immobilized at the Bitcoin Genesis address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` -> `85,300,000,000,000 nahs` circulating (`~63T nahs` cold reserve + `~22.3T nahs` distribution pool & market float).
* **Combined Timechain Unit Envelope:** `~2,000,000,000,000,000` reachable `sats` (accounting for `~1M+` estimated unrecoverable early BTC) + `85,300,000,000,000` circulating `nahs` = `~2,085,300,000,000,000` (`2.0853 quadrillion`) combined integer units — remaining `14.7 trillion` units within Bitcoin's `2,100,000,000,000,000` (`2.1 quadrillion`) atomic unit ceiling.
* **Genesis Reference Floor (`sat` vs. `nah`):** `0.000001 sat/nah` (`1,000,000 nahs = 1 sat` · `100,000,000,000 nahs` standard merchant Vault lot = `100,000 sats`).
* **Live Genesis Station #1:** `https://station.nahkahmotors.com/station/v1/info`
* **Technical Specification & Cold Self-Custody Portal:** [Whitepaper & Economic Bounds (Stacker News Archive)](https://stacker.news/items/1622422) · [https://nahkahmotors.com](https://nahkahmotors.com)

## License

Released under the MIT License.
