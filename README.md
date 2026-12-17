# nah-core

[![nah-core CI](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml/badge.svg)](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml)

Zero-dependency Bitcoin Layer 1 state verifier (`nah_core.py` v2.2) and Sovereign-First Micro-Bank Station (`nah_back` v8.0) for **NAH•SOVEREIGN•DIAMOND (`Bitcoin Block 946,855 : Tx 118`)**.

Runs on Python 3.10+ using **only Python's built-in standard library** — no external `pip` packages, no external database servers, no HTTP admin endpoints, and roughly 25 MB of memory.

> **Scope & Cold Self-Custody Rule:** Micro-Bank Stations are designed for **fast daily micro-transactions** (coffee, tips, retail checkout, and cross-Station routing). Keep **large holdings, important settlements, and long-term savings** directly on Bitcoin Layer 1 using offline/cold self-custody at **[https://nahkahmotors.com](https://nahkahmotors.com)**.

---

## 1. The Scaling Trade-Off on Bitcoin — And Why `sat` Needs `nah`

Bitcoin solved the hardest problem in monetary history: a fixed 21,000,000 reserve asset secured by Proof-of-Work without a trusted central party. Because every byte of Layer 1 block space is scarce, however, eight billion people cannot settle everyday retail purchases — coffee, fuel, groceries, local services — directly on the main chain one transaction at a time.

Second-layer Lightning wallets — including automated-channel designs such as Phoenix — made real progress, yet face two practical constraints in daily retail use:

1. **One Layer 1 Coin per User & Hub Concentration:** Self-custodial channel wallets generally require a dedicated Layer 1 Bitcoin coin (`~120–170 vBytes`) coordinated through a liquidity provider. When Bitcoin network fees spike to `50–200 sats/vByte`, onboarding one new user can burn `7,000–30,000 sats` in miner fees, and small balances under `10,000 sats` can become uneconomical to move on-chain. Relying on one single company's liquidity hub also introduces a distribution bottleneck if that service becomes unavailable in a given region.
2. **Gresham's Law & Unit Friction (`sat` vs. `nah`):** Because `sats` are scarce long-term collateral, holders tend to save them rather than spend them on small daily purchases — while newcomers often hesitate to price everyday items in small fractions (`0.00003150 BTC`) or acquire Layer 1 `sats` before receiving their first payment.

A practical division of labor on the Bitcoin timechain pairs Proof-of-Work savings (`sat`) with whole-number daily spending cash (`nah`), cleared across independent **Micro-Bank Stations**:

* **`sat` (`21M` cap) serves as the Proof-of-Work savings reserve and final settlement unit.** Joint account opens, Layer 1 withdrawals, liquidity splits, and operator fee sweeps settle on Bitcoin Layer 1 in `sats`, paying Bitcoin miners directly.
* **`nah` (`NAH•SOVEREIGN•DIAMOND`, anchored at Block `946,855 : Tx 118`) serves as fixed-supply whole-number peer-to-peer electronic cash** (`85,300,000,000,000` circulating `nahs`, `0` decimals, `0%` inflation). Newcomers can receive and spend whole-number `nahs` in under a second with `0 sats` in their wallet and no initial Layer 1 transaction, while withdrawing to Bitcoin Layer 1 when needed.
* **Conserving Bitcoin's `2.1 Quadrillion` Unit Envelope:** Bitcoin's protocol defined an upper bound of `2,100,000,000,000,000` (`2.1 quadrillion`) discrete integer units (`21,000,000 BTC × 10^8 sats`). With roughly one million or more early coins widely estimated to be permanently unrecoverable (`>= 100 trillion sats`), the reachable supply of `sats` sits near `2,000,000,000,000,000` (`2 quadrillion`). Pairing `~2 quadrillion` reachable `sats` with `85.3 trillion` circulating `nahs` yields `~2,085,300,000,000,000` (`2.0853 quadrillion`) combined units — remaining `14.7 trillion` units below Bitcoin's original `2.1 quadrillion` ceiling (and within the exact-integer `int64` / IEEE-754 precision range Bitcoin was built around). Rather than expanding total unit count past Bitcoin's original design budget, `nah` reclaims a bounded portion of dormant unit headroom for whole-number retail cash while leaving `sat` scarcity untouched.

### Horizontal Scaling Through Low-Cost Independent Stations

Card networks such as Visa clear high transaction volume by routing revocable credit ledger entries through a centralized operator, charging merchants percentage fees to cover chargebacks, frauds, and institutional overhead. Off-chain designs that depend on high-capital Proof-of-Stake validators or large liquidity hubs encounter a subtler version of the same problem: when running a node requires heavy capital lockups or enterprise hardware, transaction routing tends to consolidate around a handful of large intermediaries.

`nah_back` takes a simpler engineering path. Each Micro-Bank Station maintains its own local ledger backed by its own confirmed Bitcoin Layer 1 Vault, with no global lock-step state shared across Stations:

* **Modest Hardware & Capital Requirements:** Because the daemon uses ~25 MB of RAM and runs on either a pruned Bitcoin Core node (`< 15 GB` total disk) or a free-tier Cloud VM, operating a Station requires minimal infrastructure. Funding a Hot Vault with **`75,000–100,000` plain `sats`** (`0.00075–0.001 BTC`) for transaction fees alongside **`100,000,000+ nahs`** (`100 sats` at the `1,000,000 nahs/sat` genesis reference rate) is sufficient to pass the public directory bond check and clear live payments.
* **Utility-Based Peer Ranking (`score_station_candidate()`):** To keep large `nah` holders from turning the network into a capital-weighted hierarchy, `/station/v1/peers` treats the 3-confirmation Vault bond and 1-for-1 Proof-of-Reserves audit strictly as an admission gate. Once a Station verifies as solvent, ranking reflects how users naturally select a local bank — **low all-in off-chain and Layer 1 fees (`40` pts)**, **low network latency (`35` pts)**, and **probe reliability plus available working room (`35` pts)** — while capping the bond cushion at **`10` pts** (`10x` the minimum bond). A nearby, reliable neighborhood Station with low fees ranks ahead of a distant or higher-fee Station holding far more `nahs`.
* **Local Disk Throughput & Sharded Load:** On a single home Sovereign Station with an NVMe SSD, serialized `SQLite WAL + synchronous=FULL` commits typically clear **`~65 – 140 TPS`** on standard `python3` — or **`~180 – 500+ TPS`** under `pypy3` (persisting each ledger update via hardware `fsync()` before returning a signed receipt). A free-tier Cloud VM network disk typically clears `~45 – 90 TPS`.

Because payments on Station A place no execution load on Station B, aggregate throughput scales roughly in proportion to active Stations. Under an illustrative **80% local / 20% cross-Station** retail payment mix (actual throughput varies with storage `fsync()` latency, Python runtime, and cross-Station routing share):

| Network Benchmark | Modeled Global Off-Chain TPS | Home NVMe Stations (`python3`) | Accelerated NVMe Stations (`pypy3`) | Custody & Settlement Model |
|---|---|---|---|---|
| **Visa Global Daily Average** | **`~8,500 TPS`** | **`~200` Stations** | **`~55` Stations** | 1-for-1 L1 Vault backing + 2-of-2 Bitcoin exits |
| **Visa Holiday Peak** | **`~30,000 TPS`** | **`~720` Stations** | **`~195` Stations** | 1-for-1 L1 Vault backing + 2-of-2 Bitcoin exits |
| **VisaNet Lab Stress Peak** | **`~65,000 TPS`** | **`~1,560` Stations** | **`~420` Stations** | 1-for-1 L1 Vault backing + 2-of-2 Bitcoin exits |
| **`20,000`-Station Global Mesh** | **`~800,000 – 2,500,000+ TPS`** | **`20,000` Stations** | **`20,000` Stations** | `~2.34%` of `nahs` & `1.5B–2B sats` total Vault bond |

Rather than broadcasting every small retail purchase to every Bitcoin full node, everyday transactions clear locally as bearer cash backed 1-for-1 by confirmed Vault coins — reserving Layer 1 block space for batch withdrawals, 2-of-2 account opens and closes, and periodic Cold Wallet sweeps.

*(Bitcoin OGs & protocol engineers: see **Section 8 — Technical FAQ (Q4–Q7)** for `SQLite WAL + synchronous=FULL` hardware `fsync()` physics, storage latency tiers, anti-equivocation Sparse Merkle-Sum proofs, neighborhood peer scoring, and 1-slot 2-of-2 HTLC concurrency serialization.)*

### The Operator Incentive: Harvest `sats` & `nahs` While Keeping Custody of Your Reserve

There is no company, foundation, or token inflation behind the network. Just as Bitcoin miners earn `sats` for securing Layer 1 blocks, **operators who run a Micro-Bank Station earn `sats` and `nahs` directly from transaction flow**:

* **`330 sats` per Shared 2-of-2 Account Open:** Paid directly in `sats` when a merchant or user opens a joint 2-of-2 account using your Station's receiving room (`DUAL_OPEN_FEE_SATS=330`).
* **`330 sats` per Bitcoin Withdrawal or Mutual Close:** Paid directly in `sats` when a user withdraws Pocket `nahs` or closes a 2-of-2 account onto Bitcoin Layer 1 (`L1_EXIT_FEE_SATS=330`).
* **Micro-Fees in `nahs` on Instant Transfers & Opt-In `0-sat` Exits:** Collect `1 nah` per `1,000,000 nahs` on instant payments (`SEND_FEE_PPM=1` = `0.0001%` default). Operators who opt in to `0-sat` sponsored withdrawals (`SPONSORED_NAH_PER_KSAT`, `0` = off by default; configurable up to `10,000,000,000 nahs` per `1,000 sats`) earn additional `nahs` while automatic surge pricing and the `50,000-sat` emergency floor protect Vault reserves.
* **Carrier Piggybacking & Automated Cold Sweeps:** Rather than spending miner fees on separate `330-sat` fee outputs during every ceremony, the Station accretes earned `sats` onto existing Vault change coins at no extra output byte cost until `25,000+ sats` accumulate (typically retaining over `99.7%` of collected `sats` at `1–5 sat/vB` sweep feerates). When Bitcoin network feerates are quiet (`<= 5 sats/vByte` default), surplus `sats` above `VAULT_KEEP_SATS` (`100,000 sats` default) and surplus `nahs` above `VAULT_KEEP_NAHS` (`100B nahs` default) sweep automatically to your offline **Cold Savings Wallet (`bc1p...`)**.

---

## 2. The Self-Custody Ladder & Honest Risk Disclosure

Instead of requiring a Layer 1 transaction from every newcomer on Day 1 — or obscuring custody trade-offs — `nah_back` separates usage into three explicit tiers (with key control and failure behavior varying by tier as outlined below):

| Tier | Who Holds the Keys? | What Happens if a Station Goes Offline Permanently? | Intended Use Case |
|---|---|---|---|
| **Layer 1 Cold Wallet** (`https://nahkahmotors.com`) | **Your Keys on Bitcoin L1** | No Station involvement; your `sats` and `nahs` sit directly on Bitcoin UTXOs. | **Savings & large transactions.** |
| **Tier 2: 2-of-2 Taproot Account** (`bc1p` Joint Account) | **Joint User + Station Keys** + signed **Sovereign Exit Backup** stored on your device (`/station/v1/channel/backups`) | **Unilateral Bitcoin L1 exit.** Broadcast your co-signed recovery transaction to claim your `nahs` and `sats` directly on Bitcoin L1 after `1,008` blocks (~1 week), subject to L1 confirmation fees. | **Merchants, connectors & active users** wanting instant off-chain speed with unilateral Bitcoin exit scripts. |
| **Tier 1: Daily Pocket** | **Station Hot Vault Key**, backed **1-for-1** on Bitcoin L1 with per-request balance proofs (`/station/v1/por/proof`) | **Carries hot-Station crash/key risk** (same as the operator's own hot working float). Capped by `MAX_POCKET_NAHS` and audited 1-for-1 on-chain, without unilateral exit scripts. | **Small daily spending cash** with `0` setup and `0 sats` required. |

### How Users & Stations Verify State Without a Central Operator

* **Verifiable 1-for-1 Backing on Wallet Refresh:** Every wallet refresh returns a Schnorr-signed Sparse Merkle-Sum balance proof bound directly to the Station's public Bitcoin Layer 1 Vault address, allowing wallets and peer Stations to check that confirmed on-chain Vault `nahs` cover reported user Pocket liabilities.
* **Self-Custodial Upgrades:** As a user's Pocket balance grows beyond small daily spending money, they can withdraw directly to an offline Bitcoin Cold Wallet or move funds into a **2-of-2 Taproot Account** where the Station cannot move or freeze balances unilaterally.
* **Bonded, Utility-Ranked Peer Directory:** Public Stations lock a confirmed on-chain bond inside their own Bitcoin Vault (`>= 100,000,000 nahs` and `>= 50,000 sats` default) and discover each other through Bitcoin Layer 1 beacons and peer gossip — ranking solvent peers by **all-in fees, network latency, and live availability** (with a capped `10`-point bond cushion) so responsive, low-fee local nodes remain competitive regardless of whale balances elsewhere on the network.

*(For protocol and signature verification details — split-view equivocation checks, 3-conf `trusted_internal = 0` isolation, asymmetric `tx_station` signature withholding, the 120-point directory rubric, and 1-slot 2-of-2 HTLC concurrency serialization — see **Section 8 (Q5–Q7)** and **Sections 9–10**.)*

---

## 3. Choose Your Operator Path & Starting Vault Capital

Both paths run the exact same standard-library Python code (`--setup` auto-detects which environment it is running on, with hardware and operational trade-offs summarized below):

| Path | Who It Is For | Hardware & Sync Mode | Backup & Risk Profile |
|---|---|---|---|
| **Path 1: The Sovereign Path (Recommended)** | Operators deploying community or merchant liquidity who want local PoW verification, no third-party explorer APIs, NVMe disk speed, and low-latency local directory ranking | Home mini-PC, Linux server, Umbrel, or Raspberry Pi 4/5 (NVMe SSD) running pruned **Bitcoin Core** (`prune=5000` recommended, `< 15 GB` total disk; `prune=550` `< 10 GB` minimum; or archival `txindex=1` on 1–2 TB NVMe) + local `nah_core.py` (`< 10 MB`) + Cloudflare Tunnel | Crash-safe `SQLite WAL` on your own NVMe disk + **copy 64-char `nah_station.key` offline once on Day 1**. |
| **Path 2: The Cloud VM Starter Path** *(iPhone + Google Cloud)* | Anyone wanting a `$0/month` starter Station in ~10 minutes from their phone without home hardware | **Google Cloud `e2-micro` Free Tier** (or any ~$5 Linux VPS) using `EXPLORER_API` (`api.nahkahmotors.com` + `mempool.space/api` failover) + Cloudflare Tunnel | Copy `nah_station.key` once on Day 1, keep a modest hot working float on Google's VM infrastructure, and let surplus fees auto-sweep to your offline `nahkahmotors.com` Cold Wallet. |

### Three Things to Have Ready Before Starting:
1. **A Personal Cold Savings Address (`bc1p...`):**
   * Copy a fresh **Taproot receiving address** (`bc1p...`) from your offline Cold Wallet at **[https://nahkahmotors.com](https://nahkahmotors.com)** or hardware wallet. Harvested `sats` and `nahs` above your keep thresholds sweep here automatically.
2. **Starting Vault Capital — Fund Once, Replenish From Ceremonies:**
   > **CRITICAL DAY-1 `SAT` FUNDING RULE:** Send **`75,000` to `100,000` plain `sats`** (`0.00075` – `0.001 BTC`, carrying **`0 nahs`**) **in ONE single initial transaction** to your Hot Vault Address — avoid under-funding `< 75,000 sats` or splitting Day-1 `sats` across multiple small transactions.
   > * **Why `>= 75,000` plain `sats` in one transaction matters:** Once fanned out into `4` parallel fee UTXOs (`TARGET_SAT_UTXOS=4`, `~18,750–25,000 sats` each), whenever `1` coin is in the mempool funding a maintenance or sponsored transaction, the other `3` untouched 3-conf coins still hold **`>= 56,250` confirmed `sats`** — keeping your `50,000-sat` emergency & public bond floor (`MIN_PEER_BOND_SATS`) intact, clearing the `60,000-sat` `MIN_NAH_SWEEP_GAS_SATS` threshold across the pool, staying under `VAULT_KEEP_SATS=100,000`, and locking in all `4` parallel fee UTXOs on pure Sovereign nodes (`EXPLORER_API=none`) on Day 1 so `+330-sat` ceremony fees replenish your fee reserve organically.
   * **Public Directory Station** (`STATION_PUBLIC_URL` set):
     * **`75,000` to `100,000` plain `sats` in one single transaction** (`0 nahs`).
     * **`100,000,000` to `100,000,000,000+` `nahs`** (`100M nahs` minimum public bond = `100 sats` at the `1M nahs/sat` genesis reference floor; `1B+ nahs` reaches the full `10`-point directory bond cushion and saturates standard retail headroom, while `10B–100B+ nahs` supports larger merchant 2-of-2 receiving grants — raise `VAULT_KEEP_NAHS` anytime in `nah_station.env` if keeping more than `100B nahs` in your Sovereign Vault).
   * **Private / Family / Single-Shop Station** (`STATION_PUBLIC_URL` blank):
     * **`75,000` to `100,000` plain `sats` in one single transaction** (`0 nahs`) + **any amount of `nahs`**.
3. **A Domain on a Free Cloudflare Account (For Public Stations):**
   * Any domain on a free [Cloudflare](https://www.cloudflare.com) account so your Station gets an outbound `https://station.yourdomain.com` tunnel with **no open router or firewall ports**.

---

## 4. Path 1: The Sovereign Path (Recommended — Own Hardware + Pruned Bitcoin Core)

`nah_back` v8.0 runs directly on a **pruned** Bitcoin Core node (`prune=5000` recommended, `txindex=0`), requiring under `15 GB` of total disk space instead of `750+ GB`.

### Step 1 — Configure Pruned Bitcoin Core (`bitcoin.conf`)

Add these lines to your `bitcoin.conf` (Bitcoin Core v28+ recommended for native `submitpackage` v3 1P1C relay) and restart `bitcoind`:

~~~ini
server=1
daemon=1
prune=5000
txindex=0
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpccookieperms=group
~~~

* **Choosing `prune` (MiB) vs. Full Archival Hub:** In `bitcoin.conf`, `prune` sets raw block file retention in **MiB** — Bitcoin Core's live `chainstate` UTXO set and `nah_core_pruned.sqlite` remain unpruned at any setting:
  * **`prune=5000` (`~5 GB` blocks, `< 15 GB` total disk — Recommended Default):** Retains ~3 weeks of raw blocks so `< 1 ms` `height_hint` `getrawtransaction(..., blockhash)` lookups resolve recent L1 `NAH1` beacons, 4-hop peer bond ancestors, spent HTLC preimages, and multi-day offline breach/close recovery sweeps directly without raw block scans.
  * **`prune=550` (`< 10 GB` total disk — Ultra-Compact Minimum):** Retains ~2 days of raw blocks while discovering older Stations seamlessly via paginated mesh `/peers` crawling.
  * **Full Archival Hub (`txindex=1`, `prune` omitted on `1–2 TB` NVMe):** **Tier-S Archival Sovereign Hub** with `< 1 ms` historical L1 transaction and beacon lookups back to Block `946,855`.

Wait until `bitcoin-cli getblockchaininfo` reports `"initialblockdownload": false` at the current Bitcoin tip (`>= 946,855`).

---

### Step 2 — Create Isolated `nahop` Service Account, Clone & Verify Offline Math

~~~bash
sudo apt update && sudo apt install -y python3 git curl && (id -u nahop >/dev/null 2>&1 || sudo adduser --system --group --home /opt/nah-core nahop) && sudo mkdir -p /opt/nah-core && sudo chown -R nahop:nahop /opt/nah-core
~~~

Grant `nahop` group read access to Bitcoin Core's `.cookie` authentication file (replace `bitcoin` if your `bitcoind` runs under a different Linux group):

~~~bash
sudo usermod -aG bitcoin nahop
~~~

Clone `nah-core` and run both offline verification suites (~2 seconds):

~~~bash
sudo -H -u nahop git clone https://github.com/geminibrc9999/nah-core.git /opt/nah-core && cd /opt/nah-core && sudo -H -u nahop python3 nah_core.py --selftest && sudo -H -u nahop python3 nah_back_test.py
~~~

*What to look for:* `ALL NAH-CORE L1 VERIFIER CHECKS PASSED.` followed by finishing all 6 `NahBackVerificationSuite` stages with `OK`.

---

### Step 3 — Start Local `nah_core.py` v2.2 Verifier (`< 10 MB` Disk State)

Install the `nah-core` verifier service (adjust `BTC_RPC_COOKIE` if your `.bitcoin` directory lives on an external drive such as `/var/lib/bitcoind/.cookie` or `/data/bitcoin/.cookie`):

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

Check sync progress anytime via:

~~~bash
sudo -H -u nahop NAH_DB_PATH=/opt/nah-core/nah_core_pruned.sqlite python3 /opt/nah-core/nah_core.py status
~~~

---

### Step 4 — Run `--setup` (Auto-Detects Sovereign Mode) & Back Up `nah_station.key` Once

~~~bash
cd /opt/nah-core && sudo -H -u nahop python3 /opt/nah-core/nah_back_bank.py --setup --env /opt/nah-core/nah_station.env
~~~

`--setup` automatically detects `/opt/nah-core/nah_core_pruned.sqlite` + Bitcoin Core RPC, configures **`SOVEREIGN_NODE`** mode (`EXPLORER_API=none`), and asks only two questions:
1. **Offline Cold Wallet `bc1p...` address** (from `https://nahkahmotors.com`).
2. **Optional Public `https://` URL** (e.g. `https://station.yourdomain.com`, or press **Enter** for private mode).

**One-Time Day-1 Key Backup:** Print your 64-hex-character (`32-byte`) master key once and record it offline on paper or an encrypted USB drive:

~~~bash
sudo cat /opt/nah-core/nah_station.key
~~~

Every Vault and 2-of-2 Station subkey derives deterministically from those 64 hex characters, and `nah_station.sqlite` runs in `WAL + synchronous=FULL` mode so power outages or reboots heal in-flight transactions automatically on startup.

---

### Step 5 — Enable `nah-station` 24/7 Service, Connect Cloudflare Tunnel & Fund Vault

1. **Install and start `nah-station`:**
   ~~~bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_bank.py --env /opt/nah-core/nah_station.env --print-systemd | sudo tee /etc/systemd/system/nah-station.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now nah-station
   ~~~
2. **Verify local health on port `8090`:**
   ~~~bash
   curl -sS http://127.0.0.1:8090/healthz && echo ""
   ~~~
   *(On a fresh unfunded Station, `status` reports `LOW_FEE_SATS` — `"Initial Vault deposit needed"`.)*
3. **Connect Cloudflare Tunnel (Public Stations Only — Zero Open Router Ports):**
   In **Cloudflare Dashboard -> Zero Trust -> Networks -> Tunnels**, create or select your tunnel (`cloudflared`) and add a **Published application** route:
   * **Subdomain:** `station` · **Domain:** `yourdomain.com`
   * **Service Type:** `HTTP` *(not `HTTPS`)* · **URL:** `127.0.0.1:8090`
   * Verify in your browser or terminal: `curl -sS https://station.yourdomain.com/station/v1/info && echo ""`
4. **Fund Your Hot Vault (`>= 75,000` Plain `sats` in One Single Tx) & Let Upkeep Complete:**
   Send **`75,000` to `100,000` plain `sats` in ONE single transaction** (`0 nahs` — avoid sending `< 75,000 sats`) plus your working **`nahs`** (`100M nahs` minimum public bond; `1B–100B+ nahs` recommended for deeper routing headroom, in a separate `nah` transaction) from **any** wallet to the **`Hot Vault Address (bc1p...)`** printed by `--setup` (`nah` top-ups from any wallet activate at 3 confirmations with no 7-day hold).

   `StationWorker` executes one Vault maintenance transaction per 3-confirmation cycle — reporting **`WARMING_UP`** (*"no deposit needed"*) while a maintenance change output confirms, with 4-hop bond tracing keeping your public `50,000-sat` bond valid throughout:
   * **If your plain-`sat` transaction confirms first:** `StationWorker` broadcasts `SAT_FANOUT` (`4` parallel fee coins of `~18,750–25,000 sats` each), keeping `>= 56,250` confirmed `sats` untouched across `3` coins while the 4th coin funds subsequent steps once your `nah` deposit reaches 3 confirmations.
   * **Once both your plain-`sat` and `nah` deposits reach 3 confirmations:** `StationWorker` automatically self-verifies `https://station.yourdomain.com/station/v1/info` over HTTPS, broadcasts your one-time **`NAH1` L1 directory beacon** (`BEACON_ANNOUNCE`, on public Stations, with no manual command needed), splits your `nah` lump into `6` parallel packets (`SPLIT`, `TARGET_VAULT_PACKETS=6`), completes `SAT_FANOUT` (`4` parallel fee UTXOs, if both deposits confirmed in the same block), and settles into **`HEALTHY`** — clearing payments and sweeping surplus fees from that point forward.

---

## 5. Path 2: The Cloud VM Starter Path (Google Cloud App on iPhone + Cloudflare)

Launch a `$0/month` starter Station in ~10 minutes straight from an iPhone SSH terminal without home hardware:

1. **Create & Connect to Your VM:** Create a Google Cloud Compute Engine **`e2-micro`** VM (Debian 12 or Ubuntu 24.04 LTS, `10 GB` standard disk, HTTP/HTTPS firewall boxes **unchecked**), open the **Google Cloud app** on iPhone, and tap **Connect via SSH**.
2. **Install `nahop`, Clone & Run Self-Tests:**
   ~~~bash
   sudo apt update && sudo apt install -y python3 git curl && (id -u nahop >/dev/null 2>&1 || sudo adduser --system --group --home /opt/nah-core nahop) && sudo mkdir -p /opt/nah-core && sudo chown -R nahop:nahop /opt/nah-core
   ~~~
   ~~~bash
   sudo -H -u nahop git clone https://github.com/geminibrc9999/nah-core.git /opt/nah-core && cd /opt/nah-core && sudo -H -u nahop python3 nah_core.py --selftest && sudo -H -u nahop python3 nah_back_test.py
   ~~~
3. **Run `--setup` (Auto-Detects `CLOUD_EXPLORER` Mode) & Save `nah_station.key` Offline Once:**
   ~~~bash
   cd /opt/nah-core && sudo -H -u nahop python3 /opt/nah-core/nah_back_bank.py --setup --env /opt/nah-core/nah_station.env
   ~~~
   Paste your offline `https://nahkahmotors.com` Cold Wallet `bc1p...` address and optional `https://station.yourdomain.com` URL, then record your 64-character `/opt/nah-core/nah_station.key` offline once (`sudo cat /opt/nah-core/nah_station.key`).
4. **Start `nah-station`, Route Cloudflare Tunnel to `127.0.0.1:8090` & Fund Vault (`75,000–100,000` Plain `sats` in One Tx):**
   ~~~bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_bank.py --env /opt/nah-core/nah_station.env --print-systemd | sudo tee /etc/systemd/system/nah-station.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now nah-station
   ~~~
   Point Cloudflare Tunnel (`HTTP` -> `127.0.0.1:8090`) at your VM, then send **`75,000` to `100,000` plain `sats` in one single transaction** (`0 nahs`) plus a modest starter float of `nahs` (`100M+ nahs` for public listing) to your Hot Vault Address.
   * **Cloud VM Operating Principle:** There are no daily `.nahbkp` database download rituals. On a rented VM, you rely on Google's data center stability for your hot working float — so keep `VAULT_KEEP_NAHS` and `VAULT_KEEP_SATS` modest, let surplus fees sweep automatically to your offline `https://nahkahmotors.com` Cold Wallet, and migrate to a Sovereign Node (Path 1) as your capital and local routing volume grow.

---

## 6. Everyday Operator Handbook & Zero-Restart Appreciation Tuning

### 4-Action Operator CLI

~~~bash
# 1. Live non-blocking health, 1-for-1 Vault backing, sync mode & earned harvest (add --json for scripts)
sudo -H -u nahop python3 /opt/nah-core/nah_back_bank.py --env /opt/nah-core/nah_station.env --status

# 2. Tail live Station logs (Ctrl+C to exit)
sudo journalctl -u nah-station -f

# 3. Print systemd service unit
sudo -H -u nahop python3 /opt/nah-core/nah_back_bank.py --env /opt/nah-core/nah_station.env --print-systemd

# 4. Evacuate operator surplus Vault nahs & sats to Cold Wallet (protects 1-for-1 user Pocket backing & live dual-open holds; add --yes for scripts)
sudo systemctl stop nah-station && sudo -H -u nahop python3 /opt/nah-core/nah_back_bank.py --env /opt/nah-core/nah_station.env --withdraw-all && sudo systemctl start nah-station
~~~

### Live Hot-Reload Tuning as `nah` Appreciates Against `sat` (`1M nahs/sat` -> `3 sats/nah`)

Every **20 seconds**, `StationWorker` checks `/opt/nah-core/nah_station.env` for file edits (`mtime` / `size`). Saving any **Block 2** fee, micro-tx limit, or treasury threshold applies live in memory without a process restart (if a typo is saved mid-edit, the Station logs a warning and continues running with the previous valid config).

Illustrative `nah`-denominated bounds in Block 2 of `nah_station.env` across exchange-rate eras:

| Market Era (`nah` vs. `sat`) | `MIN_TRANSFER_NAH` | `MIN_POCKET_BALANCE_NAH` / `MIN_L1_WITHDRAW_NAH` | `MAX_POCKET_NAHS` / `MAX_PAYMENT_NAHS` | `VAULT_KEEP_NAHS` | `COLD_SWEEP_MIN_NAHS` |
|---|---|---|---|---|---|
| **`~1,000,000 nahs / sat` (Default)** | `100` | `100,000` | `100,000,000,000` | `100,000,000,000` | `1,000,000,000` |
| **`~1,000 nahs / sat`** | `10` | `1,000` | `100,000,000` | `100,000,000` | `1,000,000` |
| **`~1 nah / sat`** | `1` | `100` | `500,000` | `1,000,000` | `25,000` |
| **`~3 sats / nah`** | `1` | `50` | `150,000` | `300,000` | `10,000` |

---

## 7. Complete Constants Reference: Configurable vs. Immutable

### A1. Configurable Constants — Hot-Reloaded Live Within 20s (`nah_station.env` Block 2)

*(The 5 peer/connector table capacity caps `MAX_TRACKED_PEERS` .. `MAX_BRIDGES_PER_ADDRESS` use built-in defaults out of the box and hot-reload live whenever added to `nah_station.env`.)*

| Constant (`nah_station.env`) | Default | Valid Bounds | Behavior |
|---|---|---|---|
| **Identity, Routing & Directory Caps** | | | |
| `STATION_COLD_ADDRESS` | *(Set in `--setup`)* | Personal `bc1p...` | Offline Cold Wallet receiving automatic surplus sweeps & `--withdraw-all`. |
| `STATION_PUBLIC_URL` | `""` *(private)* | `https://...` (`<= 76` chars) | Public HTTPS URL; arms automatic HTTPS self-check, one-time L1 `NAH1` beacon & peer gossip. |
| `COLD_WALLET_URL` | `https://nahkahmotors.com` | URL string | Direct Bitcoin L1 Cold Wallet URL cited when transfers exceed micro-tx caps. |
| `SEED_PEERS` | `https://station.nahkahmotors.com` | Comma-separated `https://` or `none` | Bootstrap peer Stations for directory gossip. |
| `PEER_GOSSIP_INTERVAL_SEC` | `120` | `15 .. 86,400` | Seconds between L1 beacon scans, paginated `/peers` crawls & peer gossip cycles. |
| `MAX_TRACKED_PEERS` | `25000` | `16 .. 100,000` | Maximum verified peer Stations stored in SQLite. |
| `MAX_STICKY_PEERS` | `32` | `1 .. 512` | Maximum sticky high-uptime peers exempt from LRU eviction. |
| `MAX_TRACKED_BRIDGES` | `5000` | `16 .. 100,000` | Maximum active cross-Station connector quotes tracked. |
| `MAX_BRIDGES_PER_DEST` | `16` | `1 .. 256` | Maximum connector quotes retained per destination Station. |
| `MAX_BRIDGES_PER_ADDRESS` | `8` | `1 .. 128` | Maximum connector quotes retained per connector wallet. |
| **Fee Schedule** | | | |
| `SEND_FEE_PPM` | `1` | `0 .. 50,000` | Off-chain payment fee in `nahs` per `1,000,000 nahs` (`1 ppm = 0.0001%`; flat live rate on Pockets). |
| `DUAL_OPEN_FEE_SATS` | `330` | `0` or `330 .. 50,000` | Service fee (`sats`) harvested when providing upfront 2-of-2 receiving room. |
| `L1_EXIT_FEE_SATS` | `330` | `0` or `330 .. 50,000` | Service fee (`sats`) harvested on Layer 1 Pocket withdrawals & 2-of-2 mutual closes. |
| `HTLC_HOLD_FEE_NAH` | `1` | `0 .. 1,000,000` | Anti-spam fee (`nahs`) retained when an outbound locked payment expires/cancels. |
| `MAX_BRIDGE_JAM_FEE_NAH` | `100000` | `0 .. 85.3T` | Maximum jam-compensation fee (`nahs`) credited to an acked connector on upstream timeout. |
| `SPONSORED_NAH_PER_KSAT` | `0` *(opt-in)* | `0 .. 10,000,000,000` | Base price in `nahs` per `1,000 sats` for 1-round `0-sat` sponsored withdrawals (`0` = disabled). |
| `SPONSORED_MAX_FEERATE` | `25.0` | `0.1 .. 1,000.0` sat/vB | Maximum 30-min Bitcoin feerate at which `0-sat` sponsored withdrawals remain active. |
| `MIN_RELAY_FEERATE` | `0.1` | `0.1 .. 1,000.0` sat/vB | Minimum Bitcoin relay feerate floor enforced across L1 ceremonies. |
| **Micro-Transaction & Account Bounds** | | | |
| `MIN_TRANSFER_NAH` | `100` | `1 .. 85.3T` | Minimum off-chain Pocket/2-of-2 payment or refill size (`nahs`). |
| `MIN_CHANNEL_HTLC_NAH` | `10000` | `1 .. 85.3T` | Minimum locked-payment (HTLC) size committed onto a 2-of-2 account (`nahs`). |
| `MIN_L1_WITHDRAW_NAH` | `100000` | `1 .. 85.3T` | Minimum Bitcoin Layer 1 withdrawal size from a Pocket (`nahs`). |
| `MIN_POCKET_BALANCE_NAH` | `100000` | `1 .. 85.3T` | Base non-zero Pocket balance floor in `nahs` (users can sweep full balance to `0` with `<= 2 nahs` dust absorption). |
| `MAX_POCKET_NAHS` | `100000000000` | `MIN_POCKET .. 85.3T` | Maximum single Pocket balance (`100B nahs` default — enforced on off-chain payments & L1 deposits). |
| `MAX_PAYMENT_NAHS` | `100000000000` | `MIN_TRANSFER .. 85.3T` | Maximum single off-chain transfer (`nahs`). |
| `MAX_CHANNEL_NAHS` | `1000000000000` | `MIN_TRANSFER .. 85.3T` | Maximum 2-of-2 self-custody account capacity per wallet (`1T nahs` default). |
| `MIN_INBOUND_GRANT_NAHS` | `10000000` | `1 .. MAX_CHANNEL_NAHS` | Minimum Station inbound receiving-room grant on shared 2-of-2 opens (`nahs`). |
| `MAX_INBOUND_GRANT_NAHS` | `100000000000` | `MIN_GRANT .. MAX_CHANNEL` | Maximum Station inbound receiving-room grant per shared 2-of-2 open (`nahs`). |
| `MAX_ACTIVE_POCKETS` | `100000` | `1 .. 50,000,000` | Maximum simultaneous non-zero Pockets on this Station. |
| `MAX_ACTIVE_USER_CHANNELS` | `8` | `1 .. 64` | Maximum simultaneous open 2-of-2 accounts per user wallet. |
| `POCKET_MICRO_TX_THRESHOLD_NAH` | `10000` | `1 .. 85.3T` | Threshold (`nahs`) below which transfers count as micro-receipts (pruned after 7 days). |
| `POCKET_MICRO_TX_LIMIT_PER_MIN` | `20` | `1 .. 10,000` | Per-wallet rate limit (tx/min) for micro-transfers below `POCKET_MICRO_TX_THRESHOLD_NAH`. |
| `WALLET_TX_LIMIT_PER_MIN` | `60` | `1 .. 10,000` | Per-wallet overall rate limit (req/min); also scales per-IP HTTP ceilings (`3x` POST / `6x` GET). |
| `MAX_TRANSFERS_RING_BUFFER` | `100000` | `1,000 .. 10,000,000` | Maximum signed payment receipts retained in SQLite. |
| `PREP_LOCK_SECONDS` | `120` | `30 .. 3,600` | Coin reservation lock lifetime (seconds) for prepared shared opens & withdrawals. |
| **Vault Harvest, Splits, Bond & Idle Reclaim** | | | |
| `VAULT_KEEP_NAHS` | `100000000000` | `0 .. 85.3T` | Free working `nahs` kept in Hot Vault above 1-for-1 Pocket backing before Cold sweeps. |
| `COLD_SWEEP_MIN_NAHS` | `1000000000` | `1 .. 85.3T` | Minimum surplus batch of `nahs` swept to Cold Storage (`1B nahs` default). |
| `VAULT_KEEP_SATS` | `100000` | `50,000 .. 2.1Q` | Working reserve ceiling (`sats`) kept in Hot Vault on `sat` Cold sweeps. |
| `COLD_SWEEP_MIN_SATS` | `25000` | `546 .. 2.1Q` | Minimum surplus batch of `sats` swept to Cold Storage (`25,000 sats` default). |
| `MIN_NAH_SWEEP_GAS_SATS` | `60000` | `50,000 .. 2.1Q` | Minimum liquid Vault `sats` required before executing a `nah`-only Cold sweep. |
| `COLD_SWEEP_MAX_FEERATE` | `5.0` | `0.1 .. 1,000.0` sat/vB | Maximum economy feerate allowed for automatic Cold Wallet profit sweeps. |
| `AUTO_SPLIT_MAX_FEERATE` | `5.0` | `0.1 .. 1,000.0` sat/vB | Maximum economy feerate for routine packet splits, consolidations & idle grant reclaims. |
| `BOOTSTRAP_SPLIT_MAX_FEERATE` | `15.0` | `0.1 .. 1,000.0` sat/vB | Higher feerate ceiling allowed when splitting a single initial lump UTXO on Day 1. |
| `TARGET_VAULT_PACKETS` | `6` | `1 .. 28` | Target parallel 3-conf Vault `nah` packets maintained for concurrent withdrawals/opens. |
| `TARGET_SAT_UTXOS` | `4` | `1 .. 28` | Target parallel 3-conf plain-`sat` fee coins maintained in the Vault. |
| `MIN_LUMP_SPLIT_NAHS` | `100000000` | `2 .. 85.3T` | Minimum Vault packet size (`nahs`) eligible for automatic parallel splitting. |
| `MIN_ECONOMICAL_SWEEP_NAHS` | `1000000000` | `1 .. 85.3T` | Stake threshold (`nahs`) above which full-feerate L1 recovery/reclaim sweeps are economical. |
| `MAX_URGENT_SUBFLOOR_BOOST_SATS` | `5000` | `0 .. 500,000` | Maximum extra Vault `sats` risked to fee-boost sub-threshold breach/deadline sweeps. |
| `MIN_POR_RESERVE_BPS` | `1000` *(10%)* | `0 .. 9,000` bps | Unleased free-`nah` buffer (bps of Pocket liabilities) protected before leasing 2-of-2 grants. |
| `MIN_PEER_BOND_NAHS` | `100000000` | `1 .. 85.3T` | Minimum 3-conf Vault bond (`nahs`) required for public peer directory listing & self-beacon. |
| `MIN_PEER_BOND_SATS` | `50000` | `50,000 .. 2.1Q` | Minimum 3-conf Vault bond (`sats`) required for public peer directory listing & self-beacon. |
| `LOW_FREE_NAHS_ALERT` | `100000000` | `0 .. 85.3T` | Free Vault `nahs` warning threshold for `LOW_FREE_NAH` status. |
| `LOW_USABLE_SATS_ALERT` | `50000` | `50,000 .. 2.1Q` | Usable `sats` reserve warning threshold for `LOW_FEE_SATS` status. |
| `DEPLETED_CHANNEL_RECLAIM_BPS` | `9000` *(90%)* | `5,000 .. 10,000` bps | Station-side balance share (bps) at which an idle 2-of-2 grant becomes reclaim-eligible. |
| `DEPLETED_CHANNEL_IDLE_SECONDS` | `604800` *(7d)* | `600 .. 31,536,000` | Idle seconds before force-reclaiming a depleted (`>= 90%` Station-side) grant. |
| `ZERO_VOLUME_GRANT_IDLE_SECONDS` | `259200` *(3d)* | `600 .. 31,536,000` | Idle seconds before reclaiming a shared-open grant with zero payment volume. |
| `GRANT_VOLUME_RECLAIM_BPS` | `2500` *(25%)* | `100 .. 10,000` bps | Minimum cumulative volume (bps of grant) expected within `INBOUND_IDLE_RECLAIM_SECONDS`. |
| `INBOUND_IDLE_RECLAIM_SECONDS` | `1209600` *(14d)* | `600 .. 31,536,000` | Idle seconds before reclaiming an under-utilized inbound liquidity grant. |

### A2. Configurable Constants — Boot-Only (`nah_station.env` Block 1; Require `systemctl restart nah-station`)

| Constant (`nah_station.env`) | Default | Behavior |
|---|---|---|
| `STATION_HOST` / `STATION_PORT` | `127.0.0.1` / `8090` | Local Keep-Alive HTTP/1.1 bind address and port behind Cloudflare Tunnel, Caddy, or Nginx. |
| `MAX_HTTP_WORKERS` | `32` | Bounded HTTP worker thread-pool size (`2 .. 256`; inflight socket semaphore = `2x`; Keep-Alive active up to `75%` load). |
| `TRUST_PROXY_HEADERS` | `false` (`true` if public URL set) | Trusts forwarded client IP headers from `TRUSTED_PROXY_IPS` (prevents `127.0.0.1` tunnel traffic from sharing one IP rate bucket). |
| `TRUSTED_PROXY_IPS` | `127.0.0.1,::1` | Comma-separated proxy IP/CIDR allowlist authorized to supply forwarded client IPs. |
| `PROXY_IP_HEADER` | `CF-Connecting-IP` | Primary forwarded client-IP header (`CF-Connecting-IP` or `X-Forwarded-For` fallback). |
| `STATION_DB_PATH` | `nah_station.sqlite` | Exclusive-locked WAL `synchronous=FULL` Station SQLite database (`0600`). |
| `STATION_KEY_PATH` | `nah_station.key` | 64-hex-character (`32-byte`) Station master private key file (`0600`). |
| `NAH_CORE_DB` | Auto-detected or `none` | Local `nah_core.py` v2.2 SQLite path (`nah_core_pruned.sqlite`) in Sovereign mode. |
| `BTC_RPC_URL` | `http://127.0.0.1:8332` or `none` | Local Bitcoin Core JSON-RPC endpoint in Sovereign mode (`none` in Cloud Explorer mode). |
| `BTC_RPC_COOKIE` | `~/.bitcoin/.cookie` or `none` | Bitcoin Core `.cookie` file path for passwordless local RPC authentication. |
| `BTC_RPC_USER` / `BTC_RPC_PASS` | `""` / `""` | Optional Bitcoin Core RPC username/password when not using `.cookie` auth. |
| `EXPLORER_API` | `none` (Sovereign) / `https://api.nahkahmotors.com` (VM) | Remote `nah` + Esplora REST endpoint (`none` disables third-party explorer queries). |
| `FALLBACK_MEMPOOL_API` | `none` (Sovereign) / `https://mempool.space/api` (VM) | Secondary Esplora failover endpoint when `EXPLORER_API` is enabled. |
| `ALLOW_LOOPBACK_PEERS` | `false` | Permits `http://127.0.0.1` peer URLs strictly for local multi-Station test harnesses. |

### B. Immutable Protocol & Timechain Consensus Constants (`nah_core.py`, `nah_back_keys.py` & `nah_back_rules.py`)

These consensus, relay-safety, and signature-domain constants are hardcoded in protocol verification and cannot be overridden via `nah_station.env`:

| Category | Immutable Constants & Values |
|---|---|
| **Rune & Supply Anchors** | `NAH_RUNE_NAME = "NAH•SOVEREIGN•DIAMOND"`, `RUNE_BLOCK = 946,855`, `RUNE_TX = 118`, Etched Premine `= 148,300,000,000,000 nahs` (`63,000,000,000,000 nahs` immobilized at Bitcoin Genesis `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`), `MAX_CIRCULATING_NAHS = 85,300,000,000,000`, `MAX_SATS_SUPPLY = 2,100,000,000,000,000`, `STATION_VERSION = "8.0"`, `PROTOCOL_TAG_V = "v80"`, `SQLITE_SCHEMA_VERSION = 800`. |
| **Finality, Cooldown & Retention Windows** | `MIN_L1_CONFIRMATIONS = 3` (0-conf channel closes/breaches/user-withdrawals isolated with `trusted_internal = 0` and spent Vault UTXOs tombstoned at 3 confirmations), `REORG_SAFETY_DEPTH = 144` blocks (`nah_core.py`), `QUORUM_MAX_TIP_DELTA_BLOCKS = 2` (with exact `eff_tip` block-hash fork lock between `bitcoind` and `nah_core.py`), `MAX_SPENT_DEPOSIT_REGISTER_CONFS = 1,008` (7d spent-deposit recovery window), `REORG_WATCH_WINDOW_SECONDS = 7,200` (2h post-close L1 reorg watch), `PRESIGNED_TTL_SECONDS = 900`, `EVICTION_PENALTY_SECONDS = 900`, `EXPIRED_PREP_COOLDOWN_SECONDS = 300` (anti-pinning expiry pause), `POR_ROOT_MAX_CACHE_AGE_SEC = 60`, `MICRO_RECEIPT_RETENTION_SECONDS = 604,800` (7d), `TERMINAL_RETENTION_SECONDS = 2,592,000` (30d). |
| **Bitcoin Relay, TRUC & Carrier Floors** | `VAULT_EMERGENCY_SATS = 50,000` (hard plain-`sat` operational floor), `TRUC_TX_VERSION = 3`, `MAX_TRUC_CHILD_VBYTES = 1,000`, `P2A_SPK = 0x51024e73`, `P2A_ANCHOR_SATS = 240`, `INTERNAL_CARRIER_SATS = 330`, `EXTERNAL_CARRIER_SATS = 546`, `STATION_DELAYED_CARRIER_SATS = 660`, `HTLC_CARRIER_SATS = 800`, `COMMIT_BASE_FEE_SATS = 330`, `BIP125_MIN_RBF_DELTA = 150`, `MAX_OP_RETURN_RELAY_BYTES = 83`, `CARRIER_PEEL_STEADY_SATS = 25,000`, `CARRIER_PEEL_LOW_RESERVE_SATS = 5,000`, `MIN_CHANNEL_SATS = 3,000`, `MAX_CHANNEL_FUNDING_SATS = 100,000,000`, `MIN_CLOSE_FEE_SATS = 22`, `MIN_WITHDRAW_FEE_SATS = 30`, `MIN_USER_SAT_UTXO = 1,000`, `MAX_SAFE_FEE_SATS = 500,000`, `USER_FEE_JITTER_RATIO = 0.85`. |
| **Batch, RPC, MVCC & Mempool Topology Caps** | `MVCC_MAX_SNAPSHOTS = 512`, `MAX_SPLIT_PACKETS = 7` (fits `<= 83`-byte `OP_RETURN`), `MAX_CONSOLIDATE_INPUTS = 12`, `MAX_TREASURY_SWEEP_INPUTS = 12`, `MAX_VAULT_INPUTS_PER_WITHDRAW = 12`, `MAX_USER_SAT_INPUTS_PER_WITHDRAW = 4`, `MAX_DUAL_OPEN_VAULT_INPUTS = 4` (preserving `>= 1` unlocked spare Vault packet when `>= 2` packets exist, max `1` pending open draft per wallet), `MAX_FUNDING_INPUTS = 12`, `MAX_WITHDRAW_CHANGE_PACKETS = 2`, `MAX_P2A_SAT_INPUTS = 2`, `MAX_VAULT_MEMPOOL_DEPTH = 4`, `REORG_DEMOTED_MEMPOOL_DEPTH = 999`, `MAX_RPC_RESP_BYTES = 16,777,216` (`16 MB` full 4MW block RPC cap), `MAX_BOND_UTXO_HINTS = 16`, `MAX_PEERS_PAGE_LIMIT = 250`, `HTTP_MAX_KEEPALIVE_REQS = 64`, `HTTP_KEEPALIVE_IDLE_SEC = 4.0`. |
| **2-of-2 & HTLC Timelock Invariants** | `SHACHAIN_MAX_INDEX = 2^48 - 1`, `CSV_EXIT_BLOCKS = 1,008` (~7 days), `HTLC_HOLDER_CSV_BLOCKS = 36` (~6h asymmetric holder HTLC Tapscript delay vs. `1` block counterparty CSV), `INBOUND_HTLC_CLTV_DELTA = 576`, `OUTBOUND_HTLC_CLTV_DELTA = 1,440`, `BRIDGE_OUTBOUND_HTLC_CLTV_DELTA = 2,880`, `MAX_OUTBOUND_CLTV_DELTA = 4,320`, `HTLC_CHANNEL_MIN_CLTV_GAP = 720`, `HTLC_POCKET_MIN_CLTV_GAP = 288`, `BRIDGE_MIN_CLTV_GAP = 576`, `BRIDGE_POCKET_ACK_SAFETY_BLOCKS = 288`, `LOCK_ACK_MIN_CLTV_LEAD_BLOCKS = 144`, `OFFCHAIN_SETTLE_CLTV_BUFFER = 108`, `HTLC_URGENT_BOOST_LEAD_BLOCKS = 90`, `HTLC_STATION_BROADCAST_LEAD_BLOCKS = 72`, `HTLC_POST_EXPIRY_GRACE_BLOCKS = 6` (~1h post-expiry cooperative grace window before `tx_station` force-close), `BRIDGE_PICKUP_TTL_SECONDS = 300`, `BRIDGE_SAFE_FORWARD_SECONDS = 180`, 1-slot 2-of-2 commitment HTLC reservation (`has_pending_inbound_channel_htlc_ro`) with unpulled preimage Pocket/secondary-channel settlement fallback. |
| **2-of-2 KeyAgg & Signature Domains** | `musig2_key_agg(pk_a32, pk_b32)` sorts the two 32-byte x-only Taproot keys (`p0 < p1`, lifted with even Y via `lift_x`) and computes `L = tagged_hash("KeyAgg list", p0, p1)`, `c0 = int(tagged_hash("KeyAgg coefficient", L, p0)) mod n`, `c1 = 1`. Fail-closed `nah` Runestone burn guard requires `nah_known == True` and `nah_amount == 0` for plain-`sat` `sat_utxos` and `btc_fee_coins`; `/pocket/deposit` rejects transactions spending a Station Vault or 2-of-2 input and requires multi-party PSBT depositors to own confirmed input(s) funding the deposited `nahs`. Directory magic `L1_BEACON_MAGIC = b"NAH1"` on NUMS `BEACON_ADDRESS` (`nah/nums/v8`), `nah/master/v8` subkey derivation, plus `nah/*/v8` Schnorr/PoR/Vault-bind domain tags. |

---

## 8. Operator FAQ & Technical Deep-Dives (For Bitcoin OGs)

### Operator Setup Questions

#### Q1: Can I run my Station on the same server or VM as another website or API?
**Yes.** Your Station typically uses ~25 MB of RAM and binds privately to `127.0.0.1:8090`.
* Check in 1 second with: `sudo ss -tlnp | grep 8090`
* **If it prints nothing:** Port `8090` is free — add a Published application route (`station.yourdomain.com` -> `HTTP` `127.0.0.1:8090`) to your existing Cloudflare Tunnel.
* **If another service uses `8090`:** Set `STATION_PORT=8091` in `/opt/nah-core/nah_station.env`, run `sudo systemctl restart nah-station`, and point your tunnel to `127.0.0.1:8091`.

#### Q2: Can I use direct-IP Caddy or Nginx instead of Cloudflare Tunnel?
Yes. Point a DNS `A` record at your server IP, ensure `TRUST_PROXY_HEADERS=true` is enabled in `/opt/nah-core/nah_station.env` (`--setup` enables this automatically when a public URL is entered; if Caddy/Nginx runs on a separate container IP, add it to `TRUSTED_PROXY_IPS`, and set `PROXY_IP_HEADER=X-Forwarded-For` when not behind Cloudflare — otherwise every user shares `127.0.0.1`'s per-IP rate-limit bucket), allow inbound ports `80` and `443`, install Caddy (`sudo apt install -y caddy`), set `/etc/caddy/Caddyfile` to `station.yourdomain.com { reverse_proxy 127.0.0.1:8090 }`, and run `sudo systemctl restart caddy && sudo systemctl restart nah-station`.

#### Q3: Do I need to manually trigger my public Bitcoin directory beacon?
**No.** Whenever `STATION_PUBLIC_URL` is configured in `nah_station.env`, `StationWorker` waits until your 3-confirmation Vault `nah` + `sat` bond is active, self-probes `STATION_PUBLIC_URL/station/v1/info` over HTTPS to verify tunnel reachability and Station key match, scans `BEACON_ADDRESS` on Bitcoin Layer 1 to avoid duplicate announcements, and broadcasts your one-time `NAH1` beacon automatically.

---

### Bitcoin OG & Protocol Engineering Deep-Dives

#### Q4: What are the disk `fsync()` mechanics behind single-Station TPS (`WAL + synchronous=FULL`), and how do operators maximize throughput?
Every off-chain ledger write executes an atomic SQLite `BEGIN IMMEDIATE ... COMMIT` with `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = FULL`, issuing a hardware `fsync()` to disk before returning a signed receipt. `nah_back` keeps `synchronous=FULL` rather than relaxing durability to `NORMAL` or `OFF`, so committed receipts survive abrupt power loss.

Because v8.0 moves 256-bit Sparse Merkle-Sum root Schnorr signing off the write lock (signing snapshots lazily on read and caching them for 60s across `512` MVCC snapshots), maintains total Pocket liabilities in $O(1)$ via SQLite triggers (`total_pocket_nah_balance`), caches `scantxoutset` per `(tip_height, block_hash)`, and reuses persistent HTTP/1.1 Keep-Alive sockets (`max=64`), single-Station write TPS is governed jointly by `secp256k1` Schnorr verification and physical storage `fsync()` latency (`1 / t_fsync` per serialized commit), typically falling into these hardware ranges:

* **Cloud VM Network Disk (`e2-micro` `pd-standard` / `pd-balanced`) or USB/SD Flash (`~8–20 ms` `fsync`):** `~45 – 90 TPS` physical disk commit ceiling (`~15 – 25 TPS` 2-of-2 MuSig2 steps).
* **Consumer M.2 NVMe SSD (`~1.5–4 ms` `fsync`):** `~65 – 120 TPS` instant Pocket transfers on `python3` · `~180 – 300+ TPS` on `pypy3` (`400 – 800+ req/s` concurrent read-only `/quote`, `/state` & `/info`).
* **Datacenter / Enterprise PLP NVMe (`< 0.2–0.8 ms` power-loss-protected `fsync`):** CPU-bound at `~90 – 140 TPS` on `python3` · **`~300 – 500+ TPS` on `pypy3`** via JIT-accelerated `secp256k1` math.
* **Global Mesh & L1 Settlement Math:** Under an illustrative `80%` local / `20%` cross-Station retail mix (`1.8` SQLite commits per payment on average across connector HTLCs), roughly `55–200` NVMe Stations match Visa's `~8,500 TPS` daily average, `~420–1,560` match VisaNet's `~65,000 TPS` lab stress peak, and `20,000` Stations can clear `~800,000 – 2,500,000+ TPS` while settling `~30–40` batch L1 transactions per Station per day (well within Bitcoin's `~600,000–850,000` daily Runestone capacity).
* **Zero-Code Operator Scaling:** Install `pypy3` (`sudo apt install -y pypy3`) and set `ExecStart=/usr/bin/pypy3 /opt/nah-core/nah_back_bank.py --env /opt/nah-core/nah_station.env` in `nah-station.service` for ~4x faster Schnorr math; high-volume merchant hubs and connectors can raise `WALLET_TX_LIMIT_PER_MIN` / `POCKET_MICRO_TX_LIMIT_PER_MIN` up to `10,000`/min live in `nah_station.env` (which scales per-IP HTTP POST ceilings live to `30,000`/min = `500 TPS`), alongside `PEER_GOSSIP_INTERVAL_SEC=60`, `MAX_TRACKED_BRIDGES=50000`, and `MAX_BRIDGES_PER_ADDRESS=128`.

#### Q5: How does Client-Side PoR Root Cross-Checking address both 0-conf RBF inflation and split-view equivocation?
Custodial Proof-of-Reserves is only useful when both **on-chain asset inflation** and **off-chain split-view equivocation** are addressed:
1. **Strict 3-Conf On-Chain Asset Accounting (`0-Conf` Close/Breach Isolation):** Every signed `por_root` commits to `vault_address`, `por_root_hex`, `por_total_liabilities_nah`, `por_leaf_count`, and `por_root_ts`, dual-signed by `por_sig_hex` (Station account key) and `vault_bind_sig_hex` (proving ownership of the Bitcoin L1 Vault key). Internally and across peer 4-hop bond audits (`verify_peer_vault_bond`), **0-conf channel closes, user force-closes, user-funded withdrawal change, and unconfirmed breach sweeps are marked `trusted_internal = 0` and excluded from spendable Vault packets (with closes/breaches excluded from PoR backing) until 3 Bitcoin confirmations**, preventing 0-conf RBF games or double-counted withdrawal change from inflating reported backing.
2. **Detecting Split-View Equivocation Across Wallets & Peer Gossip:** Because a single Station signs `por_root` snapshots off-chain (`por_seq`), a dishonest operator attempting fractional reserve would have to *equivocate* — publishing a low-liability `por_root` on public `GET /station/v1/info` (audited every 120s by peer Stations against 3-conf L1 Vault UTXOs) while serving a separate private tree to an individual wallet on `GET /station/v1/state/<addr>` or `GET /station/v1/por/proof/<addr>`. Reference client wallets close this loop by:
   * Verifying `verify_por_merkle_sum_proof(..., require_vault_bind=True)` locally (checking non-negative branch sums up to `por_total_liabilities_nah` and both Schnorr signatures).
   * Cross-checking that their proof's `(por_seq, por_root_hex, por_total_liabilities_nah)` matches the Station's public `GET /station/v1/info` root (queried over an unauthenticated/independent connection or peer witness) and that `por_total_liabilities_nah` does not exceed the Station's L1 `confirmed_bond_nahs` reported in `/station/v1/peers`. Any two distinct `por_sig_hex`-signed roots for the same `por_seq` form a self-signed, verifiable proof of equivocation.

#### Q6: How does the peer directory (`score_station_candidate()`) resist Sybil spam without concentrating traffic into Proof-of-Stake hubs?
Public Stations lock a verifiable 3-confirmation bond inside their own Bitcoin Vault (`>= 100,000,000 nahs` and `>= 50,000 sats` default) and discover each other across up to `25,000+` peers via Bitcoin Layer 1 `NAH1` beacons (`BEACON_ADDRESS`), locally bond-filtered paginated `/station/v1/peers` mesh crawling, and dual-key signed peer gossip — without depending on a central directory server.

If directory ranking scaled linearly or logarithmically without bound alongside a Station's `nah` holdings, transaction routing would naturally drift toward the largest holders. To prevent that concentration while keeping Sybil attacks expensive, `score_station_candidate()` separates **solvency admission** from **service ranking** (using the 120-point protocol rubric weights below; live peer scores vary with measured latency, fee schedules, probe freshness, and free Vault headroom):
1. **On-Chain Admission Gate:** Every listed Station must pass 4-hop 3-conf Vault bond verification (`confirmed_bond_nahs >= max(min_peer_bond_nahs, por_total_liabilities_nah)` and `confirmed_bond_sats >= min_peer_bond_sats`), Vault-bound Sparse Merkle-Sum PoR verification, timechain sync, healthy `StationGuard`/`StationWorker` heartbeats, `fail_count < 3`, and `free_unallocated_nahs >= required_amount_nah`. Unbonded or insolvent URLs are filtered locally via `nah_core.py` before issuing HTTP probes.
2. **120-Point Utility Rubric:** Eligible Stations are scored across **Price (`40` pts)** (`28 / (1 + send_fee_ppm / 5)` off-chain + `12 / (1 + max(0, avg_ceremony_sats - 330) / 670)` across `dual_open_fee_sats` and `l1_exit_fee_sats`, penalizing low off-chain fees paired with high exit fees), **Proximity (`35` pts)** (`35 / (1 + latency_ms / 40)`), **Availability (`35` pts)** (`16` pts for `0` consecutive probe failures, up to `4` pts for recent verification age, and up to `15` pts for saturating free `nah` headroom `15 * r / (r + 1)` where `r = free_nah / max(min_bond_nahs, required_amount_nah * 4)`), and **Capped Bond Cushion (`10` pts)** (`min(10, 5 + 5 * log10(confirmed_bond_nahs / min_bond_nahs))`, reaching its maximum at `10x` the minimum bond, or `1B nahs` by default). Tie-breaking, peer-table eviction, and background gossip queries prioritize low fees, low latency, and probe reliability rather than raw bond size.

#### Q7: How are 2-of-2 commitments, cross-Station HTLC concurrency, L1 deposits, and pruned nodes hardened against theft, deadlocks, replay, and multi-day outages?
* **1-Slot 2-of-2 HTLC Serialization, Multi-Channel Failover & Unpulled Preimage Settlement:** Most cross-Station connector payments clear through Tier-1 Pockets, which handle concurrent HTLCs without a slot ceiling. On Tier-2 2-of-2 accounts, each commitment transaction permits at most one active HTLC (`htlc_amount_nah`) so v3 TRUC commitment and sweep transactions remain compact. To prevent concurrent offers from double-booking a single 2-of-2 HTLC slot and blocking downstream preimage reimbursement, `StationDB.insert_outbound_htlc_route_db` and `assert_channel_can_receive_htlc_ro` reserve the channel's HTLC slot atomically inside `write_tx()` (`has_pending_inbound_channel_htlc_ro`), `resolve_outbound_htlc_target` and `accept_bridge_htlc_db` fail over across a connector's Pocket or up to `MAX_ACTIVE_USER_CHANNELS = 8` parallel 2-of-2 accounts, `pull_inbound_channel_htlc` permits pulling an unpulled route onto another open 2-of-2 account owned by the recipient when a cross-Station route or busy primary channel requires it, and `claim_pocket_htlc_db` settles any unpulled route directly to Pocket when the rightful recipient presents a valid 32-byte `preimage` before the CLTV deadline and Vault PoR solvency permits.
* **Asymmetric Commitment Signatures, Live Unspent-Funding Gate, Early-Spend & Eviction Recovery, `6`-Block Grace & `1P1C` Close Gate:** On every 2-of-2 step `>= 1`, `cosign_channel_step_transition` returns the Station's partial signature only on `tx_user` (omitting `tx_station`), so a user cannot broadcast a stale `tx_station` to claim an unencumbered payout. All five off-chain step endpoints (`pay`, `refill`, `htlc/offer`, `htlc/pull`, `htlc/collapse`) and `close/confirm` verify after Schnorr user authentication that the 2-of-2 funding coin remains unspent on Bitcoin (preserving `COOP_CLOSING` RBF fee bumps), while `StationWorker` prevents `SPENT` `CONFIRMING_L1` channels from entering `ACTIVE` (rolling back `0-nah` single-opens to `INVALID_FUNDING` at 3 confirmations and routing verified 3-conf early-spent opens directly to `FORCE_CLOSING`). If a counterparty broadcasts `tx_user` and rising mempool fees later evict it during `FORCE_CLOSING`, `StationGuard` takes over with `tx_station` + a `1P1C` child boost before HTLC `CLTV` deadlines expire. Active HTLC Tapscripts enforce `HTLC_HOLDER_CSV_BLOCKS = 36` (~6 hours) on the commitment holder's branch versus `1` block on the counterparty's branch, unclaimed `STATION_TO_USER` HTLCs force-close after a `6`-block (`HTLC_POST_EXPIRY_GRACE_BLOCKS`) cooperative grace window once expired, `StationGuard` gates terminal `FORCE_CLOSED` / `BREACH_CONFIRMED` transitions until any lagging `v3` `1P1C` child reaches 3 confirmations (`closing_sat_reconciled == 1`), and Taproot keypath breach sweeps confiscate revoked outputs at `0` block delay (with atomic DB rollback if a 0-conf TRUC sibling is pinned in mempool).
* **Station-Input & Multi-Party PSBT Deposit Guards, Fail-Closed Explorer Failover & Fork-Hash Lock:** `POST /station/v1/pocket/deposit` rejects transactions whose inputs spend a Station Vault key, Station account key, or 2-of-2 `funding_address` (blocking pruned historical withdrawal/open replays) and requires multi-party PSBT depositors to own confirmed input(s) funding the deposited `nahs` (blocking plain-BTC fee co-signers from claiming another party's deposit). In Cloud Explorer mode, `StationNodeClient` fails closed whenever an explorer's `/outspend` endpoint is missing (or a confirmed Vault input disappears without a spender) and fails over across `404` mempool misses to `FALLBACK_MEMPOOL_API` (`mempool.space/api`). In Sovereign mode, `StationNodeClient` enforces an exact block-hash lock at `eff_tip` between `bitcoind` and `nah_core.py` (failing closed during micro-reorgs), tombstones spent Vault UTXOs strictly at 3 confirmations (`SPENT_3CONF`) with scan-timestamp-bounded tombstone revival, and detects/finalizes spent funding coins via `chainstate` absence + `vout 0..9` `gettxout` height probes (covering all outputs of 7-way Vault splits) without false reorg flapping even if a pruned node was offline for `> 144` blocks.

---

## 9. Reference Architecture (9 Pure-Stdlib Modules)

~~~bash
git clone https://github.com/geminibrc9999/nah-core.git
cd nah-core
python3 nah_core.py --selftest
python3 nah_back_test.py
~~~

| Module | Technical Scope |
|---|---|
| **`nah_core.py` (v2.2)** | **Layer 1 Pruned Verifier:** Anchors at block `946,855` (`tx 118`) to verify fixed `nah` supply, `0` divisibility, and `0%` inflation from on-chain data; verifies 80-byte PoW headers and `CVE-2012-2459` Merkle trees on pruned Bitcoin Core (`prune=5000` recommended, `prune=550` minimum, `txindex=0`) in `< 10 MB` SQLite (`nah_utxos`, `indexed_blocks`, `nah_meta`). |
| **`nah_back_keys.py`** | Precomputed-window `secp256k1`, Bech32m `bc1p` (`spk_bytes_to_p2tr_address`), outpoint/numeric parsers & SSRF endpoint validators, deterministic BIP-340 Schnorr, sorted 32-byte x-only BIP-327 MuSig2 (`ScopedNonceReplayRing` & zero-wiping `MuSigSessionPool`), `nah/*/v8` Schnorr auth, signed payment receipts, PoR/Vault-bind/HTLC-invoice/`lock_ack` envelopes, 48-bit dyadic Shachain trees, BIP-341/342 delayed & asymmetric-CSV (`36`-block holder / `1`-block counterparty) HTLC Taproot trees, SegWit `v2`/`v3` wire codec & `TapSighashMidstate`, 83-byte-standard `nah`-only `ord` Runestone & `NAH1` beacon codecs/conservation gates, mirrored BIP-431 `v3` 2-of-2 commitments (`240-sat` P2A anchor, `1,008`-block CSV exit, asymmetric `tx_station` sig withholding on steps `>= 1`), signed Sovereign Exit Backups, and zero-heap-leak `0600` `nah/master/v8` master key derivation. |
| **`nah_back_rules.py`** | Declarative two-block `StationConfig` & `.env` hot-reload parser/renderer, `systemd` unit & CLI status/setup formatters, trusted-proxy client-IP resolver (`resolve_client_ip`) & HTTP query parser, IPv6 `/64` `BoundedLRUBuckets` & live `WALLET_TX_LIMIT_PER_MIN`-scaled HTTP ceilings, flat micro-fee math, Pocket balance/floor transition rules, `<= 2 nahs` full-sweep dust absorption, `5,000` / `25,000-sat` carrier-peel thresholds, `0-sat` sponsored withdrawal surge pricing, `300s` anti-pinning expiry cooldowns, Cold sweep surplus & idle-grant reclaim rules, `nah:` QR URI decoder, CLTV & HTLC/bridge state-transition validators (including secondary-channel re-pull validation), dual-key peer announcements, peer conflict/sticky/rate policies, utility-ranked `score_station_candidate()` (`40` price / `35` proximity / `35` availability / `10` capped bond), adaptive Sovereign gossip probe sizing, crawled `/peers` bond pre-filtering, starvation-proof mesh probe queue planner, stateless connector-window ranker, and `/station/v1/info` + `/healthz` formatters. |
| **`nah_back_vault.py`** | Thread-safe 256-bit `512`-snapshot MVCC Sparse Merkle-Sum 1-for-1 backing tree (`IncrementalPorMerkleTree`) with blinded leaves, lazy 60s-cached root signing (off the SQLite write lock) & Vault-bind signatures; cap-bounded BIP-431 `v3` `1P1C` priority fee-bump child planner; `v3` 0-conf keypath breach confiscation plus `v2` post-confirmation breach/CSV/HTLC Tapscript recovery sweeps & edict-order recycled output extraction; Vault packet selector, Station-input & multi-party PSBT `nah`-input-guarded 64-input single-midstate deposit ownership & anti-replay verifier, carrier-accreting shared 2-of-2 opens, mutual closes, standard L1 withdrawals & exact-fee bond-safe `0-sat` sponsored withdrawals; self-funding 7-way packet splits, fee-coin fanouts, `>= 50%` yield-gated consolidations, L1 `NAH1` beacons, Cold sweeps, Cold evacuation batch planners & dashboard/busy-outpoint helpers. |
| **`nah_back_data.py`** | Exclusive-locked WAL `synchronous=FULL` SQLite engine (`StationDB`, `schema 800`), pooled concurrent read-only snapshots (`open_readonly_sqlite_conn`) with passive offline WAL recovery, SQLite trigger-driven $O(1)$ `total_pocket_nah_balance` & MVCC PoR sync, 0-conf close/breach/user-withdrawal `trusted_internal = 0` isolation, `MAX_POCKET_NAHS`-capped & 2-of-2-input-guarded deposit registration, anti-pinning 1-draft-per-wallet gate & `300s` expired-lock cooldowns, dynamic-floor flat-fee Pockets, atomic 1-slot 2-of-2 HTLC reservation (`has_pending_inbound_channel_htlc_ro`), `accept_bridge_htlc_db` slot failover, unpulled preimage Pocket claim detachment (`claim_pocket_htlc_db`) & lock-receipt-symmetric HTLC settlements/refunds, atomic 2-of-2 state steps, race-safe open/close/withdrawal/treasury rollbacks, 2-hour reorg coin demotions, scan-timestamp-bounded (`spent_at < ts`) 30-day L1 reconciliation & ledger pruning, and utility-evicted 1-bond anti-Sybil peer directory & connector quote persistence. |
| **`nah_back_node.py`** | Unified `StationNodeClient` & Sovereign auto-detector: direct read-only `nah_core.py` v2.2 SQLite adapter with `eff_tip` block-hash fork locking against Bitcoin Core, keep-alive pruned Bitcoin Core JSON-RPC client (`16 MB` 4MW-block response buffer, `< 1 ms` `height_hint` `getrawtransaction(..., blockhash)` fast-path, `vout 0..9` `gettxout` height probes covering 7-way splits, `.cookie` + user/pass, `Decimal` `sat` conversion math, compact recent-block tx/outspend index, `(tip, block_hash)`-cached non-blocking `scantxoutset`, BIP-431 `submitpackage`), unified DNS-pinned SSRF-safe Explorer & Peer HTTP transport with fail-closed `/outspend` verification & `404` `FALLBACK_MEMPOOL_API` failover, strict 3-conf (`SPENT_3CONF`) Vault UTXO tombstoning, fail-closed confirmed-input eviction checks, authoritative/unpaginated Explorer & Sovereign fail-closed Runestone burn-guards, multi-party deposit `nah`-input resolver, `<= 1,008`-block spent-deposit verifier, 4-hop DAG-memoized peer Vault bond auditor & 15m-cached L1 `NAH1` beacon scanner. |
| **`nah_back_pocket.py`** | Linear `StationPocketMixin`: `/state`, `/coins`, `/por/proof` & `/receipt` wallet views; instant flat-fee Pocket transfers, Station-input/PSBT-anti-hijack & `MAX_POCKET_NAHS`-enforced 0s/3-conf Bitcoin Vault deposits with unified broadcast/retry lock rollback, self-HTLC-guarded Pocket HTLC offers/claims/refunds, write-ahead 2-round standard & 1-round `0-sat` sponsored Bitcoin withdrawals; single & 1-spare-packet-guarded shared-liquidity 2-of-2 Taproot opens, MuSig2 signing sessions, step previews, post-auth live unspent-funding-verified 2-of-2-to-Pocket payments, 0-fee Pocket refills, slot-guarded 2-of-2 HTLC offers, secondary-channel-capable inbound pulls & collapses, RBF mutual closes, RBF unregistered-deposit refunds & signed Sovereign Exit Backups; `/bridges`, `/bridges/quote` & `/bridges/accept` cross-Station connector endpoints; multi-channel-failover `300s`/`180s`-deadline outbound HTLC router & single-snapshot zero-probe `/quote` engine. |
| **`nah_back_bank.py`** | Autonomous 24/7 daemons `StationGuard` (10s L1 watcher for live-target-filtered 0-conf `v3` breach confiscation, atomic DB rollback & mempool-liveness checks on TRUC-rejected/RBF sweeps, mempool-evicted counterparty `FORCE_CLOSING` takeover via `tx_station`, `> 144`-block pruned-outage funding-spend finalization & reorg-flap guard, safe `UNKNOWN` spender close isolation, proactive `72`-block-lead outbound HTLC, `6`-block post-expiry inbound HTLC & idle-grant force-closes, unified `USER`/`STATION` `v3` `1P1C` package fee-bumping with 3-conf child reconciliation before terminal close, `36`-block holder HTLC & `1,008`-block CSV sweeps, 0-conf on-chain preimage extraction & 2-hour post-close L1 reorg protection) and `StationWorker` (20s zero-restart `nah_station.env` hot-reloader, 3-conf confirmation & eviction healer blocking `SPENT` `CONFIRMING_L1` channels from entering `ACTIVE` and chaining `vault_tx -> withdrawal` finalization in 1 cycle, 60s L1 Vault reconciliation, HTTPS-self-verified automatic L1 `NAH1` beacon, treasury upkeep, dual-hold-protected multi-batch Cold evacuation & 120s latency-and-fee-prioritized L1 beacon + locally bond-filtered paginated `/peers` mesh crawler/gossiper); `StationPeersMixin` (`/peers`, `/peers/announce`); top-level `StationBank` coordinator; `--setup`, `--status [--json]`, `--print-systemd`, `--withdraw-all [--yes]` CLI & `BlockingIOError`-resilient bounded Keep-Alive `StationHTTPServer`. |
| **`nah_back_test.py`** | Concise 6-stage deterministic offline verification suite (`NahBackVerificationSuite` & `run_all_tests`) covering `nah/*/v8` `secp256k1` & Schnorr primitives, BIP-327 MuSig2, 48-bit Shachain, 7-way 85.3T L1/L2 Runestone parity & asymmetric 36-block holder HTLC CSV commitments; `512`-snapshot MVCC Sparse Merkle-Sum PoR, $O(1)$ trigger-tracked WAL SQLite & treasury split/fanout/consolidate/Cold-sweep/evacuation cascade; Sovereign pruned RPC + micro-reorg fork-hash lock, fail-closed Cloud Explorer `/outspend` + `404` `FALLBACK_MEMPOOL_API` failover & 4-hop peer Vault bond auditing; Tier-1 Pockets, multi-party PSBT deposit anti-hijacking, withdrawal Vault-change replay rejection, HTLCs, user-funded & `0-sat` sponsored withdrawals + eviction rollbacks; Tier-2 single & dual 2-of-2 MuSig2 accounts (`tx_station` sig withholding, spent-funding off-chain step rejection, 1-slot HTLC reservation, unpulled preimage Pocket claim & secondary-channel re-pull, dual-open resurrection recovery), 0-wait breach confiscation, `6`-block post-expiry & `72`-block-lead HTLC force-closes, lagging `1P1C` child 3-conf reconciliation, 36/1,008-block sweeps, reorg quarantine & deposit refunds; and utility-ranked mesh beacons/gossip, multi-channel cross-Station connector slot failover, `.env` hot-reload & `BlockingIOError`-safe Keep-Alive HTTP/1.1. |

---

## 10. Zero-Admin Public HTTP/1.1 API (`/station/v1`)

Wallets and peer Stations interact exclusively through unprivileged JSON endpoints (`0` admin endpoints over HTTP; bounded HTTP/1.1 Keep-Alive, strict body byte caps, dynamic IPv6 `/64` rate buckets, CORS `OPTIONS` preflight, and `413` / `429` / `404` / `400` JSON errors):

| Method & Path | Purpose |
|---|---|
| `GET /healthz` · `GET /station/v1/healthz` | Live 1-for-1 solvency, timechain sync, safety guard, and background worker health check (`200` / `503`). |
| `GET /station/v1/info` · `GET /info` · `GET /` | Public Station pubkeys, Vault address, signed Sparse Merkle-Sum root, `vault_bind_sig_hex`, fee schedule, `announced_beacon_url`, sync mode & lease headroom. |
| `GET /station/v1/quote` · `POST /station/v1/quote` | Read-only single-snapshot zero-probe fee quote, `nah:` QR URI decoder, and route readiness check across instant, HTLC, cross-Station, and Bitcoin L1 rails. |
| `GET /station/v1/state/<bc1p_addr>` | Atomic wallet snapshot + Vault-bound 1-for-1 Merkle-Sum balance proof, 2-of-2 accounts, pending deposits/withdrawals, HTLCs (`pickup_expires_at` / `safe_forward_deadline`) & recent transfers. |
| `GET /station/v1/coins/<bc1p_addr>` | Verified 3-conf `nah_coins`, Runestone-burn-guarded `btc_fee_coins`, 0-to-2-conf `confirming_coins`, and optional `refundable_2of2_coins`. |
| `GET /station/v1/por/proof/<bc1p_addr>` | Standalone Vault-bound 256-bit Sparse Merkle-Sum inclusion/non-inclusion proof & account liability breakdown. |
| `GET /station/v1/receipt/<transfer_id>` | Station-signed BIP-340 Schnorr payment, deposit, open, close, or withdrawal receipt (`404` if unknown). |
| `GET /station/v1/peers` · `POST /station/v1/peers/announce` | Utility-ranked (all-in fees, latency, availability & capped bond) 3-conf Vault-bonded peer Station directory and dual-key signed peer announcements. |
| `GET /station/v1/bridges` · `POST /station/v1/bridges/quote` · `POST /station/v1/bridges/accept` | Active cross-Station connector discovery, Schnorr-signed connector quote registration & destination `lock_ack` acceptance. |
| `POST /station/v1/pocket/send` · `POST /station/v1/pocket/deposit` | Instant 1-tap flat-fee Pocket transfer and Station-input/PSBT-guarded 0s/3-conf Bitcoin Vault deposit registration. |
| `POST /station/v1/pocket/htlc/offer` · `POST /station/v1/pocket/htlc/claim` · `POST /station/v1/pocket/htlc/refund` | Local and cross-Station Pocket locked-payment escrow, 32-byte preimage claim (including unpulled route fallback), and timeout/unrouted refund. |
| `POST /station/v1/pocket/withdraw/prepare` · `POST /station/v1/pocket/withdraw/confirm` · `POST /station/v1/pocket/withdraw/cancel` | Carrier-accreting 2-round user-fee-coin Bitcoin Layer 1 withdrawal. |
| `POST /station/v1/pocket/withdraw/sponsored` | Opt-in 1-round `0-sat` sponsored Bitcoin Layer 1 withdrawal (network & service fees paid in `nahs`). |
| `POST /station/v1/channel/open/prepare` · `POST /station/v1/channel/open/confirm` · `POST /station/v1/channel/open/cancel` | Single-funded and shared-liquidity (upfront receiving-room) 2-of-2 Taproot account opens. |
| `POST /station/v1/channel/session` · `POST /station/v1/channel/preview` · `POST /station/v1/channel/pay` · `POST /station/v1/channel/refill` | Scoped MuSig2 signing sessions, step sighash previews, instant 2-of-2-to-Pocket payments & 0-fee Pocket refills. |
| `POST /station/v1/channel/htlc/offer` · `POST /station/v1/channel/htlc/pull` · `POST /station/v1/channel/htlc/collapse` | Slot-reserved outbound 2-of-2 locked payments, inbound route pulls (with secondary-channel re-pull support) & preimage settle / timeout collapse. |
| `POST /station/v1/channel/close/prepare` · `POST /station/v1/channel/close/confirm` | Carrier-accreting `+150-sat` RBF-capable 0-delay mutual Bitcoin Layer 1 close. |
| `POST /station/v1/channel/refund/prepare` · `POST /station/v1/channel/refund/confirm` | Address-scoped `+150-sat` RBF-capable 0-fee refund for unregistered or mismatched 2-of-2 deposits. |
| `POST /station/v1/channel/backups` | Station-signed Sovereign Exit Kit + 48-bit Shachain revocation history export for all active wallet 2-of-2 accounts. |

---

## 11. Genesis Reference & Links

* **Reserve & Cash Pair:** `sat` / `sats` (Bitcoin Layer 1 Proof-of-Work savings reserve & settlement unit) · `nah` / `nahs` (`NAH•SOVEREIGN•DIAMOND` fixed-supply whole-number peer-to-peer electronic cash, anchored at Bitcoin Block `946,855`, Transaction `118` · Divisibility: `0` · Inflation: `0%`).
* **On-Chain Supply Accounting:** Verified directly from Bitcoin block `946,855` (`tx 118`) via `nah_core.py` — `148,300,000,000,000 nahs` etched at genesis -> `63,000,000,000,000 nahs` immobilized at the Bitcoin Genesis address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` -> `85,300,000,000,000 nahs` circulating (`~63T nahs` cold reserve + `~22.3T nahs` distribution pool & market float).
* **Combined Timechain Unit Envelope:** `~2,000,000,000,000,000` reachable `sats` (accounting for `~1M+` estimated unrecoverable early BTC) + `85,300,000,000,000` circulating `nahs` = `~2,085,300,000,000,000` (`2.0853 quadrillion`) combined integer units — remaining `14.7 trillion` units within Bitcoin's original `2,100,000,000,000,000` (`2.1 quadrillion`) atomic unit ceiling.
* **Genesis Reference Floor (`sat` vs. `nah`):** `0.000001 sat/nah` (`1,000,000 nahs = 1 sat` · `100,000,000 nahs` minimum public Station bond = `100 sats` · `100,000,000,000 nahs` standard operator lot = `100,000 sats`).
* **Live Genesis Station #1:** `https://station.nahkahmotors.com/station/v1/info`
* **Technical Specification & Cold Self-Custody Portal:** [Whitepaper & Economic Bounds (Stacker News Archive)](https://stacker.news/items/1622422) · [https://nahkahmotors.com](https://nahkahmotors.com)

## License

Released under the MIT License.
