# nah-core

[![nah-core CI](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml/badge.svg)](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml)

Zero-dependency Bitcoin Layer 1 state verifier (`nah_core.py` v2.2) and Sovereign-First Micro-Bank Station (`nah_back` v8.0) for **NAH•SOVEREIGN•DIAMOND (`Bitcoin Block 946,855 : Tx 118`)**.

Runs on Python 3.10+ using **only Python's built-in standard library** — no external `pip` packages, no external database servers, no HTTP admin endpoints, no multi-hop channel routing state, and roughly 25 MB of memory across 6 balanced production files.

> **Scope & Cold Self-Custody Rule:** Micro-Bank Stations are designed for **instant physical & local daily micro-transactions** (groceries, tips, neighborhood retail...). Settle **remote cross-city payments, inter-Station rebalances, large holdings, and long-term savings** directly on the Bitcoin Layer 1 timechain using offline/cold self-custody at **[https://nahkahmotors.com](https://nahkahmotors.com)**.

---

## 1. Physical Turnstiles vs. Remote Settlement — How Bitcoin Defeats Visa

Bitcoin solved the hardest problem in monetary history: a fixed 21,000,000 reserve asset secured by Proof-of-Work without a trusted central party. Because every byte of Layer 1 block space is scarce, however, eight billion people cannot settle every daily cup of coffee or tank of gas directly on the main chain one purchase at a time.

Second-layer payment-channel networks (Lightning, MuSig2 state channels, and cross-hub HTLC meshes) attempted to solve retail payments by routing locked liquidity across multi-hop channels, yet ran into three structural realities:

1. **One Layer 1 Coin per User & Watchtower Complexity:** Self-custodial channels generally require a dedicated Layer 1 UTXO (`~120–170 vBytes`) per user, penalty revocation trees, continuous watchtower monitoring, and anchor fee-bumping reserves. When Bitcoin network feerates spike to `50–200 sats/vByte`, onboarding one user or force-closing one stuck HTLC can burn `7,000–30,000+ sats` in miner fees.
2. **Gresham's Law & Unit Friction (`sat` vs. `nah`):** Because `sats` are scarce long-term collateral, holders tend to save them rather than spend them at retail counters — while newcomers hesitate to price everyday items in small fractions (`0.00003150 BTC`) or acquire Layer 1 `sats` before receiving their first payment.
3. **Solving a Non-Problem on Remote Payments:** Sub-second payment finality is strictly a **physical turnstile problem**. A customer standing at a gas station or grocery checkout in Miami cannot wait 10–30 minutes for a Bitcoin block. By contrast, when Alice in Miami pays Bob in Tokyo for an online service, freelance invoice, or wholesale order, nobody is standing at a physical counter — waiting ~10–30 minutes for direct settlement on the Bitcoin timechain is practical and avoids cross-Station HTLC routing failures, connector liquidity locks, and timelock griefing.

### Auditability Is Scalability: Local PoR Pockets + Direct Timechain Settlement

`nah_back` v8.0 pairs Proof-of-Work savings (`sat`) with whole-number daily spending cash (`nah`), stripped down to auditable primitives:

* **`sat` (`21M` cap) serves as the Proof-of-Work savings reserve and global settlement rail.** Layer 1 withdrawals, remote cross-city payouts, Vault liquidity splits, and operator profit sweeps settle directly on Bitcoin Layer 1 in `sats`, paying Bitcoin miners.
* **`nah` (`NAH•SOVEREIGN•DIAMOND`, anchored at Block `946,855 : Tx 118`) serves as fixed-supply whole-number peer-to-peer electronic cash** (`85,300,000,000,000` circulating `nahs`, `0` decimals, `0%` inflation). Newcomers receive and spend whole-number `nahs` locally in under a second with `0 sats` in their wallet and no initial Layer 1 transaction.
* **Conserving Bitcoin's `2.1 Quadrillion` Unit Envelope:** Bitcoin's protocol defined an upper bound of `2,100,000,000,000,000` (`2.1 quadrillion`) discrete integer units (`21,000,000 BTC × 10^8 sats`). With roughly one million or more early coins widely estimated to be unrecoverable (`>= 100 trillion sats`), reachable `sat` supply sits near `2,000,000,000,000,000` (`2 quadrillion`). Pairing `~2 quadrillion` reachable `sats` with `85.3 trillion` circulating `nahs` yields `~2,085,300,000,000,000` (`2.0853 quadrillion`) combined integer units — staying `14.7 trillion` units within Bitcoin's original `2.1 quadrillion` ceiling and `int64` / IEEE-754 exact-integer precision budget.
* **Geography Aligns Buyer & Merchant Locally:** When Alice is physically standing at Bob's shop in Miami, both their devices are in the same neighborhood. Because `/station/v1/peers` ranks solvent Stations by **low network latency (`35` pts)**, **low fees (`40` pts)**, and **uptime + headroom (`35` pts)**, local buyers and small vendors naturally converge on the top neighborhood Station — or **serious merchants run their own Station** (`~25 MB` RAM on a pruned mini-PC or `$0` Cloud VM) so their checkout QR settles straight on their own local ledger in `< 100 ms`.
* **1-Hop Direct Timechain Settlement Anywhere on Earth (`recipient_address` Withdrawals):** Whenever Alice in Miami wants to pay Bob in Tokyo (or move funds to her own offline Cold Wallet), she executes a single Layer 1 Pocket withdrawal (`POST /station/v1/pocket/withdraw/prepare` with her own BTC fee coin, or `POST /station/v1/pocket/withdraw/sponsored` paying the fee in `nahs` with `0 sats` required) specifying Bob's `bc1p...` address as `recipient_address`. Miami Station sends the `nah` output directly to Bob on the Bitcoin timechain in one transaction.

### Horizontal Scaling Through Low-Cost Independent Stations

Card networks such as Visa clear high transaction volume by routing revocable credit entries through a centralized operator, charging merchants `1.5%–3.5%` to cover fraud, chargebacks, and institutional overhead. `nah_back` scales horizontally across independent local Stations with no shared global lock-step state:

* **Modest Hardware & Capital Requirements:** Because the daemon uses ~25 MB of RAM and runs on either a pruned Bitcoin Core node (`< 15 GB` total disk) or a free-tier Cloud VM, any serious merchant or community operator can deploy a Station in ~10 minutes. Funding a Hot Vault once on Day 1 with **`75,000–100,000` plain `sats`** (`0.00075–0.001 BTC`) for transaction fees alongside **`100,000,000+ nahs`** (`100 sats` at the `1,000,000 nahs/sat` genesis reference rate) satisfies the public directory bond check and clears live local payments without periodic capital top-ups.
* **Pure 1-for-1 Solvency Math:** With channels and multi-hop HTLCs removed, total Station liability is strictly the $O(1)$ trigger-maintained sum of active user Pocket balances (`Vault nah >= sum(pockets.nah_balance)`), committed to a 256-bit Sparse Merkle-Sum Proof-of-Reserves root bound to the Station's public Bitcoin Vault key.
* **Single-Commit Disk Throughput:** Because every local retail tap executes **1.0** serialized `SQLite WAL + synchronous=FULL` disk commit (with zero multi-hop connector locking), a home Sovereign Station with an NVMe SSD typically clears **`~65 – 140 TPS`** on standard `python3` — or **`~180 – 500+ TPS`** under `pypy3` (persisting each transfer via hardware `fsync()` before returning a signed receipt). A free-tier Cloud VM network disk typically clears `~45 – 90 TPS`.

Because local retail checkouts on a Miami Station place no execution load on a Tokyo Station, aggregate throughput scales roughly in proportion to active Stations. Under modeled local Pocket throughput assumptions (`~85–100 TPS` midpoint per home NVMe Station on `python3` and `~250–350 TPS` on `pypy3`; actual throughput varies with SSD `fsync()` latency and CPU speed):

| Network Benchmark | Modeled Global Retail TPS | Home NVMe Stations (`python3`) | Accelerated NVMe Stations (`pypy3`) | Custody & Settlement Model |
|---|---|---|---|---|
| **Visa Global Daily Average** | **`~8,500 TPS`** | **`~90 – 130` Stations** | **`~25 – 45` Stations** | 1-for-1 L1 Vault PoR + direct L1 Bitcoin exits |
| **Visa Holiday Peak** | **`~30,000 TPS`** | **`~300 – 460` Stations** | **`~85 – 165` Stations** | 1-for-1 L1 Vault PoR + direct L1 Bitcoin exits |
| **VisaNet Lab Stress Peak** | **`~65,000 TPS`** | **`~650 – 1,000` Stations** | **`~180 – 360` Stations** | 1-for-1 L1 Vault PoR + direct L1 Bitcoin exits |
| **`20,000`-Station Global Mesh** | **`~1,300,000 – 4,000,000+ TPS`** | **`20,000` Stations** | **`20,000` Stations** | `~2.34%` of `nahs` & `1.5B–2B sats` total min bond |

*(Bitcoin OGs & protocol engineers: see **Section 8 — Technical FAQ (Q4–Q7)** for `SQLite WAL + synchronous=FULL` hardware `fsync()` physics, anti-equivocation Sparse Merkle-Sum proofs, the 120-point neighborhood peer rubric, and direct 1-hop remote L1 payouts.)*

### The Operator & Merchant Incentive: Fund Once on Day 1, Harvest Hands-Off

There is no company, foundation, or token inflation behind the network. Unlike payment-channel hubs that must lock up fresh inbound liquidity whenever user volume grows, a 1-for-1 Micro-Bank Station's free operator `nah` buffer (`vault_nahs - pocket_liabilities_nahs`) is **not consumed by user traffic**: user Layer 1 deposits bring their own 1-for-1 Vault `nah` (`+X` Vault `nah` and `+X` Pocket liability), standard Layer 1 withdrawals reduce both sides equally (`-X`) while adding `+330 sats` to the Vault fee reserve, and every local transfer or sponsored exit *grows* free operator `nah`. Operators fund once on Day 1, harvest passively to Cold Storage, and only touch configuration to tune Block 2 of `nah_station.env` as `nah` appreciates against `sat`:

* **Merchant-as-a-Station Zero-Intermediary Checkout:** A busy gas station, cafe chain, or marketplace running its own Station accepts customer Pocket taps locally with sub-second finality and zero card-network percentage fees, while sweeping net revenue automatically to its offline Cold Wallet.
* **`330 sats` per Bitcoin Layer 1 Withdrawal / Remote Payout:** Paid directly in `sats` whenever a user withdraws Pocket `nahs` to Cold Storage or settles a direct Layer 1 payout to a remote `bc1p` recipient (`L1_EXIT_FEE_SATS=330`).
* **Micro-Fees in `nahs` on Instant Local Taps & Opt-In `0-sat` Exits:** Collect `1 nah` per `1,000,000 nahs` on instant local transfers (`SEND_FEE_PPM=1` = `0.0001%` default). Operators who opt in to `0-sat` sponsored withdrawals (`SPONSORED_NAH_PER_KSAT`, `0` = off by default; configurable up to `10,000,000,000 nahs` per `1,000 sats`) earn additional `nahs` for covering Bitcoin miner fees on 1-tap `0-sat` withdrawals and remote L1 payouts — pausing automatically once plain `sats` reach the `50,000-sat` protected reserve (`VAULT_EMERGENCY_SATS` / `MIN_PEER_BOND_SATS`) so the Station remains `HEALTHY` and listed while standard `+330-sat` exits refill spare `sats`.
* **Carrier Piggybacking & Bond-Safe Automated Cold Sweeps:** Rather than wasting miner fees creating separate `330-sat` fee outputs on every withdrawal, the Station accretes earned `sats` onto existing Vault change coins at zero extra output byte cost until `25,000+ sats` accumulate (retaining over `99.7%` of collected `sats` at `1–5 sat/vB` sweep feerates). Whenever Bitcoin network feerates are quiet (`<= 5 sats/vByte` default), surplus `sats` above `VAULT_KEEP_SATS` (`100,000 sats` default) and surplus `nahs` above `max(VAULT_KEEP_NAHS, MIN_PEER_BOND_NAHS)` (`100B nahs` default) sweep automatically to your offline **Cold Savings Wallet (`bc1p...`)**, keeping your public directory bond intact hands-off.

---

## 2. Two-Tier Custody Model & Honest Risk Disclosure

Instead of obscuring custody trade-offs behind complex channel states, `nah_back` v8.0 separates usage into two clear user tiers plus direct merchant Station ownership (key control and failure behavior vary by tier as summarized below):

| Mode / Tier | Who Holds the Keys? | What Happens if a Station Goes Offline Permanently? | Intended Use Case |
|---|---|---|---|
| **Layer 1 Cold Self-Custody** (`https://nahkahmotors.com`) | **Your Keys on Bitcoin L1** | No Station involvement; your `sats` and `nahs` sit directly on confirmed Bitcoin Taproot UTXOs. | **Savings, treasury holdings & remote global settlements (~10–30 min L1 finality).** |
| **Local Daily Pocket** (`nah_back` v8.0) | **Station Hot Vault Key**, backed **1-for-1** on Bitcoin L1 with per-request Sparse Merkle-Sum proofs (`/station/v1/por/proof`) | **Carries hot-Station crash/key risk** (same as the operator's hot working float). Strictly bounded by `MAX_POCKET_NAHS` and audited 1-for-1 on-chain, without unilateral exit scripts. | **Instant physical & local daily spending cash** (`< 100 ms`) with `0` setup and `0 sats` required. |
| **Merchant / Operator Station** (`nah_back_pocket.py`) | **Your Own Station Key + Offline Cold Sweep Wallet** | Your `nah_station.sqlite` WAL ledger + 64-char `nah_station.key` live on your own hardware, with surplus funds swept to your offline `bc1p` Cold Wallet. | **Serious merchants & community operators** clearing local retail flow directly. |

### How Users & Peer Stations Verify Solvency Without a Central Authority

* **Verifiable 1-for-1 Backing & Strict Solvency Circuit-Breaker:** Every `/station/v1/state/<addr>` and `/station/v1/por/proof/<addr>` call returns a Schnorr-signed 256-bit Sparse Merkle-Sum inclusion (or `0`-balance non-inclusion) proof bound directly to the Station's public Bitcoin Layer 1 Vault address (`vault_bind_sig_hex`), allowing wallets and peer nodes to verify that confirmed on-chain Vault `nahs` cover total reported user Pocket balances. Outflows enforce strict full-reserve backing (`tot_l <= eff_v`) as a circuit breaker rather than socializing partial-reserve deficits across late withdrawers.
* **Direct 1-Hop Exits to Self-Custody or Remote Recipients:** As a Pocket balance grows beyond daily walking-around cash — or whenever paying someone on a different Station — users withdraw directly onto Bitcoin Layer 1 to their own offline `bc1p` Cold Wallet or straight to a remote recipient's `bc1p` address.
* **Net-Equity Bonded, Neighborhood-Ranked Peer Directory:** Public Stations maintain a confirmed on-chain **net operator bond above user liabilities** inside their Bitcoin Vault (`confirmed_bond_nahs >= por_total_liabilities_nah + MIN_PEER_BOND_NAHS` and `confirmed_bond_sats >= MIN_PEER_BOND_SATS`, defaulting to `+100,000,000 nahs` net cushion and `>= 50,000 sats`) and discover each other through 3-confirmation Bitcoin Layer 1 `NAH1` beacons and peer gossip — ranking solvent peers by **low fees, local network latency, and live uptime/headroom** (with a capped `10`-point net-bond cushion) so fast neighborhood Stations outrank distant whales.
* **Public Auditability & Pseudonymous Address Hygiene:** Just like the Bitcoin Layer 1 timechain, `GET /station/v1/por/proof/<addr>` and `GET /station/v1/state/<addr>` are intentionally public and unauthenticated so wallets, peers, and watchdogs can verify inclusion proofs anonymously (via Tor or peer witnesses) without revealing to an operator which accounts are being audited. Because `/state/<addr>` exposes pseudonymous address balances and recent transfers, users should generate fresh `bc1p` addresses across separate contexts, and high-volume merchants who prefer not to expose checkout flow on a shared third-party Station should run their own Station or rotate invoice addresses.

---

## 3. Choose Your Operator Path & Starting Vault Capital

Both paths run the exact same standard-library Python code (`--setup` auto-detects which environment it is running on, with hardware and operational characteristics summarized below):

| Path | Who It Is For | Hardware & Sync Mode | Backup & Risk Profile |
|---|---|---|---|
| **Path 1: The Sovereign Path (Recommended)** | Merchants and operators deploying neighborhood liquidity who want local PoW verification, no third-party explorer APIs, NVMe disk speed, and low-latency local directory ranking | Home mini-PC, Linux server, Umbrel, or Raspberry Pi 4/5 (NVMe SSD) running pruned **Bitcoin Core** (`prune=5000` recommended, `< 15 GB` total disk; `prune=550` `< 10 GB` minimum; or archival `txindex=1` on 1–2 TB NVMe) + local `nah_core.py` (`< 10 MB`) + Cloudflare Tunnel | Crash-safe `SQLite WAL` on your own NVMe disk + **copy 64-char `nah_station.key` offline once on Day 1**. |
| **Path 2: The Cloud VM Starter Path** *(iPhone + Google Cloud)* | Anyone wanting a `$0/month` starter Station in ~10 minutes from their phone without home hardware | **Google Cloud `e2-micro` Free Tier** (or any ~$5 Linux VPS) using `EXPLORER_API` (`api.nahkahmotors.com` + `mempool.space/api` tip-quorum & failover) + Cloudflare Tunnel | Copy `nah_station.key` once on Day 1, keep a modest hot working float on the VM, and let surplus fees auto-sweep to your offline `nahkahmotors.com` Cold Wallet. |

### Three Things to Have Ready Before Starting:
1. **A Personal Cold Savings Address (`bc1p...`):**
   * Copy a fresh **Taproot receiving address** (`bc1p...`) from your offline Cold Wallet at **[https://nahkahmotors.com](https://nahkahmotors.com)** or hardware wallet. Harvested `sats` and `nahs` above your keep thresholds sweep here automatically.
2. **Starting Vault Capital — Fund Once on Day 1, Replenish Hands-Off:**
   > **CRITICAL DAY-1 `SAT` FUNDING RULE:** Send **`75,000` to `100,000` plain `sats`** (`0.00075` – `0.001 BTC`, carrying **`0 nahs`**) **in ONE single initial transaction** to your Hot Vault Address — avoid under-funding `< 75,000 sats` or splitting Day-1 `sats` across multiple small transactions.
   > * **Why `>= 75,000` plain `sats` in one transaction matters:** Once fanned out into `4` parallel fee UTXOs (`TARGET_SAT_UTXOS=4`, `~18,750–25,000 sats` each), whenever `1` coin is in the mempool funding a maintenance or sponsored transaction, the other `3` untouched 3-conf coins still hold **`>= 56,250` confirmed `sats`** — keeping your `50,000-sat` emergency & public bond floor (`MIN_PEER_BOND_SATS`) intact, clearing the `60,000-sat` `MIN_NAH_SWEEP_GAS_SATS` threshold across the pool, staying under `VAULT_KEEP_SATS=100,000`, and locking in all `4` parallel fee UTXOs on pure Sovereign nodes (`EXPLORER_API=none`) on Day 1 so `+330-sat` withdrawal fees replenish your fee reserve organically.
   * **Public Directory Station** (`STATION_PUBLIC_URL` set):
     * **`75,000` to `100,000` plain `sats` in one single transaction** (`0 nahs`).
     * **`100,000,000` to `100,000,000,000+` `nahs`** (`100M nahs` minimum net public bond above user liabilities = `100 sats` at the `1M nahs/sat` genesis reference floor; `1B+ nahs` reaches the full `10`-point directory net-bond cushion, and funding `100B nahs` matches the default `VAULT_KEEP_NAHS = MAX_POCKET_NAHS = 100B` ceiling so single-wallet max-Pocket exits clear cleanly while profits above `VAULT_KEEP_NAHS` sweep hands-off to Cold Storage).
   * **Private / Family / Single-Counter Station** (`STATION_PUBLIC_URL` blank):
     * **`75,000` to `100,000` plain `sats` in one single transaction** (`0 nahs`) + **any amount of `nahs`**.
3. **A Domain on a Free Cloudflare Account (For Public Stations):**
   * Any domain on a free [Cloudflare](https://www.cloudflare.com) account so your Station gets an outbound `https://station.yourdomain.com` tunnel with **no open router or firewall ports**.

---

## 4. Path 1: The Sovereign Path (Recommended — Own Hardware + Pruned Bitcoin Core)

`nah_back` v8.0 runs directly on any standard **pruned** Bitcoin Core node (`prune=5000` recommended, `txindex=0`), requiring under `15 GB` of total disk space instead of `750+ GB`.

### Step 1 — Configure Pruned Bitcoin Core (`bitcoin.conf`)

Add these lines to your `bitcoin.conf` and restart `bitcoind`:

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
  * **`prune=5000` (`~5 GB` blocks, `< 15 GB` total disk — Recommended Default):** Retains ~3 weeks of raw blocks so `< 1 ms` `height_hint` `getrawtransaction(..., blockhash)` lookups resolve recent L1 `NAH1` beacons, 4-hop peer bond ancestors, and multi-day deposit inputs directly without raw block scans.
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

Clone `nah-core` and run both offline verification suites (~1.5 seconds):

~~~bash
sudo -H -u nahop git clone https://github.com/geminibrc9999/nah-core.git /opt/nah-core && cd /opt/nah-core && sudo -H -u nahop python3 nah_core.py --selftest && sudo -H -u nahop python3 nah_back_test.py
~~~

*What to look for:* `ALL NAH-CORE L1 VERIFIER CHECKS PASSED.` followed by finishing all 4 `NahBackVerificationSuite` stages with `OK`.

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
cd /opt/nah-core && sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --setup --env /opt/nah-core/nah_station.env
~~~

`--setup` automatically detects `/opt/nah-core/nah_core_pruned.sqlite` + Bitcoin Core RPC, configures **`SOVEREIGN_NODE`** mode (`EXPLORER_API=none`), and asks only two questions:
1. **Offline Cold Wallet `bc1p...` address** (from `https://nahkahmotors.com`).
2. **Optional Public `https://` URL** (e.g. `https://station.yourdomain.com`, or press **Enter** for private mode).

**One-Time Day-1 Key Backup:** Print your 64-hex-character (`32-byte`) master key once and record it offline on paper or an encrypted USB drive:

~~~bash
sudo cat /opt/nah-core/nah_station.key
~~~

Every Vault and Station signing subkey derives deterministically from those 64 hex characters (`nah/master/v8`), and `nah_station.sqlite` runs in `WAL + synchronous=FULL` mode so power outages or reboots heal in-flight transactions automatically on startup.

---

### Step 5 — Enable `nah-station` 24/7 Service, Connect Cloudflare Tunnel & Fund Vault

1. **Install and start `nah-station`:**
   ~~~bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --print-systemd | sudo tee /etc/systemd/system/nah-station.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now nah-station
   ~~~
2. **Verify local health on port `8090`:**
   ~~~bash
   curl -sS http://127.0.0.1:8090/healthz && echo ""
   ~~~
   *(On a fresh unfunded Station, `status` reports `LOW_FEE_SATS` — `"Initial Vault deposit needed"`.)*
3. **Connect Cloudflare Tunnel (Public Stations Only — No Open Router Ports):**
   In **Cloudflare Dashboard -> Zero Trust -> Networks -> Tunnels**, create or select your tunnel (`cloudflared`) and add a **Published application** route:
   * **Subdomain:** `station` · **Domain:** `yourdomain.com`
   * **Service Type:** `HTTP` *(not `HTTPS`)* · **URL:** `127.0.0.1:8090`
   * Verify in your browser or terminal: `curl -sS https://station.yourdomain.com/station/v1/info && echo ""`
4. **Fund Your Hot Vault (`>= 75,000` Plain `sats` in One Single Tx) & Let Upkeep Complete:**
   Send **`75,000` to `100,000` plain `sats` in ONE single transaction** (`0 nahs` — avoid sending `< 75,000 sats`) plus your working **`nahs`** (`100M nahs` minimum public bond; `1B–100B+ nahs` recommended for deeper working packet liquidity, in a separate `nah` transaction) from **any** wallet to the **`Hot Vault Address (bc1p...)`** printed by `--setup` (`nah` top-ups from any wallet activate at 3 confirmations).

   `StationWorker` executes one Vault maintenance transaction per 3-confirmation cycle — reporting **`WARMING_UP`** (*"no deposit needed"*) while a maintenance change output confirms, with 4-hop bond tracing keeping your public `50,000-sat` bond valid throughout:
   * **If your plain-`sat` transaction confirms first:** `StationWorker` broadcasts `SAT_FANOUT` (`4` parallel fee coins of `~18,750–25,000 sats` each), keeping `>= 56,250` confirmed `sats` untouched across `3` coins while the 4th coin funds subsequent steps once your `nah` deposit reaches 3 confirmations.
   * **Once both your plain-`sat` and `nah` deposits reach 3 confirmations:** `StationWorker` automatically self-verifies `https://station.yourdomain.com/station/v1/info` over HTTPS, broadcasts your one-time **`NAH1` L1 directory beacon** (`BEACON_ANNOUNCE`, on public Stations, with no manual command needed), splits your `nah` lump into `6` parallel packets (`SPLIT`, `TARGET_VAULT_PACKETS=6`), completes `SAT_FANOUT` (`4` parallel fee UTXOs, if both deposits confirmed in the same block), and settles into **`HEALTHY`** — clearing local payments and sweeping surplus fees hands-off from that point forward.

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
   cd /opt/nah-core && sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --setup --env /opt/nah-core/nah_station.env
   ~~~
   Paste your offline `https://nahkahmotors.com` Cold Wallet `bc1p...` address and optional `https://station.yourdomain.com` URL, then record your 64-character `/opt/nah-core/nah_station.key` offline once (`sudo cat /opt/nah-core/nah_station.key`).
4. **Start `nah-station`, Route Cloudflare Tunnel to `127.0.0.1:8090` & Fund Vault (`75,000–100,000` Plain `sats` in One Tx):**
   ~~~bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --print-systemd | sudo tee /etc/systemd/system/nah-station.service >/dev/null && sudo systemctl daemon-reload && sudo systemctl enable --now nah-station
   ~~~
   Point Cloudflare Tunnel (`HTTP` -> `127.0.0.1:8090`) at your VM, then send **`75,000` to `100,000` plain `sats` in one single transaction** (`0 nahs`) plus a modest starter float of `nahs` (`100M+ nahs` for public listing) to your Hot Vault Address.
   * **Cloud VM Operating Principle:** Keep `VAULT_KEEP_NAHS` and `VAULT_KEEP_SATS` modest on rented VM infrastructure, let surplus fees sweep automatically to your offline `https://nahkahmotors.com` Cold Wallet, and migrate to a Sovereign Node (Path 1) as your merchant or neighborhood volume grows.

---

## 6. Everyday Operator Handbook & Zero-Restart Appreciation Tuning

### 4-Action Operator CLI

~~~bash
# 1. Live non-blocking health, 1-for-1 Vault backing, sync mode & earned harvest (add --json for scripts)
sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --status

# 2. Tail live Station logs (Ctrl+C to exit)
sudo journalctl -u nah-station -f

# 3. Print systemd service unit
sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --print-systemd

# 4. Evacuate operator surplus Vault nahs & sats to Cold Wallet (protects 1-for-1 user Pocket backing; add --yes for scripts)
sudo systemctl stop nah-station && sudo -H -u nahop python3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env --withdraw-all && sudo systemctl start nah-station
~~~

### Live Hot-Reload Tuning as `nah` Appreciates Against `sat` (`1M nahs/sat` -> `3 sats/nah`)

Every **20 seconds**, `StationWorker` checks `/opt/nah-core/nah_station.env` for file edits (`mtime` / `size`). Saving any **Block 2** fee, Pocket limit, or treasury threshold applies live in memory without a process restart (if a typo is saved mid-edit, the Station logs a warning and continues running with the previous valid config). Keeping `VAULT_KEEP_NAHS >= MAX_POCKET_NAHS` ensures single-wallet max-Pocket withdrawals clear smoothly while automatic Cold sweeps retain `max(VAULT_KEEP_NAHS, MIN_PEER_BOND_NAHS)` above user liabilities.

Illustrative `nah`-denominated bounds in Block 2 of `nah_station.env` across exchange-rate eras (operators can tune these live to fit local retail ticket sizes):

| Market Era (`nah` vs. `sat`) | `MIN_TRANSFER_NAH` | `MIN_POCKET_BALANCE_NAH` / `MIN_L1_WITHDRAW_NAH` | `MAX_POCKET_NAHS` / `MAX_PAYMENT_NAHS` | `VAULT_KEEP_NAHS` | `COLD_SWEEP_MIN_NAHS` |
|---|---|---|---|---|---|
| **`~1,000,000 nahs / sat` (Default)** | `100` | `100,000` | `100,000,000,000` | `100,000,000,000` | `1,000,000,000` |
| **`~1,000 nahs / sat`** | `10` | `1,000` | `100,000,000` | `100,000,000` | `1,000,000` |
| **`~1 nah / sat`** | `1` | `100` | `500,000` | `1,000,000` | `25,000` |
| **`~3 sats / nah`** | `1` | `50` | `150,000` | `300,000` | `10,000` |

---

## 7. Complete Constants Reference: Configurable vs. Immutable

### A1. Configurable Constants — Hot-Reloaded Live Within 20s (`nah_station.env` Block 2)

*(The 2 peer-table capacity caps `MAX_TRACKED_PEERS` and `MAX_STICKY_PEERS` use built-in defaults out of the box and hot-reload live whenever added to `nah_station.env`.)*

| Constant (`nah_station.env`) | Default | Valid Bounds | Behavior |
|---|---|---|---|
| **Identity & Peer Discovery** | | | |
| `STATION_COLD_ADDRESS` | *(Set in `--setup`)* | Personal `bc1p...` | Offline Cold Wallet receiving automatic surplus sweeps & `--withdraw-all`. |
| `STATION_PUBLIC_URL` | `""` *(private)* | `https://...` (`<= 76` chars) | Public HTTPS URL; arms automatic HTTPS self-check, one-time L1 `NAH1` beacon & peer gossip. |
| `COLD_WALLET_URL` | `https://nahkahmotors.com` | URL string | Direct Bitcoin L1 Cold Wallet URL cited when transfers exceed Pocket caps. |
| `SEED_PEERS` | `https://station.nahkahmotors.com` | Comma-separated `https://` or `none` | Bootstrap peer Stations for directory gossip. |
| `PEER_GOSSIP_INTERVAL_SEC` | `120` | `15 .. 86,400` | Seconds between L1 beacon scans, paginated `/peers` crawls & peer gossip cycles. |
| `MAX_TRACKED_PEERS` | `25000` | `16 .. 100,000` | Maximum verified peer Stations stored in SQLite. |
| `MAX_STICKY_PEERS` | `32` | `1 .. 512` | Maximum sticky high-uptime peers exempt from routine LRU eviction. |
| **Fee Schedule** | | | |
| `SEND_FEE_PPM` | `1` | `0 .. 50,000` | Local Pocket payment fee in `nahs` per `1,000,000 nahs` (`1 ppm = 0.0001%`). |
| `L1_EXIT_FEE_SATS` | `330` | `0` or `330 .. 50,000` | Service fee (`sats`) harvested on Layer 1 Pocket withdrawals & remote L1 payouts. |
| `SPONSORED_NAH_PER_KSAT` | `0` *(opt-in)* | `0 .. 10,000,000,000` | Base price in `nahs` per `1,000 sats` for 1-round `0-sat` sponsored L1 withdrawals (`0` = disabled). |
| `SPONSORED_MAX_FEERATE` | `25.0` | `0.1 .. 1,000.0` sat/vB | Maximum 30-min Bitcoin feerate at which `0-sat` sponsored withdrawals remain active. |
| `MIN_RELAY_FEERATE` | `0.1` | `0.1 .. 1,000.0` sat/vB | Minimum Bitcoin relay feerate floor enforced across L1 withdrawals & treasury txs. |
| **Pocket & Micro-Transaction Bounds** | | | |
| `MIN_TRANSFER_NAH` | `100` | `1 .. 85.3T` | Minimum local Pocket-to-Pocket transfer size (`nahs`). |
| `MIN_L1_WITHDRAW_NAH` | `100000` | `1 .. 85.3T` | Minimum Bitcoin Layer 1 withdrawal or remote L1 payout size (`nahs`). |
| `MIN_POCKET_BALANCE_NAH` | `100000` | `1 .. 85.3T` | Base non-zero Pocket balance floor in `nahs` (users can sweep full balance to `0` with `<= 2 nahs` dust absorption). |
| `MAX_POCKET_NAHS` | `100000000000` | `MIN_POCKET .. 85.3T` | Maximum single Pocket balance (`100B nahs` default — enforced on local transfers & L1 deposits). |
| `MAX_PAYMENT_NAHS` | `100000000000` | `MIN_TRANSFER .. 85.3T` | Maximum single local Pocket transfer (`nahs`). |
| `MAX_ACTIVE_POCKETS` | `100000` | `1 .. 50,000,000` | Maximum simultaneous non-zero Pockets on this Station. |
| `POCKET_MICRO_TX_THRESHOLD_NAH` | `10000` | `1 .. 85.3T` | Threshold (`nahs`) below which transfers count as micro-receipts (pruned after 7 days). |
| `POCKET_MICRO_TX_LIMIT_PER_MIN` | `20` | `1 .. 10,000` | Per-wallet rate limit (tx/min) for micro-transfers below `POCKET_MICRO_TX_THRESHOLD_NAH`. |
| `WALLET_TX_LIMIT_PER_MIN` | `60` | `1 .. 10,000` | Per-wallet overall rate limit (req/min); also scales per-IP HTTP ceilings (`3x` POST / `6x` GET). |
| `MAX_TRANSFERS_RING_BUFFER` | `100000` | `1,000 .. 10,000,000` | Maximum signed payment receipts retained in SQLite. |
| `PREP_LOCK_SECONDS` | `120` | `30 .. 3,600` | Coin reservation lock lifetime (seconds) for prepared 2-round L1 withdrawals. |
| **Vault Harvest, Parallel Splits & Directory Bond** | | | |
| `VAULT_KEEP_NAHS` | `100000000000` | `0 .. 85.3T` | Free working `nahs` kept in Hot Vault above 1-for-1 Pocket backing before Cold sweeps (`>= MAX_POCKET_NAHS` recommended; public Stations retain `max(VAULT_KEEP_NAHS, MIN_PEER_BOND_NAHS)`). |
| `COLD_SWEEP_MIN_NAHS` | `1000000000` | `1 .. 85.3T` | Minimum surplus batch of `nahs` swept to Cold Storage (`1B nahs` default). |
| `VAULT_KEEP_SATS` | `100000` | `50,000 .. 2.1Q` | Working reserve ceiling (`sats`) kept in Hot Vault on `sat` Cold sweeps. |
| `COLD_SWEEP_MIN_SATS` | `25000` | `546 .. 2.1Q` | Minimum surplus batch of `sats` swept to Cold Storage (`25,000 sats` default). |
| `MIN_NAH_SWEEP_GAS_SATS` | `60000` | `50,000 .. 2.1Q` | Minimum liquid Vault `sats` required before executing a `nah`-only Cold sweep. |
| `COLD_SWEEP_MAX_FEERATE` | `5.0` | `0.1 .. 1,000.0` sat/vB | Maximum economy feerate allowed for automatic Cold Wallet profit sweeps. |
| `AUTO_SPLIT_MAX_FEERATE` | `5.0` | `0.1 .. 1,000.0` sat/vB | Maximum economy feerate for routine packet splits, fee-coin fanouts & consolidations. |
| `BOOTSTRAP_SPLIT_MAX_FEERATE` | `15.0` | `0.1 .. 1,000.0` sat/vB | Higher feerate ceiling allowed when splitting a single initial lump UTXO on Day 1. |
| `TARGET_VAULT_PACKETS` | `6` | `1 .. 28` | Target parallel 3-conf Vault `nah` packets maintained for concurrent L1 withdrawals. |
| `TARGET_SAT_UTXOS` | `4` | `1 .. 28` | Target parallel 3-conf plain-`sat` fee coins maintained in the Vault. |
| `MIN_LUMP_SPLIT_NAHS` | `100000000` | `2 .. 85.3T` | Minimum Vault packet size (`nahs`) eligible for automatic parallel splitting. |
| `MIN_PEER_BOND_NAHS` | `100000000` | `1 .. 85.3T` | Minimum 3-conf net operator Vault bond (`nahs`) required above user liabilities (`confirmed_bond_nahs >= liabilities + MIN_PEER_BOND_NAHS`). |
| `MIN_PEER_BOND_SATS` | `50000` | `50,000 .. 2.1Q` | Minimum 3-conf Vault bond (`sats`) required for public peer directory listing & self-beacon. |
| `LOW_FREE_NAHS_ALERT` | `100000000` | `0 .. 85.3T` | Free Vault `nahs` warning threshold for `LOW_FREE_NAH` status. |
| `LOW_USABLE_SATS_ALERT` | `50000` | `50,000 .. 2.1Q` | Usable `sats` reserve warning threshold for `LOW_FEE_SATS` status. |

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
| `FALLBACK_MEMPOOL_API` | `none` (Sovereign) / `https://mempool.space/api` (VM) | Secondary Esplora failover & 60s tip-stall quorum endpoint when `EXPLORER_API` is enabled. |
| `ALLOW_LOOPBACK_PEERS` | `false` | Permits `http://127.0.0.1` peer URLs strictly for local multi-Station test harnesses. |

### B. Immutable Protocol & Timechain Consensus Constants (`nah_core.py`, `nah_back_keys.py`, `nah_back_bank.py`, `nah_back_node.py`, `nah_back_station.py` & `nah_back_pocket.py`)

These consensus, relay-safety, and signature-domain constants are hardcoded in protocol verification and cannot be overridden via `nah_station.env`:

| Category | Immutable Constants & Values |
|---|---|
| **Rune & Supply Anchors** | `NAH_RUNE_NAME = "NAH•SOVEREIGN•DIAMOND"`, `RUNE_BLOCK = 946,855`, `RUNE_TX = 118`, Etched Premine `= 148,300,000,000,000 nahs` (`63,000,000,000,000 nahs` immobilized at Bitcoin Genesis `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`), `MAX_CIRCULATING_NAHS = 85,300,000,000,000`, `MAX_SATS_SUPPLY = 2,100,000,000,000,000`, `STATION_VERSION = "8.0"`, `PROTOCOL_TAG_V = "v80"`, `SQLITE_SCHEMA_VERSION = 800`. |
| **Finality, Cooldown & Retention Windows** | `MIN_L1_CONFIRMATIONS = 3` (uniform across deposits, fee coins, `NAH1` directory beacons, user-funded withdrawal change isolation via `trusted_internal = 0`, per-wallet single unconfirmed standard withdrawal cap, and `SPENT_3CONF` Vault UTXO tombstoning), `REORG_SAFETY_DEPTH = 144` blocks (`nah_core.py`), `QUORUM_MAX_TIP_DELTA_BLOCKS = 2` (exact `eff_tip` block-hash fork lock between `bitcoind` and `nah_core.py`, plus 60s `FALLBACK_QUORUM_TTL_SEC` fail-open tip-stall check pausing Explorer-mode writes if `FALLBACK_MEMPOOL_API` leads by `> 4` blocks), `MAX_SPENT_DEPOSIT_REGISTER_CONFS = 1,008` (7d spent-deposit recovery window), `CONFIRMING_DEPOSIT_TTL_SECONDS = 86,400` (24h unconfirmed deposit reservation expiry; re-registrable once confirmed), `DEPOSIT_LOCK_TTL_SECONDS = 900`, `DEPOSIT_MISSING_TTL_SECONDS = 1,800`, `WITHDRAW_MISSING_REVERT_GRACE_SEC = 60`, `EVICTION_PENALTY_SECONDS = 900`, `EXPIRED_PREP_COOLDOWN_SECONDS = 300`, `CANCEL_WITHDRAW_COOLDOWN_SECONDS = 30`, `SPONSORED_WITHDRAW_COOLDOWN_SECONDS = 15`, `POR_ROOT_MAX_CACHE_AGE_SEC = 60`, `MICRO_RECEIPT_RETENTION_SECONDS = 604,800` (7d), `TERMINAL_RETENTION_SECONDS = 2,592,000` (30d). |
| **Bitcoin Relay, Carrier & Surge Pricing Floors** | `VAULT_EMERGENCY_SATS = 50,000` (hard plain-`sat` operational floor), `INTERNAL_CARRIER_SATS = 330`, `EXTERNAL_CARRIER_SATS = 546`, `BIP125_MIN_RBF_DELTA = 150`, `MAX_OP_RETURN_RELAY_BYTES = 83`, `CARRIER_PEEL_STEADY_SATS = 25,000`, `CARRIER_PEEL_LOW_RESERVE_SATS = 5,000`, `MIN_VAULT_FEE_SATS = 22`, `MIN_WITHDRAW_FEE_SATS = 30`, `MIN_USER_SAT_UTXO = 1,000`, `MAX_SAFE_FEE_SATS = 500,000`, `USER_FEE_JITTER_RATIO = 0.85`, `SURGE_BASE_BPS = 10,000`, `SURGE_RATCHET_STEP_BPS = 1,500`, `SURGE_MAX_BPS = 100,000`, `SURGE_DECAY_HALF_LIFE_SEC = 300`. |
| **Batch, RPC, MVCC & HTTP Topology Caps** | `MVCC_MAX_SNAPSHOTS = 512`, `READONLY_POOL_MAX = 8`, `MAX_SPLIT_PACKETS = 7` (fits `<= 83`-byte `OP_RETURN`), `MAX_CONSOLIDATE_INPUTS = 12`, `MAX_TREASURY_SWEEP_INPUTS = 12`, `MAX_VAULT_INPUTS_PER_WITHDRAW = 12`, `MAX_USER_SAT_INPUTS_PER_WITHDRAW = 4`, `MAX_WITHDRAW_CHANGE_PACKETS = 2`, `MAX_VAULT_MEMPOOL_DEPTH = 4`, `MAX_RPC_RESP_BYTES = 16,777,216` (`16 MB` full 4MW block RPC cap), `MAX_BOND_UTXO_HINTS = 32`, `MAX_PEER_BOND_TX_FETCHES = 32`, `MAX_DEPOSIT_ANCESTOR_FETCHES = 64`, `MAX_PEERS_PAGE_LIMIT = 250`, `HTTP_REQUEST_DEADLINE_SEC = 15.0`, `HTTP_MAX_HEADERS = 48`, `HTTP_MAX_HEADER_LINE_BYTES = 8,192`, `HTTP_MAX_KEEPALIVE_REQS = 64`, `HTTP_KEEPALIVE_IDLE_SEC = 4.0`, non-seed sticky peer demotion at `PEER_MAX_CONSEC_FAILS * 4` (`12` fails). |
| **Burn Guard, Deposit Backing & Signature Domains** | Fail-closed `nah` Runestone burn guard requires `nah_known == True` and `nah_amount == 0` for plain-`sat` `sat_utxos` and `btc_fee_coins`; `/pocket/deposit` rejects Station-owned inputs and verifies 4-hop confirmed `nah` input backing across both single-party and multi-party deposits; hedged constant-step BIP-340 Schnorr signing (`secrets.token_bytes(32)` `aux_rand`); IPv6 NAT64/6to4/Teredo/non-global SSRF blocking; directory magic `L1_BEACON_MAGIC = b"NAH1"` on NUMS `BEACON_ADDRESS` (`nah/nums/v8`), `nah/master/v8` subkey derivation (preserving existing 64-char `nah_station.key` Vault and Station addresses), plus `nah/*/v8` Schnorr/PoR/Vault-bind/peer-announce domain tags. |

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
**No.** Whenever `STATION_PUBLIC_URL` is configured in `nah_station.env`, `StationWorker` waits until your 3-confirmation Vault `nah` + `sat` bond is active, self-probes `STATION_PUBLIC_URL/station/v1/info` over HTTPS to verify tunnel reachability and Station key match, scans 3-confirmation transactions on `BEACON_ADDRESS` on Bitcoin Layer 1 to avoid duplicate announcements, and broadcasts your one-time `NAH1` beacon automatically.

---

### Bitcoin OG & Protocol Engineering Deep-Dives

#### Q4: What are the disk `fsync()` mechanics behind single-Station TPS (`WAL + synchronous=FULL`), and how do operators maximize throughput?
Every local Pocket transfer executes **1.0** atomic SQLite `BEGIN IMMEDIATE ... COMMIT` with `PRAGMA journal_mode = WAL` and `PRAGMA synchronous = FULL`, issuing a hardware `fsync()` to disk before returning a Schnorr-signed receipt. `nah_back` retains `synchronous=FULL` rather than relaxing durability to `NORMAL` or `OFF`, so committed receipts survive abrupt power loss.

Because v8.0 moves 256-bit Sparse Merkle-Sum root Schnorr signing off the write lock (signing snapshots lazily on read and caching them for 60s across `512` MVCC snapshots), maintains total Pocket liabilities in $O(1)$ via SQLite triggers (`total_pocket_nah_balance`), caches `scantxoutset` per `(tip_height, block_hash)`, and reuses persistent HTTP/1.1 Keep-Alive sockets (`max=64`), single-Station write TPS is governed jointly by `secp256k1` Schnorr verification and physical storage `fsync()` latency (`1 / t_fsync` per serialized commit), typically falling into these hardware ranges:

* **Cloud VM Network Disk (`e2-micro` `pd-standard` / `pd-balanced`) or USB/SD Flash (`~8–20 ms` `fsync`):** `~45 – 90 TPS` physical disk commit ceiling.
* **Consumer M.2 NVMe SSD (`~1.5–4 ms` `fsync`):** `~65 – 120 TPS` instant Pocket transfers on `python3` · `~180 – 300+ TPS` on `pypy3` (`400 – 800+ req/s` concurrent read-only `/quote`, `/state` & `/info`).
* **Datacenter / Enterprise PLP NVMe (`< 0.2–0.8 ms` power-loss-protected `fsync`):** CPU-bound at `~90 – 140 TPS` on `python3` · **`~300 – 500+ TPS` on `pypy3`** via JIT-accelerated `secp256k1` math.
* **Zero-Code Operator Scaling:** Install `pypy3` (`sudo apt install -y pypy3`) and set `ExecStart=/usr/bin/pypy3 /opt/nah-core/nah_back_pocket.py --env /opt/nah-core/nah_station.env` in `nah-station.service` for ~4x faster Schnorr math; high-volume merchant Stations can raise `WALLET_TX_LIMIT_PER_MIN` / `POCKET_MICRO_TX_LIMIT_PER_MIN` up to `10,000`/min live in `nah_station.env` (scaling per-IP HTTP POST ceilings live to `30,000`/min = `500 TPS`).

#### Q5: How does the Sparse Merkle-Sum Proof-of-Reserves tree address both 0-conf inflation and split-view equivocation?
Custodial Proof-of-Reserves is credible when total liabilities are trivial to audit and both **on-chain asset inflation** and **off-chain split-view equivocation** are addressed:
1. **Pure Integer Invariant, Broadcast-Staged Change & 3-Conf Asset Accounting:** Because there are no half-settled HTLC routes or channel lease holds in the database, every leaf in `IncrementalPorMerkleTree` equals `pockets.nah_balance`, and the root sum equals `station_metrics.total_pocket_nah_balance`. Every signed `por_root` commits to `vault_address`, `por_root_hex`, `por_total_liabilities_nah`, `por_leaf_count`, and `por_root_ts`, dual-signed by `por_sig_hex` (Station signing key) and `vault_bind_sig_hex` (proving ownership of the Bitcoin L1 Vault key). User-funded 0-conf withdrawal change is marked `trusted_internal = 0` (excluded from spendable Vault packets until 3 confirmations), internal Vault change outputs remain gated behind `BROADCASTING` -> `COMPLETED` / `MEMPOOL` broadcast acceptance before concurrent chaining, and peer 4-hop bond audits (`verify_peer_vault_bond`) credit only 3-conf L1 Vault UTXOs plus Vault-owned mempool descendants capped at their distinct spent 3-conf Vault roots.
2. **Detecting Split-View Equivocation Across Wallets & Peer Gossip:** A dishonest operator attempting fractional reserve would have to *equivocate* — publishing a low-liability `por_root` on public `GET /station/v1/info` (audited every 120s by peer Stations against 3-conf L1 Vault UTXOs) while serving a separate private tree to an individual wallet on `GET /station/v1/state/<addr>` or `GET /station/v1/por/proof/<addr>`. Reference client wallets close this loop by:
   * Verifying `verify_por_merkle_sum_proof(..., require_vault_bind=True)` locally (checking non-negative branch sums up to `por_total_liabilities_nah` and both Schnorr signatures).
   * Cross-checking that their proof's `(por_seq, por_root_hex, por_total_liabilities_nah)` matches the Station's public `GET /station/v1/info` root (queried over an unauthenticated connection or peer witness) and that `confirmed_bond_nahs` reported in `/station/v1/peers` covers `por_total_liabilities_nah + min_peer_bond_nahs`. Any two distinct `por_sig_hex`-signed roots for the same `por_seq` form a self-signed proof of equivocation.

#### Q6: How does `score_station_candidate()` cluster local buyers and merchants without turning the directory into a whale hierarchy?
Public Stations lock a verifiable 3-confirmation net operator bond inside their own Bitcoin Vault (`confirmed_bond_nahs >= por_total_liabilities_nah + 100,000,000 nahs` and `confirmed_bond_sats >= 50,000 sats` default) and discover each other across up to `25,000+` peers via 3-confirmation Bitcoin Layer 1 `NAH1` beacons (`BEACON_ADDRESS`), locally bond-filtered paginated `/station/v1/peers` mesh crawling, and dual-key signed peer gossip — without a central directory server.

To prevent capital concentration while keeping Sybil spam expensive, `score_station_candidate()` separates **solvency admission** from **utility ranking** (using the 120-point protocol rubric weights below; live peer scores vary with measured latency, fee schedules, probe freshness, and free Vault headroom):
1. **On-Chain Admission Gate:** Every listed Station must pass 4-hop 3-conf Vault bond verification (`confirmed_bond_nahs >= por_total_liabilities_nah + min_peer_bond_nahs` and `confirmed_bond_sats >= min_peer_bond_sats`), Vault-bound Sparse Merkle-Sum PoR verification, timechain sync, healthy `StationWorker` heartbeats, `fail_count < 3`, `free_unallocated_nahs >= required_amount_nah`, and optional `?require_sponsored=true` filtering (`sponsored_nah_per_ksat > 0`).
2. **120-Point Neighborhood Utility Rubric:** Eligible Stations are scored across **Price (`40` pts)** (`28 / (1 + send_fee_ppm / 5)` off-chain + `12 / (1 + max(0, l1_exit_fee_sats - 330) / 670)` L1 exit fee, penalizing low off-chain fees paired with high withdrawal fees), **Proximity (`35` pts)** (`35 / (1 + latency_ms / 40)`), **Availability & Headroom (`35` pts)** (`16` pts for `0` consecutive probe failures, up to `4` pts for recent verification age, and up to `15` pts for saturating free `nah` headroom `15 * r / (r + 1)` where `r = free_nah / max(min_bond_nahs, required_amount_nah * 4)`), and **Capped Net-Bond Cushion (`10` pts)** (`min(10, 5 + 5 * log10(max(1, confirmed_bond_nahs - por_total_liabilities_nah) / min_bond_nahs))`, reaching its cap at `10x` the minimum net bond, or `1B nahs` above liabilities by default). A responsive, low-fee Station in the user's own city ranks ahead of a distant Station holding 500x more `nahs`.

#### Q7: How do direct 1-hop remote L1 payouts, 4-hop deposit backing guards, Runestone burn guards, and pruned fork-locks work?
* **1-Hop Direct Remote L1 Payouts (`recipient_address`) & Anti-Pinning Caps:** Both `POST /station/v1/pocket/withdraw/prepare` and `POST /station/v1/pocket/withdraw/sponsored` accept an optional `recipient_address` (defaulting to `user_address` and committed inside the user's Schnorr auth signature). When Alice in Miami scans a `nah:<bob_bc1p>?amount=...&station=https://tokyo.station...` QR, `/station/v1/quote` detects `is_local_station == False` and quotes a 1-hop L1 withdrawal paying `546 sats` + `amount_nah` directly to Bob's `bc1p` address on the Bitcoin timechain (returning any spare BTC fee-coin change to Alice's `user_address`, capping each wallet to 1 unconfirmed user-funded withdrawal in mempool at a time so RBF pinning cannot exhaust Vault packets, and refunding Alice's Pocket once a conflicting input spend reaches 3 confirmations).
* **Station-Input, 4-Hop Confirmed `nah` Backing & Multi-Party PSBT Deposit Guards:** `POST /station/v1/pocket/deposit` rejects transactions whose inputs spend a Station Vault key or Station signing key (blocking pruned historical withdrawal-change replays), traces depositor-signed inputs up to `4` mempool hops back to 3-confirmation `nah` backing on both single-party and multi-party PSBT deposits (blocking `0-nah` plain-BTC over-claims and fee co-signer hijacking), excludes unconfirmed deposits from `effective_new_pocket_floor_nah`, and expires unconfirmed reservations stuck longer than 24 hours (`CONFIRMING_DEPOSIT_TTL_SECONDS`).
* **Fail-Closed Runestone Burn Guard, Explorer Tip Quorum & Sovereign Fork-Hash Lock:** Neither user `btc_fee_coins` nor Vault `sat_utxos` are spendable as plain `sats` unless `nah_known == True` and `nah_amount == 0` (preventing accidental Runestone transfers or Cenotaph burns). In Cloud Explorer mode, `StationNodeClient` fails closed whenever `/outspend` is unavailable, fails over across `404` mempool misses to `FALLBACK_MEMPOOL_API` (`mempool.space/api`), and cross-checks `FALLBACK_MEMPOOL_API` tip height every 60s (pausing consensus writes if the primary explorer lags by `> 4` blocks). In Sovereign mode, `StationNodeClient` enforces an exact block-hash lock at `eff_tip` between `bitcoind` and `nah_core.py`, derives mined heights accurately from tip-anchored `gettxout` `bestblock` responses, requires positive `spending_txid` confirmation before marking missing transactions confirmed (reverting replaced transactions cleanly even after `> 48`-block offline windows on pruned nodes), and probes `vout 0..9` via `gettxout` to resolve 7-way Vault splits even on `prune=550` nodes.

---

## 9. Reference Architecture (6 Balanced Pure-Stdlib Production Modules + Test Suite)

~~~bash
git clone https://github.com/geminibrc9999/nah-core.git
cd nah-core
python3 nah_core.py --selftest
python3 nah_back_test.py
~~~

| Module | Technical Scope |
|---|---|
| **`nah_core.py` (v2.2)** | **Layer 1 Pruned Verifier (DAG Layer 0):** Anchors at block `946,855` (`tx 118`) to verify fixed `nah` supply, `0` divisibility, and `0%` inflation from on-chain data; verifies 80-byte PoW headers and `CVE-2012-2459` Merkle trees on pruned Bitcoin Core (`prune=5000` recommended, `prune=550` minimum, `txindex=0`) in `< 10 MB` SQLite (`nah_utxos`, `indexed_blocks`, `nah_meta`). |
| **`nah_back_keys.py` (v8.0)** | **Keys, Signatures, Codecs, SQLite Primitives & Config (DAG Layer 1 — `0` internal imports):** Constant-step 64-window `secp256k1`, Bech32m `bc1p` & NUMS `BEACON_ADDRESS` (`nah/nums/v8`), hedged BIP-340 Schnorr (`secrets.token_bytes(32)` `aux_rand`), zero-wipe `0600` `nah/master/v8` master key derivation, SegWit `v2` wire codec & `TapSighashMidstate`, 83-byte `ord` Runestone & `NAH1` beacon codecs/conservation gates, signed auth/receipt/PoR/Vault-bind envelopes, IPv6 NAT64/6to4/Teredo SSRF & trusted-proxy IP validators (`resolve_client_ip`), IPv6 `/64` `BoundedLRUBuckets`, shared exclusive-lockfile & read-only SQLite WAL snapshot helpers (`open_readonly_sqlite_conn`, `sql_int_ro`, passive offline WAL recovery), and declarative 2-block `StationConfig` + `.env` & `systemd` renderers. |
| **`nah_back_bank.py` (v8.0)** | **Banking/Peer Policy Rules, Vault PoR Tree & L1 Planners (DAG Layer 2):** Pure-function Pocket fee/floor/spendable-bound transitions, Vault `sat`-reserve floor & carrier-peel math, surge-priced exit quotes, `nah:` QR URI decoder, dual-key peer-announce & `/info` validators, and net-equity 120-point `score_station_candidate()` rubric (`?require_sponsored=true`); thread-safe 256-bit `512`-snapshot MVCC Sparse Merkle-Sum 1-for-1 backing tree (`IncrementalPorMerkleTree` + `verify_por_merkle_sum_proof`) with blinded leaves, lazy 60s-cached root signing (off the SQLite write lock) & Vault-bind signatures; Vault packet selector; carrier-accreting 2-round standard & single-pass exact-fee bond-safe 1-round `0-sat` sponsored L1 Pocket withdrawal builders (supporting optional `recipient_address`); and bond-preserving self-funding 7-way packet splits, fee-coin fanouts, `>= 50%` yield-gated consolidations, L1 `NAH1` beacons, hands-off Cold sweeps (`max(VAULT_KEEP_NAHS, MIN_PEER_BOND_NAHS)`) & multi-batch Cold evacuation planners. |
| **`nah_back_node.py` (v8.0)** | **Timechain & Peer Transport (`StationNodeClient` — DAG Layer 3):** Auto-detected Sovereign pruned Bitcoin Core JSON-RPC client (`16 MB` 4MW-block response buffer, `< 1 ms` `height_hint` `getrawtransaction(..., blockhash)` fast-path, tip-accurate `bestblock` `vout 0..9` `gettxout` height probes covering 7-way splits, `.cookie` + user/pass, `Decimal` `sat` conversion math, compact recent-block tx/outspend index, height-sorted `(tip, block_hash)`-cached non-blocking `scantxoutset`, pre-`946,855` BTC fee-coin support) + fork-hash-locked read-only `nah_core.py` v2.2 SQLite adapter; unified DNS-pinned SSRF-safe Cloud Explorer & Peer HTTP transport with fail-closed `/outspend` verification, `404` `FALLBACK_MEMPOOL_API` failover & 60s fail-open tip-stall quorum; strict `sp_tx == want_tx` `SPENT_3CONF` classification; single-RPC `known_unspent_confirmed` Runestone burn-guarded coin scanner; shared 4-hop DAG-memoized confirmed `nah` deposit & peer Vault bond tracer; `<= 1,008`-block spent-deposit verifier & 3-conf L1 `NAH1` beacon scanner. |
| **`nah_back_station.py` (v8.0)** | **`StationDB` WAL/RO Persistence & Autonomous `StationWorker` (DAG Layer 4):** Exclusive-locked `WAL + synchronous=FULL` `StationDB` (`schema 800`, 12 tables) with pooled concurrent read-only snapshots, SQLite trigger-driven $O(1)$ `total_pocket_nah_balance` & `por_dirty_addrs` MVCC staging, broadcast-staged `EFFECTIVE_VAULT_V_SQL` (`BROADCASTING` -> `COMPLETED` / `MEMPOOL`), single-query per-wallet inflight/unconfirmed standard withdrawal guard, confirmed-only dynamic new-Pocket floor accounting, overlap-aware deposit locks, eviction rollbacks, single-query non-seed sticky zombie peer eviction, and 30-day L1 reconciliation & dashboard queries; plus `StationWorker` (20s zero-restart `nah_station.env` hot-reloader, 3-conf deposit/withdrawal/treasury healer, 24h stuck-deposit expiry & pruned eviction rollback, 60s L1 Vault reconciliation, HTTPS-self-verified automatic L1 `NAH1` beacon, broadcast-staged treasury upkeep, `--withdraw-all` Cold evacuation & 120s L1 beacon + locally bond-filtered paginated `/peers` mesh crawler). |
| **`nah_back_pocket.py` (v8.0)** | **Pocket & Peer API Service, Operator CLI & HTTP/1.1 Server (DAG Layer 5):** `StationPocketMixin` (`/state`, `/coins`, `/por/proof`, `/receipt`, single-snapshot zero-probe `/quote`, 0s/3-conf Bitcoin Vault deposits, instant 1-tap `pocket/send`, and 2-round user-fee-coin + 1-round `0-sat` sponsored L1 withdrawals to self or direct to any remote `bc1p` `recipient_address`); `StationPeersMixin` (`/peers`, `/peers/announce`); `StationBank` coordinator (`/info`, `/healthz`); 4-action Operator CLI (`--setup`, `--status [--json]`, `--print-systemd`, `--withdraw-all [--yes]`) & header/deadline/per-IP-capped Keep-Alive `StationHTTPServer`. |
| **`nah_back_test.py` (v8.0)** | **4-Stage Offline Verification Suite (DAG Layer 6):** Stage 1 (`nah/*/v8` constant-step `secp256k1` & hedged BIP-340 Schnorr, IPv6 tunnel SSRF guards, `0600` zero-wipe keys, 7-way `85.3T` L1/L2 `ord` Runestone parity, clean `nah:` QR URIs & net-equity 120-pt neighborhood peer scoring); Stage 2 (`512`-snapshot MVCC Sparse Merkle-Sum PoR proofs/forgery rejection, broadcast-staged WAL `StationDB`, non-seed sticky peer eviction & bond-preserving split/fanout/consolidate/Cold-sweep/evacuation cascade); Stage 3 (Sovereign pruned RPC + tip-anchored `bestblock` `gettxout` height verification + micro-reorg fork-hash lock, pre-`946,855` fee coins, Cloud Explorer `/outspend` + `FALLBACK_MEMPOOL_API` failover/tip-quorum & 4-hop peer Vault bond auditing); and Stage 4 (Pockets, 2-hop `0-nah` deposit spoofing & multi-party PSBT anti-hijacking, per-wallet unconfirmed standard exit cap, full-sweep dust absorption, direct remote-recipient standard & `0-sat` sponsored L1 payouts, pruned >48-block conflict reverts, 3-conf L1 beacon + utility mesh ranking, `.env` hot-reload, setup wizard & header-capped Keep-Alive HTTP/1.1). |

---

## 10. Zero-Admin Public HTTP/1.1 API (`/station/v1` — 12 Endpoint Groups)

Wallets and peer Stations interact exclusively through unprivileged JSON endpoints (`0` admin endpoints over HTTP; bounded HTTP/1.1 Keep-Alive, `15s` per-request deadlines, `48`-header / `8 KB`-line caps, strict body byte caps, dynamic IPv6 `/64` rate buckets, CORS `OPTIONS` preflight, and `431` / `414` / `413` / `429` / `404` / `400` JSON errors):

| Method & Path | Purpose |
|---|---|
| `GET /healthz` · `GET /station/v1/healthz` | Live 1-for-1 solvency, timechain sync, and background worker health check (`200` / `503`). |
| `GET /station/v1/info` · `GET /info` · `GET /` | Public Station pubkey, Vault address, signed Sparse Merkle-Sum root, `vault_bind_sig_hex`, fee schedule, `announced_beacon_url`, treasury policy & sync mode. |
| `GET /station/v1/quote` · `POST /station/v1/quote` | Read-only single-snapshot zero-probe fee quote, `nah:` QR URI decoder, and automatic local-Pocket vs. direct-L1 remote settlement rail selector. |
| `GET /station/v1/state/<bc1p_addr>` | Atomic wallet snapshot + Vault-bound 1-for-1 Sparse Merkle-Sum balance proof, spendable Pocket bounds, pending deposits/withdrawals & recent transfers. |
| `GET /station/v1/coins/<bc1p_addr>` | Verified 3-conf `nah_coins`, Runestone-burn-guarded `btc_fee_coins`, and 0-to-2-conf `confirming_coins` (supports `?sat_hints=txid:vout,...`). |
| `GET /station/v1/por/proof/<bc1p_addr>` | Standalone Vault-bound 256-bit Sparse Merkle-Sum inclusion/non-inclusion proof & Pocket liability breakdown. |
| `GET /station/v1/receipt/<transfer_id>` | Station-signed BIP-340 Schnorr payment, deposit, or L1 withdrawal/payout receipt (`404` if unknown). |
| `GET /station/v1/peers` · `POST /station/v1/peers/announce` | Neighborhood-ranked (`40` price / `35` proximity / `35` availability / `10` capped net bond) 3-conf Vault-bonded peer directory (`?amount_nah=&require_sponsored=true`) and dual-key signed peer announcements. |
| `POST /station/v1/pocket/deposit` | Station-input, 4-hop confirmed `nah`-input & multi-party PSBT-guarded 0s/3-conf Bitcoin Layer 1 Vault deposit registration. |
| `POST /station/v1/pocket/send` | Instant (`< 100 ms`) 1-tap flat-fee local Pocket-to-Pocket transfer. |
| `POST /station/v1/pocket/withdraw/prepare` · `POST /station/v1/pocket/withdraw/confirm` · `POST /station/v1/pocket/withdraw/cancel` | Carrier-accreting 2-round user-fee-coin Bitcoin Layer 1 withdrawal (to self or direct to any remote `bc1p` `recipient_address`). |
| `POST /station/v1/pocket/withdraw/sponsored` | Opt-in 1-round `0-sat` sponsored Bitcoin Layer 1 withdrawal or direct remote `recipient_address` payout (network & service fees paid in `nahs`). |

---

## 11. Genesis Reference & Links

* **Reserve & Cash Pair:** `sat` / `sats` (Bitcoin Layer 1 Proof-of-Work savings reserve & global settlement unit) · `nah` / `nahs` (`NAH•SOVEREIGN•DIAMOND` fixed-supply whole-number peer-to-peer electronic cash, anchored at Bitcoin Block `946,855`, Transaction `118` · Divisibility: `0` · Inflation: `0%`).
* **On-Chain Supply Accounting:** Verified directly from Bitcoin block `946,855` (`tx 118`) via `nah_core.py` — `148,300,000,000,000 nahs` etched at genesis -> `63,000,000,000,000 nahs` immobilized at the Bitcoin Genesis address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` -> `85,300,000,000,000 nahs` circulating (`~63T nahs` cold reserve + `~22.3T nahs` distribution pool & market float).
* **Combined Timechain Unit Envelope:** `~2,000,000,000,000,000` reachable `sats` (accounting for `~1M+` estimated unrecoverable early BTC) + `85,300,000,000,000` circulating `nahs` = `~2,085,300,000,000,000` (`2.0853 quadrillion`) combined integer units — remaining `14.7 trillion` units within Bitcoin's original `2,100,000,000,000,000` (`2.1 quadrillion`) atomic unit ceiling.
* **Genesis Reference Floor (`sat` vs. `nah`):** `0.000001 sat/nah` (`1,000,000 nahs = 1 sat` · `100,000,000 nahs` minimum net public Station bond = `100 sats` · `100,000,000,000 nahs` standard operator lot = `100,000 sats`).
* **Live Genesis Station #1:** `https://station.nahkahmotors.com/station/v1/info`
* **Technical Specification & Cold Self-Custody Portal:** [Whitepaper & Economic Bounds (Stacker News Archive)](https://stacker.news/items/1622422) · [https://nahkahmotors.com](https://nahkahmotors.com)

## License

Released under the MIT License.
