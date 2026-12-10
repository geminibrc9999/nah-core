# nah-core

[![nah-core CI](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml/badge.svg)](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml)

Zero-dependency Bitcoin Layer 1 verifier (`nah_core.py` v2.2) and self-custody Micro-Bank Station (`nah_back` v8.0) for **NAH•SOVEREIGN•DIAMOND (`Rune 946855:118`)**.

Runs on Python 3.8+ using **only Python's built-in standard library** — zero external `pip` packages, zero external database servers, ~25 MB of memory, and zero third-party code to trust.

---

## 1. The Problem With Retail Payments on Bitcoin — And Why Stations Exist

Bitcoin solved the hardest problem in monetary engineering: a fixed 21,000,000 supply cap enforced by Proof-of-Work without a trusted central party. Because every `sat` and every byte of Layer 1 block space is scarce, however, settling millions of small everyday purchases — coffee, fuel, groceries, local commerce — directly on the main blockchain one transaction at a time is uneconomical.

Existing Layer 2 designs such as the Lightning Network moved transfers off-chain, but ran into a structural onboarding wall:
1. **The Inbound Liquidity & Fee Catch-22:** Before a new user can receive a single self-custodial payment on Lightning, they must already hold Layer 1 `sats`, pay on-chain miner fees to open a channel, and arrange locked inbound capacity. Whenever Layer 1 fees spike, everyday users are priced out of self-custody — pushing most people right back into opaque custodial apps that quietly recreate fractional-reserve banking.
2. **Unit Friction & Runestone Blindness:** Pricing everyday retail goods in shifting fractions of `BTC` works against human intuition, and standard `BTC`-only channels cannot enforce on-chain `ord` Runestone conservation (`Cenotaph` burn rules).

What is needed is a clean monetary division of labor on Bitcoin, paired with a direct market incentive so ordinary individuals — rather than centralized companies — run the clearing nodes:

* **Bitcoin (`BTC` / `sat`) serves as the Proof-of-Work reserve and final settlement layer.** Every account opening, Layer 1 exit, liquidity split, and operator payout settles on Bitcoin in `sats`.
* **NAH•SOVEREIGN•DIAMOND (`nah`, `Rune 946855:118`) serves as fixed-supply integer working cash** (`85,300,000,000,000` circulating whole-unit `nahs`, `0` decimals, `0%` inflation) sized for everyday retail pricing and cleared instantly through independent **Micro-Bank Stations**.

### The Operator Incentive (Paid in `sats` and `nahs`)
There is no foundation, central coordinator, or token inflation subsidizing this network. Just as Bitcoin miners are compensated in `sats` for securing Layer 1 blocks, **Station Operators earn a continuous stream of `sats` and `nahs`** for clearing instant **nah Pay** transfers and supplying 1-for-1 Vault liquidity — while keeping full self-custody of their capital:

* **`330 sats` per 2-of-2 Account Open (`DUAL_OPEN`):** Paid directly in Bitcoin `sats` each time a merchant or user opens a joint 2-of-2 account with your Station's receiving room.
* **`330 sats` per Bitcoin Withdrawal or Mutual Close:** Paid directly in Bitcoin `sats` each time a user withdraws Pocket funds or closes a 2-of-2 account onto Bitcoin Layer 1.
* **Continuous `nahs` on Instant Transfers & Zero-BTC Exits:** Collect `1 nah` per `1,000,000 nahs` on instant payments (`0.0001%` default), plus `5,000+ nahs` per `1,000 sats` whenever a user with `0 sats` withdraws to Bitcoin in one tap using your `sat` reserve.
* **`99.77%+` Net `sat` Retention -> Swept Hands-Off to Cold Storage:** Rather than burning miner fees creating tiny `330-sat` outputs, your Station **piggybacks** earned `sats` onto its existing Vault change coins at `0` extra byte cost until `25,000+ sats` accumulate. When Bitcoin network fees are quiet (`<= 5 sat/vB` default), 100% of surplus `sats` and `nahs` sweep automatically to your offline **Cold Savings Wallet (`bc1p...`)**.

You do not need data-center hardware or systems-engineering training to participate. A complete 24/7 Station can be set up in ~10 minutes from the **Google Cloud app on an iPhone** (with your encrypted backup saved in **iPhone Files**) or on a sovereign home Bitcoin node.

---

## 2. How a Micro-Bank Station Works (In Plain English)

*(Note for engineers & auditors: Full protocol details — `BIP-340`, `BIP-327 MuSig2`, `BIP-431 v3 TRUC + P2A`, `Sparse Merkle-Sum` trees, and `ord` Runestone `946855:118` consensus — are in **Sections 8–11** at the bottom.)*

### A. Daily Pockets (0-Setup Onboarding, Backed 1-for-1)
New users do not need `sats` or channels to get started. They receive and spend `nahs` instantly in a **Pocket** tied to their personal Taproot (`bc1p...`) wallet key:
* **1-Tap Transfers & Zero-BTC Withdrawals:** Users send instant payments for fractions of a `nah` in fees, and can withdraw straight onto the Bitcoin blockchain even if their wallet holds `0 sats` (paying the miner fee in `nahs`).
* **Verifiable 1-for-1 Full Reserve (Never Fractional):** Every single `nah` across all user Pockets is backed 1-for-1 by confirmed `nahs` sitting on Bitcoin inside your Station's **Vault Address**. Every balance check returns a signed math proof allowing any wallet to verify independently that its balance is counted inside the Station's total obligations and that the on-chain Bitcoin Vault holds `>= 100%` of that sum.

### B. 2-of-2 Joint Self-Custody Accounts (For Shops & Larger Balances)
As merchants and active users accumulate larger balances, they step up from a daily Pocket into a **2-of-2 Self-Custody Account**:
* **Joint On-Chain Ownership:** Funds sit directly on Bitcoin in a 2-of-2 `bc1p` lockbox requiring **both** the user's signature and your Station's signature. Your Station cannot move or freeze user funds unilaterally.
* **Upfront Receiving Room:** Your Station can contribute working `nahs` alongside the user's deposit in the opening Bitcoin transaction so a storefront can accept incoming customer payments immediately on Day 1.
* **Guaranteed Bitcoin Exit & 24/7 Cheat Defense:** Before funding touches Bitcoin, both sides sign emergency exit transactions. If a Station ever disappears, the user broadcasts their exit transaction and claims their `nahs` and `sats` directly on Bitcoin after a `1,008`-block (~1-week) safety delay. If anyone ever broadcasts an older, cancelled balance, your Station's 24/7 Safety Guard detects it in the mempool and claims it in `0` seconds.

### C. Open Cross-Station Mesh
Public Stations hold a verifiable 3-confirmation bond inside their own Bitcoin Vault (`>= 100,000,000 nahs` and `>= 50,000 sats` default) and discover one another automatically. Customers on one Station can pay merchants on any other Station atomically through bonded connectors — with no central hub in between.

---

## 3. Choose Your Path: The Easiest Path vs. The Sovereign Path

Both paths run the exact same code and earn the exact same `sats` and `nahs`. Choose whichever fits your setup:

| Path | Who It Is For | What You Use | Monthly Server Cost |
|---|---|---|---|
| **Path 1: The Easiest Path** *(iPhone + Google Cloud App)* | Anyone who wants a 24/7 Station earning `sats` and `nahs` in ~10 minutes from their phone with zero home hardware | **Google Cloud app on iPhone** (or any web browser) + **Cloudflare Tunnel** (`0` open firewall ports) + `station.nahbkp` saved in **iPhone Files** | **`$0/month`** on Google Cloud `e2-micro` Free Tier (or ~$5/month on any Linux VPS) |
| **Path 2: The Sovereign Path** *(Home Bitcoin Node)* | Bitcoiners who want 100% local hardware and local block verification with zero external web explorers | Home mini-PC, Raspberry Pi 4/5, or Linux box running pruned **Bitcoin Core** (`prune=550`, `< 10 GB` disk) + local `nah_core.py` + Cloudflare Tunnel | **`$0/month`** (runs on home internet with zero router ports opened) |

### Three Things to Have Ready Before Starting:
1. **A Personal Cold Savings Address (`bc1p...`):**
   * Copy a fresh **Taproot receiving address** — it **must start with `bc1p...`** (not `bc1q`, `1`, or `3`) — from your offline hardware wallet or personal self-custody wallet. All surplus `sats` and `nahs` your Station harvests sweep here automatically.
2. **Starting Vault Capital (Held in Your Own Station's Self-Custody Vault):**
   * **For a Public Directory Station** (discoverable by **nah Pay** wallets):
     * **At least `100,000,000 nahs`** (`10,000,000,000+ nahs` recommended to lease merchant receiving room and earn zero-BTC withdrawal fees).
     * **`100,000` to `250,000` plain `sats`** (`0.001` – `0.0025 BTC`) sent as regular Bitcoin (`0 nahs`). Your Station permanently reserves `50,000 sats` as an emergency defense floor and uses the `sats` above `50,000` for packet splits, zero-BTC user withdrawals, and Cold sweeps.
   * **For a Private / Family / Single-Shop Station:** Any amount of `nahs` + `75,000` to `100,000` plain `sats`.
3. **A Domain Name on a Free Cloudflare Account (For Public Stations):**
   * Any ~$10/year domain (e.g. `yourdomain.com`) on a free [Cloudflare](https://www.cloudflare.com) account so your Station gets a clean `[https://station.yourdomain.com](https://station.yourdomain.com)` URL.

---

## 4. Path 1: The Easiest Path (Google Cloud App on iPhone + Cloudflare)

Take each step slowly. Every command below works right from an **iPhone** (using the **Google Cloud** app + Safari) or from any desktop browser.

### Step 1 — Open Your Google Cloud VM Terminal on iPhone

1. If you need a fresh server, create a **Compute Engine VM** in Google Cloud (`e2-micro` Free Tier, **Debian 12** or **Ubuntu 24.04 LTS**, `10 GB` standard disk — leave HTTP/HTTPS firewall boxes **unchecked**, since Cloudflare Tunnel needs zero open ports).
2. Open the **Google Cloud app** on your iPhone, tap **Compute Engine**, select your VM, and tap **Connect via SSH**. *(If you already host another website or API on this VM, you can safely run your Station on the exact same VM.)*

---

### Step 2 — Create an Isolated `nahop` Folder

Copy these 3 lines, paste them into your SSH terminal, and tap **Return**:

```bash
sudo apt update && sudo apt install -y python3 git curl
id -u nahop >/dev/null 2>&1 || sudo adduser --system --group --home /opt/nah-core nahop
sudo mkdir -p /opt/nah-core && sudo chown -R nahop:nahop /opt/nah-core
```

*What this does:* Ensures Python 3 and Git are present, and creates a restricted `/opt/nah-core` service account so your Station runs isolated from the rest of Linux.

---

### Step 3 — Download `nah-core` & Verify the Math Locally (5 Seconds)

Paste these 4 lines and tap **Return**:

```bash
sudo -u nahop git clone https://github.com/geminibrc9999/nah-core.git /opt/nah-core
cd /opt/nah-core
sudo -u nahop python3 nah_core.py --selftest
sudo -u nahop python3 nah_back_test.py
```

*What to look for:* In ~3 seconds, the first test finishes with `ALL ... PASSED` and the second finishes with `Ran 6 tests ... OK`. You have now verified every signature, Runestone, and 1-for-1 Vault rule directly on your machine.

---

### Step 4 — Run the 3-Question Setup Wizard

```bash
cd /opt/nah-core
sudo -u nahop python3 nah_back_station.py --setup
```

Answer the **3 prompts** one by one:

1. **`1. Cold Savings Wallet bc1p address`:** Paste your personal offline `bc1p...` Cold Savings Wallet address and tap **Return**.
2. **`2. Public HTTPS URL`:** Enter your Station's `https://` address (for example `[https://station.yourdomain.com](https://station.yourdomain.com)`) and tap **Return**. *(Or type `none` for private testing.)*
   * When asked **`HTTPS connection mode (cloudflare / caddy / direct) [cloudflare]:`**, simply tap **Return** to keep **`cloudflare`**.
3. **`3. Bitcoin Timechain & Nah Explorer URL`:** Simply tap **Return** to keep the default (`[https://api.nahkahmotors.com](https://api.nahkahmotors.com)`, with automatic `[https://mempool.space](https://mempool.space)` failover).

**Write down your Vault Address:** Copy the **`Vault Address (bc1p...)`** printed in the `Setup Complete` summary — that is your Station's on-chain Bitcoin Vault where you will send starting `sats` and `nahs` in Step 8.

---

### Step 5 — Save Your Encrypted Backup Onto Your iPhone (Before Funding!)

Before sending a single `sat` or `nah` to your Vault, create your passphrase-encrypted `station.nahbkp` file using a **12+ character passphrase** that you write down on paper offline.

1. **Create the encrypted backup on the VM:**
   Paste this command and enter your 12+ character passphrase twice:
   ```bash
   sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --backup /opt/nah-core/station.nahbkp
   ```
2. **Stage a temporary copy in your home folder for download:**
   ```bash
   sudo cp /opt/nah-core/station.nahbkp ~/station.nahbkp
   sudo chown "$USER:$USER" ~/station.nahbkp && chmod 600 ~/station.nahbkp
   ```
3. **Download `station.nahbkp` into your iPhone Files app:**
   * Open **Safari** on your iPhone, visit **`console.cloud.google.com`**, go to **Compute Engine -> VM instances**, and tap **SSH** next to your VM to open the browser SSH window.
   * Tap the **Download File** icon at the top-right, type **`station.nahbkp`**, and tap **Download**.
   * Tap **Download** on the iPhone Safari prompt — `station.nahbkp` is now saved inside your **iPhone Files** app (`Downloads` folder; copy it to **On My iPhone** and a second offline spot for redundancy).
   * Once confirmed in your iPhone **Files** app, remove the temporary home copy:
     ```bash
     rm ~/station.nahbkp
     ```

### Be Real About Backups: Why You Need `.nahbkp` & How Often to Back Up

Understanding *what* is inside `station.nahbkp` will save you from the two mistakes that hurt self-custody operators:

1. **What your Day-1 backup protects forever vs. what changes every day:**
   * `station.nahbkp` seals **two things** together: your **32-byte Master Key** (`nah_station.key`, which never changes) and a snapshot of your **Station Ledger** (`nah_station.sqlite`, which updates as users transact).
   * Your **Day-1 backup alone** permanently protects your on-chain Bitcoin Vault key — even months later, `--restore` can scan the Bitcoin blockchain and recover your on-chain Vault `sats` and `nahs`.
   * **However, Bitcoin Layer 1 only sees your total Vault coin balances — not which user Pocket owns how many `nahs` off-chain, and not the latest balance-cancellation secrets from 2-of-2 accounts!** If your server dies and your newest `.nahbkp` is 3 weeks old, your Station will not remember the last 3 weeks of off-chain Pocket transfers, and it will miss recent 2-of-2 cancellation secrets needed to penalize a dishonest counterparty.
2. **How often you should save a fresh `.nahbkp` to your iPhone / computer (takes 10 seconds with zero downtime):**
   * **Day 1 (Mandatory):** Right after `--setup`, **before** sending any `sats` or `nahs` to your Vault.
   * **Quiet or Newly Launched Station:** **Once a week**, plus anytime a new merchant opens a large 2-of-2 account.
   * **Active Public Station (Daily users & 2-of-2 traffic):** **Once a day** (or after heavy volume days). `--backup` uses SQLite's online snapshot engine, so you can run it anytime **while your Station is live** without interrupting a single payment.
3. **Why Google Cloud Snapshots (or VPS disk backups) are NOT a substitute:**
   * **Same-account lockout:** If Google ever suspends your cloud billing or account, you lose your VM *and* every Google Snapshot simultaneously. A ~50 KB `.nahbkp` file on your iPhone cannot be taken away from you.
   * **The 2-of-2 "Amnesia" Penalty Trap:** **Never roll a live, funded Station VM back to an older Google Cloud disk snapshot.** Rolling a raw disk back makes your Station wake up thinking an old, cancelled 2-of-2 balance is still current — if it broadcasts that old balance onto Bitcoin, your counterparty's wallet can legally confiscate 100% of your Station's `nahs` in that account! Restoring properly with `--restore station.nahbkp` (Section 6) automatically engages anti-amnesia safety locks (`STALE_BACKUP_HOLD` and `+1,024` Pocket counter jumps) so old states are **never** broadcast.

---

### Step 6 — Start Your Station 24/7 in the Background (`systemd`)

Paste this entire block so Linux runs your Station 24/7 — even when you close the Google Cloud app or reboot the VM:

```bash
sudo tee /etc/systemd/system/nah-station.service >/dev/null <<'EOF'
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
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now nah-station
```

Wait 3 seconds, then confirm it is awake internally:

```bash
curl -s http://127.0.0.1:8787/healthz
```

*What you will see:* `{"ok":true,"status":"LOW_FEE_SATS"...}` — your Station is live and waiting for its initial Vault deposit.

---

### Step 7 — Connect Your Public `https://` URL With Cloudflare Tunnel

In iPhone Safari, open your **Cloudflare Dashboard -> Zero Trust -> Networks -> Tunnels**:

* **If this VM already runs a Cloudflare Tunnel** (e.g. hosting another subdomain on the same VM):
  1. Tap your existing tunnel -> **Configure -> Public Hostname -> Add a public hostname**.
  2. Set Subdomain **`station`** (matching Step 4), pick your **Domain**, set Type **`HTTP`**, and enter URL **`127.0.0.1:8787`**.
  3. Tap **Save hostname** — your public `https://` Station URL goes live in ~15 seconds.
* **If this VM does not have a Cloudflare Tunnel yet:**
  1. Tap **Create a tunnel -> Cloudflared**, name it `nah-station`, and choose **Debian -> 64-bit**.
  2. Copy the two install commands shown by Cloudflare (`curl -L --output cloudflared.deb ...` and `sudo cloudflared service install ...`) and run them in your Google Cloud SSH terminal.
  3. On Cloudflare's **Public Hostnames** screen, set Subdomain `station`, pick your Domain, choose **`HTTP`**, enter **`127.0.0.1:8787`**, and tap **Save tunnel**.

Verify your live `https://` endpoint:

```bash
curl -s https://station.yourdomain.com/healthz
```

---

### Step 8 — Fund Your Vault & Begin Harvesting `sats` + `nahs`

Send two standard Bitcoin transactions from your wallet to the **`Vault Address (bc1p...)`** you copied in Step 4:

1. **Plain `sat` Fee Reserve (`0 nahs`):** Send **`100,000` to `250,000 sats`** to your `Vault Address`.
   * *After 3 Bitcoin confirmations (~30 minutes):* Your Station locks `50,000 sats` as your permanent emergency reserve floor and fans out the extra `sats` for splits, zero-BTC withdrawals, and Cold sweeps.
2. **Working `nah` Liquidity:** Send your **`nahs`** (`>= 100,000,000 nahs` for the public directory, or `10,000,000,000+ nahs` for merchant receiving room) to that **exact same `Vault Address`**.
   * *After 3 Bitcoin confirmations:* Your Station splits large `nah` coins into up to `7` parallel Vault packets (`6` default) so multiple users can transact in the same Bitcoin block without queuing.

> **One Simple Rule When Topping Up More `nahs` Later:**
> * **On Day 1** (before any users have opened Pockets or 2-of-2 accounts), you can fund your Vault from **any** wallet in one or multiple transactions — 100% activates immediately at 3 confirmations.
> * **Once users are active**, send any future Vault top-up (`<= 100,000,000,000 nahs`) **from your `Cold Savings Wallet` address** (Step 4). Unattributed `<= 100B nah` transfers from unknown addresses are intentionally held aside for **7 days** to protect any offline customer whose phone lost connection mid-deposit. Transfers from your Cold Savings Wallet activate immediately with zero wait.

Check your live Vault backing and earned `sats` + `nahs` anytime from your Google Cloud iPhone app:

```bash
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --status
```

Once `--status` reports **`READY & HEALTHY`**, your Station is fully operational.

*(Optional — Publish Once to the On-Chain Bitcoin Station Directory: Once `[https://station.yourdomain.com/station/v1/info](https://station.yourdomain.com/station/v1/info)` is reachable and your Vault holds `>= 100,000,000 nahs` and `>= 51,000` confirmed `sats`, edit `/opt/nah-core/nah_station.env` to set `AUTO_ANNOUNCE_BEACON=true` and run `sudo systemctl restart nah-station`. Your Station broadcasts one lifetime `OP_RETURN` beacon on Bitcoin so **nah Pay** wallets discover it automatically.)*

---

## 5. Path 2: The Sovereign Path (Home Hardware + Pruned Bitcoin Core)

Choose Path 2 to run on your own home mini-PC, Raspberry Pi 4/5, or Linux box with **100% local Proof-of-Work and Runestone verification and zero external web explorers**. `nah_back` v8.0 operates directly on a **pruned** Bitcoin Core node (`prune=550`), requiring `< 10 GB` of disk space instead of `700+ GB` and **no `txindex`**.

1. **Enable local RPC on pruned Bitcoin Core (`bitcoin.conf`):**
   Add these lines to `bitcoin.conf` (Bitcoin Core v28+ recommended) and restart `bitcoind`:
   ```ini
   server=1
   prune=550
   rpcbind=127.0.0.1
   rpcallowip=127.0.0.1
   rpcookieperms=group
   ```
   Complete **Steps 2 & 3** from Path 1 to create `nahop` and clone `/opt/nah-core`, then grant `nahop` read access to Bitcoin Core's `.cookie` file (replace `bitcoin` with the Linux group running your `bitcoind`):
   ```bash
   sudo usermod -aG bitcoin nahop
   ```
2. **Run `nah_core.py` locally (`< 10 MB` Runestone state):**
   Enable `nah_core.py` as a 24/7 service so it verifies every block locally from block `946,855` onward *(check `python3 /opt/nah-core/nah_core.py --help` if your Bitcoin directory is on an external SSD and append those flags to `ExecStart=`)*:
   ```bash
   sudo tee /etc/systemd/system/nah-core-verifier.service >/dev/null <<'EOF'
   [Unit]
   Description=nah-core v2.2 Pruned Bitcoin L1 Verifier
   After=network-online.target
   Wants=network-online.target

   [Service]
   Type=simple
   User=nahop
   WorkingDirectory=/opt/nah-core
   ExecStart=/usr/bin/python3 /opt/nah-core/nah_core.py --db /opt/nah-core/nah_core.sqlite
   Restart=always
   RestartSec=5
   NoNewPrivileges=true

   [Install]
   WantedBy=multi-user.target
   EOF

   sudo systemctl daemon-reload
   sudo systemctl enable --now nah-core-verifier
   ```
3. **Point your Station at your local node (`EXPLORER_API=none`):**
   Run `sudo -u nahop python3 /opt/nah-core/nah_back_station.py --setup` and enter **`none`** at Question 3 (`Explorer URL`). Then edit `/opt/nah-core/nah_station.env` (`sudo -u nahop nano /opt/nah-core/nah_station.env`) and set:
   ```ini
   EXPLORER_API=none
   NAH_CORE_DB=/opt/nah-core/nah_core.sqlite
   BTC_RPC_URL=http://127.0.0.1:8332
   BTC_RPC_COOKIE=/home/bitcoin/.bitcoin/.cookie
   ```
4. **Back up, connect Cloudflare Tunnel & fund:**
   Follow **Steps 5, 6, 7, and 8** from Path 1. Cloudflare Tunnel connects outbound from your home machine — **zero ports are opened on your home router** and your home IP address remains private.

---

## 6. Everyday Operator Handbook: Harvest Status, Routine Backups & Tuning

### Routine Commands (All Safe to Run While the Station Is Live)

```bash
# 1. View live 1-for-1 Vault backing, piggybacked sat harvest, Cold sweeps & 30-day / lifetime earnings
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --status

# 2. Save a fresh dated encrypted backup (run weekly on quiet Stations, daily on busy public Stations)
BKP="station-$(date +%F).nahbkp"
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --backup "/opt/nah-core/$BKP"
sudo cp "/opt/nah-core/$BKP" ~/"$BKP" && sudo chown "$USER:$USER" ~/"$BKP" && chmod 600 ~/"$BKP"
# (Download ~/$BKP to your iPhone Files / computer, then run: rm ~/"$BKP")

# 3. Audit any bc1p wallet's 1-for-1 balance proof + on-chain Bitcoin Vault backing
python3 /opt/nah-core/nah_back_station.py --verify-backing bc1p... --station-url https://station.yourdomain.com
```

### Tuning Fees & Limits as `nah` Appreciates (`nah_station.env`)

Edit `/opt/nah-core/nah_station.env` (`sudo -u nahop nano /opt/nah-core/nah_station.env`) anytime and apply with `sudo systemctl restart nah-station`. *(Existing user Pockets automatically keep their grandfathered fee rates on balances deposited prior to any fee increase.)*

| Setting in `nah_station.env` | Default | What It Controls in Plain English |
|---|---|---|
| `DUAL_OPEN_FEE_SATS` | `330` | `sat` fee (`330 sats` default) you earn each time a user opens a 2-of-2 account with your receiving room. |
| `L1_EXIT_FEE_SATS` | `330` | `sat` fee (`330 sats` default) you earn on every Bitcoin withdrawal and mutual 2-of-2 close. |
| `SEND_FEE_PPM` | `1` | Instant payment fee in `nahs` per `1,000,000 nahs` sent (`1` = `0.0001%`, minimum `1 nah` when `> 0`). |
| `SPONSORED_NAH_PER_KSAT` | `5000` | Base rate in `nahs` per `1,000 sats` (`5,000 nahs` default) earned on 1-tap zero-BTC withdrawals (set `0` to disable). |
| `MIN_TRANSFER_NAH` | `10` | Smallest allowed instant payment (`10 nahs` default). Lower toward `1 nah` as `nah` appreciates. |
| `MIN_L1_WITHDRAW_NAH` | `10000` | Smallest allowed Bitcoin Layer 1 withdrawal (`10,000 nahs` default). |
| `MIN_POCKET_BALANCE_NAH` | `100` | Minimum non-zero Pocket balance (`100 nahs` default; users can always send or withdraw `100%` to `0`). |
| `MAX_POCKET_NAHS` | `100000000000` | Maximum `nahs` per daily Pocket (`100B nahs` default) — guides larger balances into 2-of-2 self-custody accounts. |
| `MIN_INBOUND_GRANT_NAHS` / `MAX_INBOUND_GRANT_NAHS` | `100000` / `50000000000` | Minimum and maximum upfront receiving room (`100,000` to `50B nahs`) leased to one 2-of-2 account. |
| `VAULT_KEEP_NAHS` | `10000000000` | Working `nahs` kept in your hot Vault (`10B nahs` default); surplus `nahs` above this + `COLD_SWEEP_MIN_NAHS` sweep to Cold. |
| `COLD_SWEEP_MIN_NAHS` | `100000000` | Minimum batch of surplus `nahs` (`100M nahs` default) before sending an automatic Cold Wallet sweep. |
| `VAULT_KEEP_SATS` | `50000` | Permanent plain `sat` emergency cushion kept inside your Vault (`50,000 sats` minimum). |
| `COLD_SWEEP_MIN_SATS` | `25000` | Minimum surplus harvested `sats` (`25,000 sats` default) above `VAULT_KEEP_SATS` before sweeping to Cold. |

### Restoring Onto a New Server From Your iPhone Backup (`--restore`)

Complete **Steps 2 & 3** on a fresh server, upload your saved `.nahbkp` file from iPhone **Files** via `console.cloud.google.com` Browser SSH (**Upload File** -> lands in `~/station.nahbkp`), and run:

```bash
sudo systemctl stop nah-station 2>/dev/null || true
sudo mv ~/station.nahbkp /tmp/station.nahbkp
sudo chown nahop:nahop /tmp/station.nahbkp && sudo chmod 600 /tmp/station.nahbkp
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --restore /tmp/station.nahbkp --force
sudo rm -f /tmp/station.nahbkp
sudo systemctl start nah-station
```

`--restore` walks up to 32 hops of recent Bitcoin transactions to reconcile your exact on-chain Vault `nahs` and `sats`, advances Pocket counters by `+1,024` to prevent stale payment replays, pauses active 2-of-2 accounts in `STALE_BACKUP_HOLD` so users exit cleanly on Bitcoin with their saved recovery file (ensuring your Station never broadcasts an outdated balance), and pauses automatic Cold sweeps for 24 hours.

### Sweeping All Unreserved Funds to Cold Storage (`--withdraw-all`)

To sweep 100% of your own unreserved Vault `nahs` and `sats` straight to your Cold Savings Wallet immediately (leaving 100% of user Pocket `nahs` and the `50,000-sat` emergency cushion untouched in the Vault):

```bash
sudo systemctl stop nah-station
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --withdraw-all
sudo systemctl start nah-station
```

---

## 7. Common Questions

### Q1: Can I run my Station on the same Google Cloud VM as another website or API?
**Yes.** Your Station uses ~25 MB of RAM and listens privately on internal port **`8787`** (`127.0.0.1:8787`). Normal websites and APIs use ports like `80`, `443`, `3000`, `5000`, or `8000`, so port `8787` is almost always free.
* Check in 1 second with: `sudo ss -tlnp | grep 8787`
* **If it prints nothing:** Port `8787` is free — keep all defaults and simply add `station.yourdomain.com` -> `[http://127.0.0.1:8787](http://127.0.0.1:8787)` to your existing Cloudflare Tunnel.
* **Only if another app is printed on `8787`:** Set `STATION_PORT=8788` in `/opt/nah-core/nah_station.env`, run `sudo systemctl restart nah-station`, and point Cloudflare Tunnel to `127.0.0.1:8788`.

### Q2: Can I use direct-IP Caddy instead of Cloudflare Tunnel?
Yes. Point a DNS `A` record at your VPS IP, select **`caddy`** during `--setup`, allow inbound ports `80` and `443` on your VPS firewall, install Caddy (`sudo apt install -y caddy`), set `/etc/caddy/Caddyfile` to `station.yourdomain.com { reverse_proxy 127.0.0.1:8787 }`, and run `sudo systemctl restart caddy`.

### Q3: How do I check live server logs?
Run `sudo journalctl -u nah-station -f` (`Ctrl+C` to exit).

---

## 8. Offline Verification for Developers & Auditors

Verify raw-block Proof-of-Work, Runestone conservation, BIP-340 Schnorr, BIP-327 MuSig2, Sparse Merkle-Sum 1-for-1 proofs, breach recovery, and cross-Station settlement offline on any machine with Python 3.8+:

```bash
git clone https://github.com/geminibrc9999/nah-core.git
cd nah-core
python3 nah_core.py --selftest
python3 nah_back_test.py
```

---

## 9. Under the Hood: Reference Architecture (18 Pure-Stdlib Modules)

| Layer / Module | Technical Scope |
|---|---|
| **`nah_core.py` (v2.2)** | **Layer 1 Bitcoin & Runestone Verifier:** Anchors at block `946,855` (`tx 118`) to verify fixed supply, `0` divisibility, and `0%` mint terms directly from the on-chain Runestone; verifies 80-byte PoW headers and `CVE-2012-2459`-hardened Merkle trees on pruned Bitcoin Core nodes (`prune=550`, no `txindex`) in `< 10 MB` SQLite. |
| **`nah_back_keys.py`** | Precomputed-window `secp256k1`, Bech32m `bc1p` addresses, BIP-340 Schnorr, zero-wiping sorted 2-party BIP-327 MuSig2, 48-bit dyadic Shachain balance-cancel trees, BIP-341/342 delayed & locked-payment Taproot trees, 83-byte-standard `ord` Runestone codecs, and `NAHBKP80` backup sealing. |
| **`nah_back_rules.py`** | Sub-`sat` fee schedules, grandfathered Pocket fee slices, `5,000` / `25,000-sat` carrier-peel thresholds, zero-BTC withdrawal surge pricing, Schnorr request auth, signed payment receipts, `nah:` QR payment URIs, and Vault-bound peer Station proofs. |
| **`nah_back_signing.py`** | Mirrored BIP-431 `v3` 2-of-2 recovery commitments (`240-sat` P2A anchor, `1,008`-block CSV unilateral exit), carrier-accreting shared account opens, mutual closes, Bitcoin withdrawals, zero-BTC withdrawals, and cap-bounded `1P1C` fee-boost children. |
| **`nah_back_vault.py`** | Copy-on-write 256-bit MVCC Sparse Merkle-Sum 1-for-1 backing tree with blinded leaves and Vault-ownership signatures; 0-wait keypath breach sweeps; self-funding 7-way packet splits, yield-gated deposit consolidations, and non-collapsing Cold Wallet profit sweeps. |
| **`nah_back_pockets.py`** | 1-for-1 Vault solvency accounting, dynamic Pocket occupancy floors, hold-exempt Day-1 bootstrap & 7-day unattributed deposit protection, replay-immune 0s/3-conf deposits, and block-height-guarded locked-payment route escrow. |
| **`nah_back_recovery.py`** | 32-hop external-input-aware post-crash/post-restore Vault spend walker, `+1,024` Pocket counter jumps, `STALE_BACKUP_HOLD` account freezes, 24-hour post-restore sweep holds, reorg coin demotions, and 30-day ledger pruning. |
| **`nah_back_storage.py`** | Exclusive-locked WAL SQLite engine (`schema 800`), pooled concurrent read snapshots, trigger-driven MVCC backing updates, 1-bond-per-Station anti-Sybil peer persistence, and 4-hop mempool-aware bond hints. |
| **`nah_back_sync.py`** | Redirect-blocking HTTP client, role-namespaced circuit breakers, `api.nahkahmotors.com` + `mempool.space` broadcast failover, sub-`sat` relay floor detection, B-tree-indexed local `nah_core` SQLite reader, and pruned Bitcoin Core JSON-RPC (`txindex=0`). |
| **`nah_back_network.py`** | 3-confirmation wallet/Vault coin verifier, 64-input single-midstate deposit ownership checks, Cold-wallet funding detection, 4-hop mempool-chain peer Vault bond verifier, Bitcoin directory reader, and DNS-pinned SSRF-immune peer HTTPS calls. |
| **`nah_back_accounts.py`** | Single-funded and shared-funding (upfront receiving-room) 2-of-2 account opens, instant 2-of-2-to-Pocket payments, 0-fee Pocket refills, lock-receipt-symmetric locked payments, fee-bumpable mutual closes, and signed recovery file exports. |
| **`nah_back_peers.py`** | Verified peer Station directory, skin-in-the-game cross-Station locked-payment connectors, deadlock-free downstream expiry validation, and zero-probe pre-flight `/quote` engine. |
| **`nah_back_guard.py`** | 24/7 autonomous Bitcoin timechain watcher: 0-wait `v3` cancelled-state breach confiscation, 1-hour free confirmation window before non-urgent `1P1C` boosting (0-second boost on urgent HTLC deadlines), CSV/HTLC sweeps, and pruned-safe 2-hour reorg monitoring. |
| **`nah_back_worker.py`** | Startup reconciler, in-flight healer, hands-off treasury harvester (splits, fanouts, consolidations, Cold sweeps), zero-spam lifetime-once Bitcoin directory beacon, and peer mesh gossip loops. |
| **`nah_back_bank.py`** | Top-level `StationBank` coordinator unifying `/info`, `/healthz`, `/state`, `/coins`, `/receipt`, instant Pocket transfers, deposits, locked payments, and 2-round / 1-round zero-BTC withdrawals. |
| **`nah_back_setup.py`** | Appreciation-tunable `nah_station.env` loader, auto-bootstrapper, online WAL-safe `NAHBKP80` backup/restore engine, WAL-direct `--status` inspector (`nah` & `sat` harvest), and `--verify-backing` 1-for-1 auditor. |
| **`nah_back_station.py`** | Bounded thread-pooled HTTP/1.1 server (`Expect: 100-continue`, `HEAD /healthz`, IPv6 `/64` rate limiting, zero `/admin/*` HTTP routes) and everyday-English operator CLI. |
| **`nah_back_test.py`** | 6-stage end-to-end verification suite covering every module above. |

---

## 10. Public HTTP/1.1 API (`/station/v1`)

**nah Pay** and third-party self-custody wallets interact exclusively with these unprivileged JSON endpoints (`0` admin endpoints over HTTP):

| Method & Path | Purpose |
|---|---|
| `GET /healthz` (`HEAD` supported) | Live solvency, timechain sync, safety watcher, and background worker health check. |
| `GET /station/v1/info` | Public Station pubkeys, Vault address, signed Sparse Merkle-Sum root, fee schedule, and receiving-room headroom. |
| `GET /station/v1/quote` (`POST` supported) | Pre-flight fee, `nah:` QR decoding, and readiness quote across all instant, locked, cross-Station, and Bitcoin rails. |
| `GET /station/v1/state/<bc1p_addr>` | Atomic wallet snapshot + Vault-bound 1-for-1 Merkle-Sum balance proof, 2-of-2 accounts, and recent transfers. |
| `GET /station/v1/coins/<bc1p_addr>` | Confirmed unspent Bitcoin `nah` and plain `sat` fee coins available for deposits, opens, or withdrawals. |
| `GET /station/v1/receipt/<transfer_id>` | Station-signed Schnorr payment or deposit receipt. |
| `GET /station/v1/peers` · `POST .../peers/announce` | Anti-Sybil 3-conf Vault-bonded peer Station directory and dual-signed peer announcements. |
| `GET /station/v1/bridges` · `POST .../register` · `POST .../accept` | Cross-Station locked-payment connector quotes and destination lock-receipt registration. |
| `POST /station/v1/pocket/pay` · `.../deposit` | Instant 1-tap Pocket transfer and 0s/3-conf Bitcoin Vault deposit registration. |
| `POST /station/v1/pocket/htlc/lock` · `.../claim` · `.../cancel` | Local and cross-Station Pocket locked-payment escrow, unlock-code settlement, and expiry refund. |
| `POST /station/v1/pocket/withdraw/prepare` · `.../finalize` · `.../cancel` | Carrier-accreting 2-round user-paid Bitcoin Layer 1 withdrawal. |
| `POST /station/v1/pocket/withdraw/sponsored` | 1-round zero-BTC Bitcoin Layer 1 withdrawal (miner fee paid in `nahs`). |
| `POST /station/v1/channel/presign_open` · `.../dual_open` · `.../confirm_open` | Single-funded and shared-funding (upfront receiving-room) 2-of-2 Taproot account opens. |
| `POST /station/v1/channel/session` · `.../pay` · `.../refill` | Zero-nonce-reuse MuSig2 session creation, instant 2-of-2-to-Pocket payments, and 0-fee Pocket refills. |
| `POST /station/v1/channel/htlc/add` · `.../htlc/resolve` | 2-of-2 locked-payment forwarding, unlock-code claims, and anti-jamming releases/refunds. |
| `POST /station/v1/channel/close` · `.../refund` · `.../backups` | 0-delay fee-bumpable mutual Bitcoin close, unactivated deposit refund, and signed recovery kit export. |

---

## 11. Protocol Constants & Genesis Reference

* **Asset:** `NAH•SOVEREIGN•DIAMOND` (`Rune ID: 946855:118` · Divisibility: `0` · Open Mint / Inflation: `0%`)
* **Supply Accounting:** Verified directly from Bitcoin block `946,855` (`tx 118`) via `nah_core.py` — `148,300,000,000,000 nahs` etched → `63,000,000,000,000 nahs` permanently immobilized at the Bitcoin Genesis address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` → `85,300,000,000,000 nahs` circulating (`~63T nahs` cold reserve + `~22.3T nahs` Genesis distribution pool & market float).
* **Genesis Floor Reference:** `0.000001 sat/nah` (`1,000,000 nahs = 1 sat` · `100,000,000,000 nahs` standard builder lot = `100,000 sats` / `0.001 BTC`)
* **Technical Specification & Web Portal:** [Whitepaper & Economic Bounds (Stacker News Archive)](https://stacker.news/items/1622422) · [nahkahmotors.com](https://nahkahmotors.com)
* **Open L1 PSBT Orderbook:** [Satflow — NAH•SOVEREIGN•DIAMOND](https://www.satflow.com/runes/NAH%E2%80%A2SOVEREIGN%E2%80%A2DIAMOND)

## License

Released under the MIT License.
