# nah-core

[![nah-core CI](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml/badge.svg)](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml)

Zero-dependency Bitcoin Layer 1 verifier (`nah_core.py` v2.2) and self-custody Micro-Bank Station (`nah_back` v8.0) for **NAH•SOVEREIGN•DIAMOND (`Rune 946855:118`)**.

Runs on Python 3.8+ using **only Python's built-in standard library** — zero external packages to install, zero external database servers, ~25 MB of memory, and zero hidden dependencies to trust.

---

## 1. Why Run a Station: Earn Passive `sats` & `nahs` in Self-Custody

Bitcoin's fixed 21,000,000 supply cap makes `BTC` the hardest savings reserve ever engineered. Because every `sat` and every byte inside a Bitcoin block is scarce, clearing millions of small daily purchases — coffee, fuel, groceries, tips, online services — one transaction at a time directly on Bitcoin Layer 1 is too slow and expensive.

**nah-core** pairs Bitcoin's savings layer with an instant everyday cash rail that anyone can operate for yield:
* **Bitcoin (`BTC` / `sat`) is the reserve and fee-settlement layer.** Every account opening, withdrawal, and operator profit payout settles on Bitcoin in `sats`.
* **NAH•SOVEREIGN•DIAMOND (`nah`, `Rune 946855:118`) is fixed-supply integer working cash** (`85,300,000,000,000` circulating `nahs`, `0` decimals, `0%` inflation) that moves instantly through independent **Micro-Bank Stations**.

### Your Automated Bitcoin Revenue Stream
Just as Bitcoin miners earn `sats` for securing Layer 1 blocks, **Station Operators earn an automated 24/7 stream of `sats` and `nahs`** for clearing instant **nah Pay** transactions and providing 1-for-1 Vault liquidity — while keeping 100% self-custody of their capital:

1. **Earn `330 sats` per Merchant / 2-of-2 Account Open:** Paid directly in Bitcoin `sats` every time a user opens a joint 2-of-2 account using your Station's receiving room.
2. **Earn `330 sats` per Bitcoin Withdrawal or Account Close:** Paid directly in Bitcoin `sats` every time a user withdraws Pocket funds or mutually closes a 2-of-2 account onto Bitcoin.
3. **Earn Continuous `nahs` on Instant Payments & Zero-BTC Withdrawals:** Collect `1 nah` per `1,000,000 nahs` on instant payments (`0.0001%` default), plus `5,000+ nahs` per `1,000 sats` whenever a new user with `0 sats` withdraws to Bitcoin in one tap using your `sat` fee reserve.
4. **Keep `99.77%+` of Earned `sats` — Swept Hands-Off to Your Cold Wallet:** Instead of wasting miner fees creating tiny `330-sat` coins, your Station **piggybacks** earned `sats` onto its existing Vault coins at `0` extra byte cost until `25,000+ sats` accumulate. Whenever Bitcoin network fees are quiet (`<= 5 sat/vB` default), 100% of your surplus `sats` and `nahs` sweep automatically to your personal offline **Cold Savings Wallet (`bc1p...`)**.

You do not need a laptop, a company, or coding skills to run one. You can launch and monitor a 24/7 Station right from the **Google Cloud app on your iPhone** in ~10 minutes, with your encrypted backup saved directly in your **iPhone Files** app.

---

## 2. How Your Micro-Bank Station Works (In Plain English)

*(For protocol engineers & auditors: Full specifications — `BIP-340`, `BIP-327 MuSig2`, `BIP-431 v3 TRUC + P2A`, `Sparse Merkle-Sum` proofs, and `ord` Runestone `946855:118` rules — are in **Sections 8–11** at the bottom.)*

* **Daily Pockets (1-Tap Cash, Backed 1-for-1):** Users hold everyday spending `nahs` in a **Pocket** tied to their own `bc1p...` wallet key. Every single `nah` across all user Pockets is backed 1-for-1 by real, confirmed `nahs` sitting on Bitcoin in your Station's **Vault Address**. Every balance check includes a signed math proof verifying that your Bitcoin Vault holds `>= 100%` of all user Pockets — fractional reserve is impossible.
* **2-of-2 Joint Self-Custody Accounts (For Shops & Larger Holders):** Larger balances sit directly on Bitcoin in a joint 2-of-2 `bc1p` lockbox requiring **both** the user's signature and your Station's signature. Your Station can lease upfront **receiving room** so a shop can accept customer payments on Day 1. Both sides hold pre-signed emergency Bitcoin exit slips (`1,008`-block / ~1-week safety window), and your Station's 24/7 Safety Guard blocks any attempt to broadcast an old cancelled balance in `0` seconds.
* **Connected Station Network:** Public Stations hold a verifiable security bond inside their own Bitcoin Vault (`>= 100,000,000 nahs` and `>= 50,000 sats` default) and link together automatically, allowing customers on one Station to pay merchants on any other Station seamlessly.

---

## 3. Choose Your Path: The Easiest Path vs. The Sovereign Path

Both paths run the exact same zero-dependency code and earn the exact same `sats` and `nahs`. Pick the one that fits how you want to operate:

| Path | Who It Is For | What You Use | Monthly Server Cost |
|---|---|---|---|
| **Path 1: The Easiest Path** *(iPhone / Mobile Cloud Setup)* | Anyone who wants passive `sat` + `nah` yield running 24/7 in ~10 minutes from their phone with zero home hardware | **Google Cloud app on iPhone** (or any browser) + **Cloudflare Tunnel** (`0` open firewall ports) + `station.nahbkp` saved on your iPhone | **`$0/month`** on Google Cloud `e2-micro` Free Tier (or ~$5/month on any Linux VM) |
| **Path 2: The Sovereign Path** *(Home Bitcoin Node)* | Bitcoiners who want 100% local hardware and local block verification with zero external web explorers | Spare mini-PC, Raspberry Pi 4/5, or Linux box running pruned **Bitcoin Core** (`prune=550`, `< 10 GB` disk) + local `nah_core.py` + Cloudflare Tunnel | **`$0/month`** (runs quietly on your home internet with zero router ports opened) |

### Three Things to Have Ready Before You Begin:
1. **Your Personal Cold Savings Address (`bc1p...`):**
   * Open your personal self-custody or hardware Bitcoin wallet and copy a fresh **Taproot receiving address** — it **must start with `bc1p...`** (not `bc1q`, `1`, or `3`). All surplus `sats` and `nahs` your Station earns will sweep here automatically.
2. **Your Starting Vault Capital (Stays in Your Own Station's Vault):**
   * **For a Public Directory Station** (visible to all **nah Pay** wallets):
     * **At least `100,000,000 nahs`** (`10,000,000,000+ nahs` recommended to lease merchant receiving room and earn zero-BTC withdrawal fees).
     * **`100,000` to `250,000` plain `sats`** (`0.001` – `0.0025 BTC`) sent as regular Bitcoin (`0 nahs`). Your Station permanently protects `50,000 sats` as an emergency defense floor and uses the `sats` above `50,000` to power coin splits, zero-BTC user withdrawals, and Cold profit sweeps.
   * **For a Private / Family / Single-Store Station:** Any amount of `nahs` + `75,000` to `100,000` plain `sats`.
3. **A Domain Name on a Free Cloudflare Account (For Public Stations):**
   * Any ~$10/year domain (e.g. `yourdomain.com`) on a free [Cloudflare](https://www.cloudflare.com) account so your Station gets a clean `[https://station.yourdomain.com](https://station.yourdomain.com)` address.

---

## 4. Path 1: The Easiest Path (Google Cloud App on iPhone + Cloudflare)

Go step by step at an easy pace. You can complete every step below from an **iPhone** (using the **Google Cloud** app from the App Store plus Safari) or from any computer browser.

### Step 1 — Open Your Google Cloud VM Terminal on iPhone

1. If you do not already have a VM, create a small **Compute Engine VM** in Google Cloud (`e2-micro` Free Tier, **Debian 12** or **Ubuntu 24.04 LTS**, `10 GB` standard disk — leave HTTP/HTTPS firewall boxes **unchecked** because Cloudflare Tunnel needs zero open ports).
2. Open the **Google Cloud app** on your iPhone, tap **Compute Engine**, tap your VM, and tap **Connect via SSH** to open your terminal screen. *(If you already run another website or API on this VM, you can safely use the exact same VM!)*

---

### Step 2 — Create a Safe `nahop` Folder for Your Station

Copy this 3-line block, paste it into your Google Cloud SSH terminal, and tap **Return**:

```bash
sudo apt update && sudo apt install -y python3 git curl
id -u nahop >/dev/null 2>&1 || sudo adduser --system --group --home /opt/nah-core nahop
sudo mkdir -p /opt/nah-core && sudo chown -R nahop:nahop /opt/nah-core
```

*What this does:* Ensures Python 3 and Git are installed, and creates a dedicated restricted folder (`/opt/nah-core`) so your Station runs safely isolated from the rest of the server.

---

### Step 3 — Download `nah-core` & Run the 5-Second Built-In Math Check

Paste these 4 lines and tap **Return**:

```bash
sudo -u nahop git clone https://github.com/geminibrc9999/nah-core.git /opt/nah-core
cd /opt/nah-core
sudo -u nahop python3 nah_core.py --selftest
sudo -u nahop python3 nah_back_test.py
```

*What you will see:* Within ~3 seconds, the first check prints `ALL ... PASSED` and the second prints `Ran 6 tests ... OK`. Every math and security rule is now verified on your VM.

---

### Step 4 — Answer the 3-Question Setup Wizard

Start the setup wizard by pasting:

```bash
cd /opt/nah-core
sudo -u nahop python3 nah_back_station.py --setup
```

Answer the **3 prompts** one at a time:

1. **`1. Cold Savings Wallet bc1p address`:** Paste your personal `bc1p...` Cold Savings Wallet address and tap **Return**.
2. **`2. Public HTTPS URL`:** Type your Station's `https://` address (for example `[https://station.yourdomain.com](https://station.yourdomain.com)`) and tap **Return**. *(Or type `none` for private testing.)*
   * Next it asks **`HTTPS connection mode (cloudflare / caddy / direct) [cloudflare]:`** — simply tap **Return** to keep **`cloudflare`**.
3. **`3. Bitcoin Timechain & Nah Explorer URL`:** Simply tap **Return** to keep the default (`[https://api.nahkahmotors.com](https://api.nahkahmotors.com)`, with automatic `[https://mempool.space](https://mempool.space)` backup).

**Save your Vault Address:** Copy the **`Vault Address (bc1p...)`** printed in the `Setup Complete` summary into your notes — that is your Station's on-chain Bitcoin Vault where you will send starting funds in Step 8.

---

### Step 5 — Save Your Encrypted `station.nahbkp` Backup Onto Your iPhone (Before Funding!)

Before sending a single `sat` or `nah` to your Vault, create your encrypted backup file protected by a strong **12+ character passphrase** (write this passphrase down on paper offline!).

1. **Create the encrypted backup inside your VM:**
   Paste this line into the Google Cloud SSH terminal and type your 12+ character passphrase twice when asked:
   ```bash
   sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --backup /opt/nah-core/station.nahbkp
   ```
2. **Place a temporary download copy in your home folder:**
   ```bash
   sudo cp /opt/nah-core/station.nahbkp ~/station.nahbkp
   sudo chown "$USER:$USER" ~/station.nahbkp && chmod 600 ~/station.nahbkp
   ```
3. **Save `station.nahbkp` straight into your iPhone Files app:**
   * Open **Safari** on your iPhone, go to **`console.cloud.google.com`**, open **Compute Engine -> VM instances**, and tap **SSH** next to your VM (opens Google's browser SSH tab).
   * Tap the **Download File** icon at the top-right of that browser SSH screen, type **`station.nahbkp`**, and tap **Download**.
   * When iPhone Safari asks **"Do you want to download `station.nahbkp`?"**, tap **Download** — it saves directly into your **iPhone Files** app (`Downloads` folder, where you can keep a copy **On My iPhone** and in encrypted storage/USB). *(Alternative: Any iPhone SSH/SFTP app such as Termius can also save `~/station.nahbkp` to iPhone Files in one tap.)*
   * Once `station.nahbkp` is safely visible inside your iPhone **Files** app, clean up the temporary home copy in your terminal:
     ```bash
     rm ~/station.nahbkp
     ```

> **Important Warning — Why Google Cloud Disk Snapshots Are NOT Enough:**
> Do **not** skip saving `station.nahbkp` onto your iPhone just because you have Google Cloud Snapshots turned on, and **never roll a live funded Station back to an old Google Cloud Snapshot**:
> 1. **Account Lockout Protection:** If Google ever pauses your cloud billing or suspends your Google account, you lose access to your VM *and* every Google Snapshot at the exact same moment. With `station.nahbkp` saved on your iPhone, your funds are safe and portable anywhere in 30 seconds.
> 2. **2-of-2 "Time-Travel" Protection:** Rolling a raw VM disk back by a few days gives your Station amnesia on open 2-of-2 accounts — it could accidentally broadcast an older cancelled balance onto Bitcoin and lose its `nahs` in that account! Restoring via `--restore station.nahbkp` (Section 6) automatically turns on anti-amnesia safety locks so old balances are never broadcast.

---

### Step 6 — Turn On 24/7 Auto-Run (`systemd`)

Paste this block into your Google Cloud SSH terminal so your Station runs 24/7 in the background — even after you close the Google Cloud iPhone app or reboot the server:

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

Wait 3 seconds, then check that it answered internally:

```bash
curl -s http://127.0.0.1:8787/healthz
```

*What you will see:* `{"ok":true,"status":"LOW_FEE_SATS"...}` — meaning your Station is healthy and simply waiting for its starting Vault deposit!

---

### Step 7 — Connect Your Public `https://` Domain With Cloudflare Tunnel

Open Safari on your iPhone and sign into your **Cloudflare Dashboard -> Zero Trust -> Networks -> Tunnels**:

* **If this VM already runs a Cloudflare Tunnel** (for example, hosting another subdomain on the same VM):
  1. Tap your existing tunnel -> **Configure -> Public Hostname -> Add a public hostname**.
  2. Enter Subdomain **`station`** (matching Step 4), select your **Domain**, choose Service Type **`HTTP`**, and enter URL **`127.0.0.1:8787`**.
  3. Tap **Save hostname** — your public `https://` Station URL is live in 15 seconds!
* **If this is a brand-new VM without a tunnel yet:**
  1. Tap **Create a tunnel -> Cloudflared**, name it `nah-station`, and select **Debian -> 64-bit**.
  2. Copy the two install commands Cloudflare shows (`curl -L --output cloudflared.deb ...` and `sudo cloudflared service install ...`) and paste them into your Google Cloud SSH terminal.
  3. On Cloudflare's **Public Hostnames** screen, set Subdomain `station`, select your Domain, choose **`HTTP`**, enter **`127.0.0.1:8787`**, and tap **Save tunnel**.

Test your live `https://` URL right from your terminal (or open `[https://station.yourdomain.com/healthz](https://station.yourdomain.com/healthz)` in iPhone Safari):

```bash
curl -s https://station.yourdomain.com/healthz
```

---

### Step 8 — Fund Your Vault & Start Earning `sats` + `nahs`

From your personal Bitcoin wallet, send two transactions to the **`Vault Address (bc1p...)`** you copied in Step 4:

1. **Send plain `sats` (`0 nahs`):** Send **`100,000` to `250,000 sats`** to your `Vault Address`.
   * *After 3 Bitcoin confirmations (~30 minutes):* Your Station locks `50,000 sats` as your permanent emergency safety floor and fans out the extra `sats` to power automatic splits, zero-BTC user withdrawals, and Cold sweeps.
2. **Send working `nahs`:** Send your **`nahs`** (`>= 100,000,000 nahs` for the public directory, or `10,000,000,000+ nahs` for merchant receiving room) to that **exact same `Vault Address`**.
   * *After 3 Bitcoin confirmations:* Your Station automatically splits large `nah` coins into up to `7` parallel Vault packets (`6` default) so multiple users can transact in the same Bitcoin block simultaneously.

> **One Golden Rule When Adding More `nahs` Later:**
> * **On Day 1** (before any users have opened Pockets or 2-of-2 accounts), you can fund your Vault from **any** wallet in one or multiple transactions — 100% activates immediately at 3 confirmations.
> * **Once users are active**, send any future Vault top-up (`<= 100,000,000,000 nahs`) **from your `Cold Savings Wallet` address** (Step 4). Unattributed `<= 100B nah` transfers from unknown wallets are intentionally held aside for **7 days** to protect any offline customer whose phone lost signal mid-deposit. Transfers from your Cold Savings Wallet activate immediately with zero wait!

Check your live Vault backing and harvested `sats` + `nahs` anytime from your Google Cloud iPhone app:

```bash
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --status
```

When `--status` displays **`READY & HEALTHY`**, your Station is live and ready to harvest!

*(Optional — Publish Once to the On-Chain Bitcoin Station Directory: Once `[https://station.yourdomain.com/station/v1/info](https://station.yourdomain.com/station/v1/info)` is reachable and your Vault has `>= 100,000,000 nahs` and `>= 51,000` confirmed `sats`, edit `/opt/nah-core/nah_station.env` to set `AUTO_ANNOUNCE_BEACON=true` and run `sudo systemctl restart nah-station`. Your Station broadcasts a single lifetime marker on Bitcoin so **nah Pay** wallets find you automatically.)*

---

## 5. Path 2: The Sovereign Path (Home Hardware + Pruned Bitcoin Core)

Choose Path 2 if you want to earn `sats` and `nahs` on your own home mini-PC, Raspberry Pi 4/5, or Linux box with **100% local block verification and zero external web explorers**. `nah_back` v8.0 runs directly on top of a **pruned** Bitcoin Core node (`prune=550`), needing `< 10 GB` of disk space instead of `700+ GB` and **no `txindex`**.

### Step 1 — Configure Pruned Bitcoin Core (`bitcoin.conf`)

On your home Linux machine, add these lines to `bitcoin.conf` (Bitcoin Core v28+ recommended) and restart `bitcoind`:

```ini
server=1
prune=550
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
rpcookieperms=group
```

Complete **Steps 2 & 3** from Path 1 above to create `nahop` and download `/opt/nah-core`, then give `nahop` read access to Bitcoin Core's login cookie (replace `bitcoin` with the Linux group running your `bitcoind`):

```bash
sudo usermod -aG bitcoin nahop
```

### Step 2 — Run `nah_core.py` Locally (`< 10 MB` Verifier Database)

Enable `nah_core.py` as a background service so your machine verifies every Runestone block locally from block `946,855` onward in `< 10 MB` of SQLite *(check `python3 /opt/nah-core/nah_core.py --help` if your Bitcoin data folder is on an external drive and add those flags to `ExecStart=`)*:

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

### Step 3 — Point Your Station at Your Local Node (`EXPLORER_API=none`)

Run the setup wizard and enter **`none`** at Question 3 (`Explorer URL`):

```bash
cd /opt/nah-core
sudo -u nahop python3 nah_back_station.py --setup
```

Open `/opt/nah-core/nah_station.env` (`sudo -u nahop nano /opt/nah-core/nah_station.env`) and set your local paths:

```ini
EXPLORER_API=none
NAH_CORE_DB=/opt/nah-core/nah_core.sqlite
BTC_RPC_URL=http://127.0.0.1:8332
BTC_RPC_COOKIE=/home/bitcoin/.bitcoin/.cookie
```

### Step 4 — Save Backup, Connect Cloudflare Tunnel & Fund

Complete **Steps 5, 6, 7, and 8** from Path 1 (`scp` or copy `station.nahbkp` onto your phone/USB drive, enable `nah-station.service`, connect Cloudflare Tunnel, and fund your Vault). Cloudflare Tunnel connects outward from your home server — **you never open a single port on your home Wi-Fi router** and your home IP address stays completely hidden.

---

## 6. Everyday Operator Handbook: Checking Earnings, Tuning & Restoring

### Check Your `sat` & `nah` Harvest From Your Phone Anytime

```bash
# View 1-for-1 Vault backing, piggybacked sat harvest, Cold sweeps & 30-day / lifetime earnings
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --status

# Save an updated encrypted backup while the Station is running live (save to iPhone / USB regularly!)
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --backup /opt/nah-core/station-$(date +%F).nahbkp

# Audit any bc1p wallet's 1-for-1 balance proof + on-chain Bitcoin Vault backing
python3 /opt/nah-core/nah_back_station.py --verify-backing bc1p... --station-url https://station.yourdomain.com
```

### Tuning Your Fee Schedule as `nah` Appreciates (`nah_station.env`)

Edit `/opt/nah-core/nah_station.env` (`sudo -u nahop nano /opt/nah-core/nah_station.env`) anytime and apply with `sudo systemctl restart nah-station`. *(Existing user Pockets automatically keep their previous fee rates on balances deposited before any fee increase.)*

| Setting in `nah_station.env` | Default | What It Controls in Plain English |
|---|---|---|
| `DUAL_OPEN_FEE_SATS` | `330` | `sat` fee (`330 sats` default) you earn every time a user opens a 2-of-2 account with your receiving room. |
| `L1_EXIT_FEE_SATS` | `330` | `sat` fee (`330 sats` default) you earn on every Bitcoin withdrawal and mutual 2-of-2 close. |
| `SEND_FEE_PPM` | `1` | Instant payment fee in `nahs` per `1,000,000 nahs` sent (`1` = `0.0001%`, minimum `1 nah` when `> 0`). |
| `SPONSORED_NAH_PER_KSAT` | `5000` | Base rate in `nahs` per `1,000 sats` (`5,000 nahs` default) earned on 1-tap zero-BTC withdrawals (set `0` to disable). |
| `MIN_TRANSFER_NAH` | `10` | Smallest allowed instant payment (`10 nahs` default). Lower toward `1 nah` as `nah` rises in purchasing power. |
| `MIN_L1_WITHDRAW_NAH` | `10000` | Smallest allowed Bitcoin Layer 1 withdrawal (`10,000 nahs` default). |
| `MIN_POCKET_BALANCE_NAH` | `100` | Minimum non-zero Pocket balance (`100 nahs` default; users can always send or withdraw `100%` to reach `0`). |
| `MAX_POCKET_NAHS` | `100000000000` | Maximum `nahs` per daily Pocket (`100B nahs` default) — guides large holders into 2-of-2 self-custody accounts. |
| `MIN_INBOUND_GRANT_NAHS` / `MAX_INBOUND_GRANT_NAHS` | `100000` / `50000000000` | Minimum and maximum upfront receiving room (`100,000` to `50B nahs`) leased to one 2-of-2 account. |
| `VAULT_KEEP_NAHS` | `10000000000` | Working `nahs` kept in your hot Vault (`10B nahs` default); surplus `nahs` above this + `COLD_SWEEP_MIN_NAHS` sweep to Cold. |
| `COLD_SWEEP_MIN_NAHS` | `100000000` | Minimum batch of surplus `nahs` (`100M nahs` default) before sending an automatic Cold Wallet sweep. |
| `VAULT_KEEP_SATS` | `50000` | Permanent plain `sat` emergency cushion kept inside your Vault (`50,000 sats` minimum). |
| `COLD_SWEEP_MIN_SATS` | `25000` | Minimum surplus harvested `sats` (`25,000 sats` default) above `VAULT_KEEP_SATS` before sweeping to Cold. |

### Restoring Onto a New Server From Your iPhone Backup (`--restore`)

If you ever move to a new server, complete **Steps 2 & 3** on the new VM, upload `station.nahbkp` from your iPhone **Files** app via `console.cloud.google.com` Browser SSH (**Upload File** button -> lands in `~/station.nahbkp`), and run:

```bash
sudo systemctl stop nah-station 2>/dev/null || true
sudo mv ~/station.nahbkp /tmp/station.nahbkp
sudo chown nahop:nahop /tmp/station.nahbkp && sudo chmod 600 /tmp/station.nahbkp
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --restore /tmp/station.nahbkp --force
sudo rm -f /tmp/station.nahbkp
sudo systemctl start nah-station
```

`--restore` automatically scans up to 32 hops of recent Bitcoin transactions to sync your exact on-chain Vault `nahs` and `sats`, advances Pocket counters by `+1,024` to block stale payment replays, pauses open 2-of-2 accounts safely so users exit directly on Bitcoin with their saved recovery file, and pauses Cold sweeps for 24 hours.

### Sweeping All Unreserved Funds to Your Cold Wallet (`--withdraw-all`)

To sweep 100% of your own unreserved Vault `nahs` and `sats` straight to your Cold Savings Wallet immediately (leaving 100% of user Pocket `nahs` and the `50,000-sat` emergency cushion untouched in the Vault):

```bash
sudo systemctl stop nah-station
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --withdraw-all
sudo systemctl start nah-station
```

---

## 7. Common Questions

### Q1: Can I run my Station on the same Google Cloud VM as another website or API?
**Yes.** Your Station uses ~25 MB of RAM and listens privately on internal port **`8787`** (`127.0.0.1:8787`). Think of port numbers like room numbers inside your VM: normal websites and APIs use rooms like `80`, `443`, `3000`, `5000`, or `8000`, so room `8787` is almost always empty.
* Check in 1 second by running: `sudo ss -tlnp | grep 8787`
* **If that prints nothing:** Port `8787` is completely free! Keep all defaults and simply add your new subdomain (`station.yourdomain.com` -> `[http://127.0.0.1:8787](http://127.0.0.1:8787)`) to your existing Cloudflare Tunnel.
* **Only if another program is printed on `8787`:** Set `STATION_PORT=8788` inside `/opt/nah-core/nah_station.env`, run `sudo systemctl restart nah-station`, and point Cloudflare Tunnel to `127.0.0.1:8788`.

### Q2: Can I use direct-IP Caddy instead of Cloudflare Tunnel?
Yes. If you point a DNS `A` record directly at a VPS IP address, choose **`caddy`** during `--setup`, open ports `80` and `443` on your VPS firewall, install Caddy (`sudo apt install -y caddy`), set `/etc/caddy/Caddyfile` to `station.yourdomain.com { reverse_proxy 127.0.0.1:8787 }`, and run `sudo systemctl restart caddy`.

### Q3: How do I view live server logs?
Run `sudo journalctl -u nah-station -f` (`Ctrl+C` to exit).

---

## 8. Offline Verification for Developers & Auditors

Verify raw-block Proof-of-Work, Runestone conservation, Schnorr, MuSig2, Sparse Merkle-Sum 1-for-1 proofs, breach recovery, and cross-Station settlement offline on any machine with Python 3.8+:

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
