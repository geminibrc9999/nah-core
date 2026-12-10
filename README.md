# nah-core

[![nah-core CI](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml/badge.svg)](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml)

Zero-dependency Bitcoin Layer 1 verifier (`nah_core.py` v2.2) and self-custody Micro-Bank Station (`nah_back` v8.0) for **NAH•SOVEREIGN•DIAMOND (`Rune 946855:118`)**.

Runs on Python 3.8+ using **only the Python standard library** — zero external `pip` packages, zero external database servers, and zero hidden dependencies to trust.

---

## 1. Why This Exists

Bitcoin's fixed 21,000,000 supply cap makes `BTC` the hardest savings reserve ever engineered. Because every `sat` and every byte of Bitcoin Layer 1 block space is scarce, clearing millions of small daily retail purchases — coffee, fuel, groceries, local services — directly on Layer 1 one transaction at a time is uneconomical. Historically, users were forced to choose between slow on-chain confirmations, complex channel management, or trusting opaque fractional-reserve custodians.

**nah-core** solves this with a two-layer monetary division of labor on Bitcoin:
* **Bitcoin (`BTC` / `sat`) remains the Proof-of-Work reserve and settlement layer.** Every Layer 1 ceremony, liquidity split, and profit sweep settles on Bitcoin in `sats`.
* **NAH•SOVEREIGN•DIAMOND (`nah`, `Rune 946855:118`) serves as fixed-supply integer working cash** (`85,300,000,000,000` circulating `nahs`, `0` decimals, `0%` inflation) cleared instantly through independent **Micro-Bank Stations** that anyone can operate.

Instead of trusting a central company, any individual, merchant, or community can run their own Micro-Bank Station on a `$5/month` cloud virtual machine or a home Bitcoin node, serve **nah Pay** wallets over HTTPS, prove 100% 1-for-1 Bitcoin backing mathematically on every request, and harvest `nahs` and `sats` automatically into an offline Cold Savings Wallet.

---

## 2. How a Micro-Bank Station Works (In Plain English)

A Micro-Bank Station provides two complementary ways for users to hold and spend `nahs`, plus an open cross-Station network:

### A. 1-for-1 Backed Pockets (Everyday 1-Tap Spending)
For small daily balances, a user holds `nahs` in a **Pocket** tied to their personal Taproot (`bc1p...`) wallet key:
* **0-Setup Onboarding & Instant Transfers:** Anyone can receive `nahs` to their `bc1p` address immediately with zero Bitcoin transaction fees and send instant 1-tap payments (`1 nah` per `1,000,000 nahs` default fee, or `0.0001%`).
* **Zero-BTC Withdrawals:** A user with `0 sats` in their wallet can withdraw their Pocket `nahs` directly onto Bitcoin Layer 1 in a single click — the Station pays the Bitcoin miner fee from its `sat` reserve, and the user reimburses the Station in `nahs`.
* **Verifiable 1-for-1 Full Reserve (Never Fractional):** Every single `nah` across all user Pockets is backed 1-for-1 by confirmed `nahs` sitting on Bitcoin in the Station's **Vault Address**. Every `/state/<address>` response includes a blinded 256-bit **Sparse Merkle-Sum Proof** signed by both the Station's account key and its Bitcoin Vault key. Any user or wallet can verify mathematically that their balance is included in the Station's total liabilities and that the on-chain Bitcoin Vault holds `>= 100%` of those liabilities.

### B. 2-of-2 Self-Custody Accounts (Merchants & Larger Balances)
When a merchant or active user outgrows a daily Pocket, they upgrade to a **2-of-2 Taproot Self-Custody Account** (`BIP-327 MuSig2`):
* **True On-Chain Co-Ownership:** Funds sit on Bitcoin in a 2-of-2 `bc1p` output controlled jointly by the user's key and the Station's key. The Station cannot move a single `nah` or `sat` without the user's signature.
* **Upfront Receiving Room (`DUAL_OPEN`):** When opening an account, the Station can lease working `nahs` alongside the user's deposit in the same Bitcoin transaction so a storefront can accept incoming customer payments immediately on Day 1.
* **Unilateral Exit & 24/7 Breach Defense:** Before funding ever hits Bitcoin, both sides co-sign mirrored recovery transactions (`BIP-431 v3` package relay with `240-sat` Ephemeral Pay-to-Anchor outputs). If the Station ever goes offline, the user broadcasts their recovery transaction and claims their `nahs` and `sats` directly on Bitcoin after a `1,008`-block (~1-week) safety delay. If anyone ever broadcasts an older cancelled balance, the Station's 24/7 Safety Guard confiscates it in `0` seconds.

### C. Cross-Station Payments & Hands-Off `sat` Harvest
* **Open Peer Mesh (No Central Hub):** Public Stations lock a verifiable 3-confirmation Vault bond on Bitcoin (`>= 100,000,000 nahs` and `>= 50,000 sats` by default) and discover each other automatically. Users on Station A can pay users on Station B atomically through bonded cross-Station connectors using hash-locked (`HTLC`) receipts — neither Station nor the connector can steal funds in transit.
* **Piggybacked `sat` Harvest (`99.77%+` Profit Retention):** Operators earn `nah` fees on instant transfers and zero-BTC withdrawals, plus `sat` service fees (`330 sats` default) when users open receiving-room accounts or withdraw/close onto Bitcoin. Rather than wasting Bitcoin miner fees creating tiny `330-sat` dust outputs on every ceremony, harvested `sats` **piggyback** directly onto the Station's existing Vault `nah` change coins (`0` extra transaction bytes) until `25,000 sats` accumulate.
* **Automatic Cold Savings Sweeps:** Whenever your free Vault `nahs` or harvested `sats` exceed your working reserve thresholds — and Bitcoin network feerates are quiet (`<= 5 sat/vB` default) — the Station sweeps 100% of the surplus hands-off to your offline **Cold Savings Wallet**.

---

## 3. Verify the Math First (5 Seconds, Offline)

Before setting up a server or funding a single `sat`, anyone can clone this repository on any computer with Python 3.8+ (`macOS`, `Linux`, or `Windows`) and verify the entire Layer 1 and Micro-Bank test suites offline:

```bash
git clone https://github.com/geminibrc9999/nah-core.git
cd nah-core

# 1. Verify Bitcoin Layer 1 PoW headers, Merkle trees, Runestone etching & reorg handling
python3 nah_core.py --selftest

# 2. Verify all 6 stages of the v8.0 Micro-Bank Station (Schnorr, MuSig2, 1-for-1 proofs, breaches & mesh)
python3 nah_back_test.py
```

---

## 4. What You Need to Become a Station Operator

You do not need data-center hardware or deep systems-administration experience.

1. **A Machine Running Linux (Choose Path A or Path B below):**
   * **Path A — Cloud Virtual Machine (Simplest for beginners):** Any basic Ubuntu 22.04 or 24.04 VPS (`1 vCPU`, `1 GB RAM`, `10 GB SSD`, ~$5/month from DigitalOcean, Hetzner, Vultr, Linode, etc.). Uses `[https://api.nahkahmotors.com](https://api.nahkahmotors.com)` with automatic `[https://mempool.space](https://mempool.space)` failover so you do not need to sync a Bitcoin node first.
   * **Path B — Sovereign Home Server / Node (Maximum independence):** Any home mini-PC, Raspberry Pi 4/5, old laptop, or Umbrel/StartOS box running pruned Bitcoin Core (`prune=550`, `< 10 GB` disk, no `txindex` needed) + `nah_core.py`. Zero reliance on external web explorers.
2. **A Personal Cold Savings Wallet (`bc1p...` Taproot Address):**
   * Create a fresh **Taproot address** (must start with **`bc1p...`**, not `bc1q` or `1`/`3`) on your personal hardware wallet or offline self-custody wallet. This is where your Station will automatically send your harvested `nahs` and `sats`. **Never** reuse your Station's hot keys as your Cold Wallet.
3. **Starting Vault Capital (Held in Your Own Station's Self-Custody Vault):**
   * **For a Public Directory Station** (discoverable by **nah Pay** wallets and peer Stations):
     * **Working `nah` Liquidity:** At least **`100,000,000 nahs`** minimum bond (`10,000,000,000+ nahs` recommended if you want to lease deep receiving room to merchants and earn zero-BTC withdrawal fees).
     * **Plain `sat` Fee Reserve:** **`100,000` to `250,000 sats`** (`0.001` – `0.0025 BTC`) sent as normal plain Bitcoin (`0 nahs`). Your Station permanently guards a `50,000-sat` emergency reserve floor for timechain breach defense and uses the `sats` above `50,000` for automatic Vault packet splits, zero-BTC withdrawals, and Cold sweeps.
   * **For a Private / Family / Local Storefront Station:** Any amount of `nahs` + `75,000` to `100,000` plain `sats`.
4. **A Domain Name (Optional, for Public Stations Only):**
   * Example: `station.yourdomain.com` (a ~$10/year domain managed on Cloudflare or pointed at your VM's IP address) so wallets can reach your Station over standard `https://`.

---

## 5. Step-by-Step Manual — Path A: Cloud Virtual Machine (Ubuntu VPS)

Follow these steps if you are renting a clean Ubuntu 22.04 / 24.04 virtual machine and want a rock-solid 24/7 public Station in ~10 minutes.

### Step A1: Secure Your VM & Create a Dedicated `nahop` User

SSH into your fresh Ubuntu VM as `root`, install `git` and Python 3 (pre-installed on Ubuntu), turn on the basic firewall, and create an unprivileged `nahop` user so your Station never runs as `root`:

```bash
apt update && apt install -y python3 git ufw curl

# Allow SSH + standard web traffic (HTTPS/HTTP); keep internal port 8787 closed to the outside world
ufw allow OpenSSH
ufw allow 80/tcp
ufw allow 443/tcp
ufw --force enable

# Create a dedicated Linux user and folder for your Station
adduser --disabled-password --gecos "" nahop
mkdir -p /opt/nah-core
chown nahop:nahop /opt/nah-core
```

*(Security design note: `nah_back_station.py` binds strictly to `127.0.0.1:8787` on localhost and contains **zero `/admin/*` HTTP endpoints**. All operator actions happen locally over SSH, while public web wallets only reach the safe `/station/v1/*` JSON routes through your HTTPS proxy.)*

### Step A2: Download & Verify `nah-core`

Switch into your `nahop` user, download the code, and run the self-tests:

```bash
su - nahop
cd /opt/nah-core
git clone https://github.com/geminibrc9999/nah-core.git .

python3 nah_core.py --selftest
python3 nah_back_test.py
```

Wait until you see `ALL ... PASSED` and `OK`.

### Step A3: Run the 3-Question Setup Wizard

```bash
python3 nah_back_station.py --setup
```

The wizard generates your Station's master secret (`nah_station.key`, locked to `0600` owner-only permissions), initializes `nah_station.sqlite`, writes `nah_station.env`, and asks 3 plain-English questions:

1. **`Cold Savings Wallet bc1p address`:** Paste your offline hardware/cold wallet's `bc1p...` address.
2. **`Public HTTPS URL`:** Type your Station's HTTPS address (for example `[https://station.yourdomain.com](https://station.yourdomain.com)`), or type `none` for private/local testing.
   * When you enter an `https://` URL, it asks for **`HTTPS connection mode (cloudflare / caddy / direct)`**:
     * Type **`caddy`** if your domain's DNS `A` record points directly to this VM's public IP address (see Step A5-Option 1).
     * Type **`cloudflare`** if you are using a Cloudflare Tunnel (see Step A5-Option 2).
3. **`Bitcoin Timechain & Nah Explorer URL`:** Press **Enter** to keep the default `[https://api.nahkahmotors.com](https://api.nahkahmotors.com)` (which automatically fails over to `[https://mempool.space](https://mempool.space)` if needed).

Write down the **`Vault Address (bc1p...)`** printed on screen — that is your Station's on-chain Bitcoin Vault.

### Step A4: Save Your Encrypted Backup File Offline (Do This Before Funding!)

While still logged in as `nahop`, create an encrypted `NAHBKP80` backup file protected by a **12+ character passphrase**:

```bash
python3 nah_back_station.py --backup /opt/nah-core/station.nahbkp
```

Type `exit` to return to `root` (or open a terminal on your **personal laptop/desktop**) and copy `station.nahbkp` off the server onto your personal computer and a USB drive:

```bash
# Run this on your personal computer (replace 203.0.113.10 with your VM's IP):
scp root@203.0.113.10:/opt/nah-core/station.nahbkp ./station.nahbkp
```

**Why this matters:** `station.nahbkp` seals both your master private key (`nah_station.key`) and your Station database snapshot together. Store `station.nahbkp` and your passphrase offline. If your cloud VM provider ever goes out of business, you can restore your entire Station onto a new VM in 30 seconds.

### Step A5: Connect Automatic HTTPS (Pick Option 1 *or* Option 2)

Run these commands as `root` on your Ubuntu VM:

#### Option 1 — Caddy Reverse Proxy (Easiest if your domain DNS `A` record points to your VM IP)
Caddy automatically obtains and renews free Let's Encrypt SSL certificates:

```bash
apt install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list
apt update && apt install -y caddy

# Replace station.yourdomain.com with your actual domain:
cat >/etc/caddy/Caddyfile <<'EOF'
station.yourdomain.com {
    reverse_proxy 127.0.0.1:8787
}
EOF

systemctl restart caddy
```

#### Option 2 — Cloudflare Tunnel (Zero open inbound ports; hides your VM's IP behind Cloudflare)
1. In your Cloudflare Dashboard, go to **Zero Trust -> Networks -> Tunnels -> Create a tunnel (Cloudflared)**.
2. Copy and run the Debian/Ubuntu `cloudflared service install <TOKEN>` command Cloudflare gives you on your VM.
3. Under the tunnel's **Public Hostname** tab, map `station.yourdomain.com` to Service `HTTP` -> URL `127.0.0.1:8787`.
4. If you use Cloudflare Tunnel, you can even close ports 80 and 443 on your VM (`ufw delete allow 80/tcp && ufw delete allow 443/tcp`).

### Step A6: Start Your Station as a 24/7 Background Service (`systemd`)

Create `/etc/systemd/system/nah-station.service` as `root` so Ubuntu starts your Station automatically at boot and restarts it if it ever stops:

```bash
cat >/etc/systemd/system/nah-station.service <<'EOF'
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

systemctl daemon-reload
systemctl enable --now nah-station
```

Check your live server logs anytime with:

```bash
journalctl -u nah-station -f
```

---

## 6. Step-by-Step Manual — Path B: Sovereign Home Server / Pruned Bitcoin Node

Follow this path if you run your own hardware at home (a mini-PC, Linux server, Raspberry Pi, Umbrel, or StartOS) and want **zero dependency on any external web explorer**. `nah_back` v8.0 works directly with a **pruned** Bitcoin Core node (`prune=550`, using `< 10 GB` of disk space instead of `700+ GB`, and requiring **no `txindex`**).

### Step B1: Configure Pruned Bitcoin Core (`bitcoin.conf`)

Ensure your local Bitcoin Core (`bitcoind` v28+ recommended for native `v3` TRUC / `P2A` package relay) is synced and has RPC enabled in `bitcoin.conf`:

```ini
server=1
prune=550
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
```

Bitcoin Core automatically creates a `.cookie` authentication file in its data directory (typically `~/.bitcoin/.cookie`) so you do not even need to hardcode RPC passwords.

### Step B2: Run `nah_core.py` to Maintain Your Local `< 10 MB` Runestone State

Clone `nah-core` into `/opt/nah-core` (as shown in Steps A1–A2) and run `nah_core.py` against your local Bitcoin Core node. `nah_core.py` fast-skips blocks `0..946,854`, verifies the on-chain etching at block `946,855` (`tx 118`), checks 80-byte PoW headers and Merkle proofs directly from your node, and maintains a compact `< 10 MB` `nah_core.sqlite` file:

```bash
cd /opt/nah-core
python3 nah_core.py --selftest
python3 nah_core.py --help   # View your local RPC / .cookie / --db path options
```

Keep `nah_core.py` running alongside `bitcoind` (via `systemd` or `tmux`) so `nah_core.sqlite` tracks every new Bitcoin block in real time.

### Step B3: Configure `nah_back_station.py` for Air-Gapped Local Node Mode

Run the setup wizard and enter **`none`** at Question 3 (`Explorer URL`):

```bash
python3 nah_back_station.py --setup
# Question 1: Paste your Cold Savings Wallet (bc1p...)
# Question 2: Enter https://station.yourdomain.com (choose 'cloudflare') OR 'none' for local LAN only
# Question 3: Type 'none' for local node mode
```

Then open `/opt/nah-core/nah_station.env` in `nano` (`nano nah_station.env`) and point `NAH_CORE_DB`, `BTC_RPC_URL`, and `BTC_RPC_COOKIE` to your local files (make sure your `nahop` user has read permission on `.cookie` and `nah_core.sqlite`):

```ini
EXPLORER_API=none
NAH_CORE_DB=/opt/nah-core/nah_core.sqlite
BTC_RPC_URL=http://127.0.0.1:8332
BTC_RPC_COOKIE=/home/bitcoin/.bitcoin/.cookie
```

Save an offline backup right away:

```bash
python3 nah_back_station.py --backup /opt/nah-core/station.nahbkp
```

### Step B4: Expose Safely From Home Without Opening Router Ports

If you want your home Station reachable publicly by **nah Pay** users **without** port-forwarding on your home router or exposing your home IP address:
1. Install **Cloudflare Tunnel (`cloudflared`)** on your home server (see Step A5-Option 2). `cloudflared` makes an outbound-only encrypted connection from your home box to Cloudflare and forwards `[https://station.yourdomain.com](https://station.yourdomain.com)` to `[http://127.0.0.1:8787](http://127.0.0.1:8787)`.
2. Enable the `nah-station` `systemd` service from Step A6.

*(If you only want to use your home Station privately for your family or in-store point-of-sale over local Wi-Fi, leave `STATION_PUBLIC_URL=` blank and connect your devices internally.)*

---

## 7. Funding Your Station Vault & Going Live (Read Carefully!)

Once your Station is running and your `station.nahbkp` backup is saved offline:

### 1. Send Two Bitcoin Transactions to Your Station's `Vault Address (bc1p...)`
1. **Plain `sat` Fee Reserve (`0 nahs`):** Send `100,000` to `250,000 sats` from any Bitcoin wallet to your `Vault Address`.
   * *What happens after 3 confirmations:* Your Station automatically fans out parallel `sat` fee coins while locking `50,000 sats` as your permanent emergency safety floor.
2. **Working `nah` Liquidity:** Send your `nahs` (`>= 100,000,000 nahs` for public directory Stations, or `10B+ nahs` for merchant leasing) to the exact same `Vault Address`.
   * *What happens after 3 confirmations:* Your Station automatically splits large `nah` lumps into up to `7` parallel Vault packets (`TARGET_VAULT_PACKETS=6` default) so multiple users can withdraw or open 2-of-2 accounts in the same Bitcoin block without waiting on each other.

### 2. The Golden Rule for Future Vault Top-Ups (Day 1 vs. Steady State)
* **On Day 1** (while your Station still has `0` user Pockets, deposits, or 2-of-2 accounts), you can fund your Vault Address from **any** wallet in one or multiple transactions — 100% of those coins are marked `hold_exempt` and become available immediately at 3 confirmations.
* **After users start using your Station**, whenever you top up additional `nahs` into your Vault:
  * **Send the top-up from your configured `STATION_COLD_ADDRESS`** (or send a batch larger than `MAX_POCKET_NAHS`, `100,000,000,000 nahs` default). Coins sent from your `STATION_COLD_ADDRESS` are recognized immediately as operator funding.
  * *Why?* If an unknown external wallet sends `<= MAX_POCKET_NAHS` (`100B nahs`) directly to your Vault Address after users are active, the Station intentionally places a **7-day safety hold** on leasing or sweeping that coin. That rule guarantees that if an offline user broadcasts a Bitcoin deposit to your Vault and loses internet before their **nah Pay** wallet registers the deposit over HTTP, their deposit sits untouched waiting for them when they reconnect.

### 3. Check Live Readiness & Optional Bitcoin Directory Announcement

Run `--status` anytime (even while the Station is running live):

```bash
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --status
```

And if your Station is public, test its public health endpoint from any browser or terminal:

```bash
curl -s https://station.yourdomain.com/healthz
curl -s https://station.yourdomain.com/station/v1/info
```

**Optional — Announce Once to the On-Chain Bitcoin Station Directory:**
Once `[https://station.yourdomain.com/station/v1/info](https://station.yourdomain.com/station/v1/info)` is reachable publicly and your Vault holds at least `100,000,000 nahs` + `50,000+` confirmed `sats` (plus a small `~500-sat` fee cushion above your reserve floor), you can open `nah_station.env`, set:

```ini
AUTO_ANNOUNCE_BEACON=true
```

and run `sudo systemctl restart nah-station`. Your Station will broadcast a single lifetime `OP_RETURN` directory beacon on Bitcoin (`NAH1` protocol) and gossip signed announcements to peer Stations so **nah Pay** wallets discover your Station automatically with zero central directory.

---

## 8. Everyday Operator Handbook: Tuning, Backups, Restores & Cold Sweeps

### Tuning Fees & Limits as `nah` Appreciates (`nah_station.env`)

Every economic constant lives in `nah_station.env` in plain text. Whenever `nah` grows in purchasing power, edit `nah_station.env` and run `sudo systemctl restart nah-station`. *(Existing user Pockets automatically retain grandfathered fee rates on their existing `nahs` if you raise fees, so tuning never surprises current users.)*

| `nah_station.env` Setting | Default | Plain-English Meaning |
|---|---|---|
| `SEND_FEE_PPM` | `1` | Instant payment fee in `nahs` per `1,000,000 nahs` sent (`1` = `0.0001%`, minimum `1 nah` when `> 0`). |
| `DUAL_OPEN_FEE_SATS` | `330` | One-time `sat` fee (`330 sats` default) you earn when a user opens a 2-of-2 account with your receiving room. |
| `L1_EXIT_FEE_SATS` | `330` | One-time `sat` fee (`330 sats` default) you earn on Bitcoin withdrawals and mutual 2-of-2 closes. |
| `SPONSORED_NAH_PER_KSAT` | `5000` | Base rate in `nahs` per `1,000 sats` (`5,000 nahs` default) charged on 1-round zero-BTC withdrawals (auto-surges under heavy demand; set `0` to turn off). |
| `MIN_TRANSFER_NAH` | `10` | Smallest allowed instant transfer (`10 nahs` default). Lower toward `1 nah` as `nah` appreciates. |
| `MIN_L1_WITHDRAW_NAH` | `10000` | Smallest allowed Bitcoin Layer 1 withdrawal (`10,000 nahs` default). |
| `MIN_POCKET_BALANCE_NAH` | `100` | Anti-dust floor for non-zero Pockets (`100 nahs` default; users can always sweep `100%` of their Pocket to `0`). |
| `MAX_POCKET_NAHS` | `100000000000` | Maximum `nahs` per daily Pocket (`100B nahs` default) — nudges whale balances into 2-of-2 self-custody accounts. |
| `MIN_INBOUND_GRANT_NAHS` / `MAX_INBOUND_GRANT_NAHS` | `100000` / `50000000000` | Minimum and maximum upfront receiving room (`100,000` to `50B nahs` default) leased to a single 2-of-2 account open. |
| `VAULT_KEEP_NAHS` | `10000000000` | Free working `nahs` kept inside the hot Vault (`10B nahs` default); surplus harvested `nahs` above this + `COLD_SWEEP_MIN_NAHS` sweep to Cold. |
| `COLD_SWEEP_MIN_NAHS` | `100000000` | Minimum batch size of surplus `nahs` (`100M nahs` default) before triggering an automatic Cold Wallet sweep. |
| `VAULT_KEEP_SATS` | `50000` | Protected plain `sat` emergency & fee reserve kept in the Vault (`50,000 sats` minimum). |
| `COLD_SWEEP_MIN_SATS` | `25000` | Minimum surplus harvested `sats` (`25,000 sats` default) above `VAULT_KEEP_SATS` before sweeping to Cold. |

### Essential CLI Commands

```bash
# 1. Inspect live 1-for-1 Vault backing, piggybacked sat harvest & peer mesh (safe while online)
python3 nah_back_station.py --status

# 2. Save an online WAL-consistent encrypted backup (safe while server is running — run regularly!)
python3 nah_back_station.py --backup station-$(date +%F).nahbkp

# 3. Audit any bc1p wallet's 1-for-1 Merkle-Sum proof + on-chain Bitcoin Vault backing
python3 nah_back_station.py --verify-backing bc1p...
python3 nah_back_station.py --verify-backing bc1p... --station-url https://station.yourdomain.com
```

### Restoring From a Backup After a Server Failure

Stop the server process first, restore your `.nahbkp` file, and start the server back up:

```bash
sudo systemctl stop nah-station
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --restore station.nahbkp --force
sudo systemctl start nah-station
```

*Built-in post-restore safety protections:* When restoring an older backup, the Station automatically walks up to 32 hops of post-backup Bitcoin Vault spends to reconcile your true on-chain `nahs` and `sats`, advances all Pocket payment counters by `+1,024` to block stale replay signatures, pauses active 2-of-2 accounts in `STALE_BACKUP_HOLD` so users exit cleanly on Bitcoin with their latest saved recovery file (never risking an accidental old-state broadcast by your Station), and pauses automatic Cold sweeps for 24 hours while accounts verify.

### Retiring a Station or Evacuating Surplus Funds to Cold (`--withdraw-all`)

To sweep 100% of your unreserved confirmed Vault `nahs` and `sats` to your Cold Savings Wallet immediately (while leaving 100% of user Pocket `nahs` and the `50,000-sat` emergency defense reserve untouched inside the Vault):

```bash
sudo systemctl stop nah-station
sudo -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --withdraw-all
sudo systemctl start nah-station
```

---

## 9. Reference Architecture (18 Pure-Stdlib Modules)

| Layer / Module | Role |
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

**nah Pay** and third-party self-custody wallets interact exclusively with these unprivileged JSON endpoints:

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
* **Supply Accounting:** Verified directly from Bitcoin block `946,855` (`tx 118`) via `nah_core.py` — `148,300,000,000,000 nahs` etched → `63,000,000,000,000 nahs` permanently immobilized at Satoshi's Genesis address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` → `85,300,000,000,000 nahs` circulating (`~63T nahs` cold reserve + `~22.3T nahs` Genesis distribution pool & market float).
* **Genesis Floor Reference:** `0.000001 sat/nah` (`1,000,000 nahs = 1 sat` · `100,000,000,000 nahs` standard builder lot = `100,000 sats` / `0.001 BTC`)
* **Technical Specification & Web Portal:** [Whitepaper & Economic Bounds (Stacker News Archive)](https://stacker.news/items/1622422) · [nahkahmotors.com](https://nahkahmotors.com)
* **Open L1 PSBT Orderbook:** [Satflow — NAH•SOVEREIGN•DIAMOND](https://www.satflow.com/runes/NAH%E2%80%A2SOVEREIGN%E2%80%A2DIAMOND)

## License

Released under the MIT License.
