# nah-core

[![nah-core CI](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml/badge.svg)](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml)

Zero-dependency Bitcoin Layer 1 state verifier (`nah_core.py` v2.2) and self-custody Micro-Bank Station (`nah_back` v8.0) for **NAH•SOVEREIGN•DIAMOND (`Bitcoin Block 946,855 : Tx 118`)**.

Runs on Python 3.10+ using **only Python's built-in standard library** — zero external `pip` packages, zero external database servers, zero HTTP admin endpoints, ~25 MB of memory, and zero third-party code to trust.

---

## 1. The Scaling Trade-Off on Bitcoin — And Why `sat` Needs `nah`

Bitcoin solved the hardest problem in monetary history: a fixed 21,000,000 reserve asset secured by Proof-of-Work without a trusted central party. Because every byte of Layer 1 block space is physically scarce, however, eight billion people cannot settle everyday retail purchases — coffee, fuel, groceries, local services — directly on the main chain one transaction at a time.

Second-layer Lightning wallets — even modern automated-channel designs such as Phoenix — made major progress, yet remain bound by two structural constraints:

1. **One Layer 1 Coin per User & Single-Provider Choke Points:** Even with automated channel splicing, every self-custodial Lightning user still requires a dedicated Layer 1 Bitcoin coin (roughly `120–170 vBytes`) coordinated through a large service provider. When Bitcoin network fee rates rise to `50–200 sats/vByte`, onboarding a single new user burns `7,000–30,000 sats` in miner fees, and everyday balances under `10,000 sats` become stranded below the economic fee floor. Worse, relying on a single corporate liquidity provider creates an obvious regulatory choke point — when pressure arrives, the app is pulled from app stores overnight, pushing ordinary people straight back into custodial black boxes or multi-signature federations that offer zero per-request proof of reserves.
2. **Gresham's Law & Everyday Unit Friction:** Because `sats` are scarce apex collateral, holders naturally prefer to save them rather than spend them on daily coffee, while newcomers struggle to price everyday goods in tiny shifting fractions of `BTC` (`0.00003150 BTC`) or acquire Layer 1 `sats` just to receive their first payment.

What is needed is a clean division of labor on Bitcoin — pairing hard Proof-of-Work savings with zero-decimal working cash, cleared by thousands of small, independent **Micro-Bank Stations** that anyone can run:

* **`sat` (`BTC`, 21M cap) remains the Proof-of-Work savings reserve and final settlement unit.** Every joint account open, Layer 1 withdrawal, liquidity split, and operator profit payout settles on Bitcoin Layer 1 in `sats`, paying Bitcoin miners directly.
* **`nah` (`NAH•SOVEREIGN•DIAMOND`, anchored at Block `946,855 : Tx 118`) serves as fixed-supply whole-number working cash** (`85,300,000,000,000` circulating `nahs`, `0` decimals, `0%` inflation). Newcomers can receive and spend whole-number `nahs` in 1 second with `0 sats` in their wallet and `0` Layer 1 setup, while withdrawing to Bitcoin Layer 1 anytime in one tap.

### The Operator Incentive: Harvest Passive `sats` Without Selling Your Stack
There is no company, foundation, or token inflation behind this network. Just as Bitcoin miners earn `sats` for securing Layer 1 blocks, **Bitcoiners who run a Micro-Bank Station earn an automated 24/7 stream of `sats` and `nahs`** for clearing instant **nah Pay** commerce — while keeping 100% self-custody of their capital:

* **`330 sats` per 2-of-2 Account Open:** Paid directly in Bitcoin `sats` each time a merchant or user opens a joint 2-of-2 account using your Station's receiving room (`DUAL_OPEN_FEE_SATS=330`).
* **`330 sats` per Bitcoin Withdrawal or Mutual Close:** Paid directly in Bitcoin `sats` each time a user withdraws Pocket funds or closes a 2-of-2 account onto Bitcoin Layer 1 (`L1_EXIT_FEE_SATS=330`).
* **Continuous `nahs` on Instant Transfers & Opt-In Zero-BTC Exits:** Collect `1 nah` per `1,000,000 nahs` on instant payments (`SEND_FEE_PPM=1` = `0.0001%` default). Operators who opt in to zero-BTC withdrawals (`SPONSORED_NAH_PER_KSAT`, `0` = turned off by default so a fresh Station never underprices BTC network fees; configurable up to `10,000,000,000 nahs` per `1,000 sats`) earn a profitable `nah` spread above the `1B nahs/ksat` Genesis reference floor while automatic surge pricing and the `50,000-sat` emergency floor protect Vault reserves.
* **`99.77%+` Net `sat` Retention -> Swept Automatically to Cold Storage:** Rather than wasting miner fees creating tiny `330-sat` outputs on every transaction, your Station **piggybacks** earned `sats` onto its existing Vault coins at `0` extra byte cost until `25,000+ sats` accumulate. When Bitcoin network fee rates are quiet (`<= 5 sats/vByte` default), 100% of surplus `sats` above `VAULT_KEEP_SATS` (`100,000` default) and surplus `nahs` above `VAULT_KEEP_NAHS` (`100B` default) sweep hands-off to your offline **Cold Savings Wallet (`bc1p...`)**.

A complete 24/7 Station can be launched in ~10 minutes from the **Google Cloud app on an iPhone** (`$0/month` Free Tier, with your encrypted backup saved in **iPhone Files**) or on a pruned home Bitcoin Core node (`< 10 GB` disk).

---

## 2. How a Micro-Bank Station Works (No Hidden Trust)

*(For protocol engineers & auditors: Full specifications — `BIP-340`, `BIP-327 MuSig2` x-only `KeyAgg`, `BIP-431 v3 TRUC + P2A`, `256-bit MVCC Sparse Merkle-Sum` trees, and 83-byte `OP_RETURN` Runestone conservation gates — are documented in **Sections 8–11**.)*

Instead of forcing every newcomer to buy a Layer 1 coin on Day 1 — or trapping users inside an opaque custodian — a Station provides an honest two-tier self-custody ladder:

### Tier 1 — Daily Pockets (Instant Onboarding for Everyone, Verified 1-for-1)
For small daily spending, a user holds `nahs` in a **Pocket** tied to their personal Taproot (`bc1p...`) wallet key:
* **Zero Setup, Zero `sats` Required:** A newcomer with `0 sats` can receive `nahs` instantly, pay merchants in 1 tap, and withdraw to Bitcoin Layer 1 anytime.
* **Mathematically Proven 1-for-1 Full Reserve:** Unlike custodial Lightning wallets or federated mints, a Station cannot run a fractional reserve. Every single `nah` across all user Pockets and pending payment locks is backed 1-for-1 by confirmed `nahs` sitting publicly on Bitcoin Layer 1 inside your Station's **Vault Address**. Every balance response includes a signed **1-for-1 Balance Proof** co-signed by both the Station account key and the on-chain Bitcoin Vault key (`vault_bind_sig_hex`), proving that the user's balance is counted inside total user Pockets and that the Bitcoin Vault holds `>= 100%` of that sum.

### Tier 2 — 2-of-2 Taproot Self-Custody Accounts (For Merchants & Larger Holders)
Once a shop owner or saver accumulates a larger balance, they step up into a pure **2-of-2 Taproot Self-Custody Account**:
* **Joint On-Chain Ownership:** Funds sit directly on Bitcoin Layer 1 in a 2-of-2 `bc1p` coin requiring **both** the user's signature and your Station's signature. Your Station can never move or freeze user funds on its own.
* **Day-1 Receiving Room:** Your Station can provide upfront working `nahs` alongside a merchant's deposit in the same opening Bitcoin transaction so the merchant can accept incoming customer payments immediately.
* **Direct Bitcoin Exit & `0`-Second Breach Defense:** Before funding touches Bitcoin, both sides sign mirrored emergency recovery transactions. If a Station ever vanishes, the user broadcasts their recovery file and claims their `nahs` and `sats` directly on Bitcoin after a `1,008`-block (~1-week) safety delay. If anyone ever broadcasts an older cancelled balance, your Station's 24/7 Safety Guard claims it on Bitcoin in `0` seconds.

### Decentralized Peer Mesh (No Single Corporate Provider)
Public Stations lock a verifiable 3-confirmation bond inside their own Bitcoin Vault (`>= 100,000,000 nahs` and `>= 50,000 sats` default) and discover each other directly via Bitcoin Layer 1 (`NAH1` directory beacon) and dual-key signed peer gossip. A customer on Station A can pay a merchant on Station B atomically through bonded cross-Station connectors — if any single Station goes offline, users simply connect to another or run their own.

---

## 3. Choose Your Path & Starting Vault Capital

Both paths run the exact same standard-library Python code and earn the exact same `sats` and `nahs`:

| Path | Who It Is For | What You Use | Monthly Server Cost |
|---|---|---|---|
| **Path 1: The Easiest Path** *(iPhone + Google Cloud App)* | Anyone who wants a 24/7 Station harvesting `sats` and `nahs` in ~10 minutes from their phone with zero home hardware | **Google Cloud app on iPhone** (or any browser) + **Cloudflare Tunnel** (`0` open firewall ports) + `station.nahbkp` saved in **iPhone Files** | **`$0/month`** on Google Cloud `e2-micro` Free Tier (or ~$5/month on any Linux VPS) |
| **Path 2: The Sovereign Path** *(Home Bitcoin Core Node)* | Maximalists who want 100% local hardware and local PoW verification with zero external web explorers | Home mini-PC, Raspberry Pi 4/5, or Linux box running pruned **Bitcoin Core** (`prune=550`, `< 10 GB` disk) + local `nah_core.py` + Cloudflare Tunnel | **`$0/month`** (runs on home internet with zero router ports opened) |

### Three Things to Have Ready Before Starting:
1. **A Personal Cold Savings Address (`bc1p...`):**
   * Copy a fresh **Taproot receiving address** — it **must start with `bc1p...`** (not `bc1q`, `1`, or `3`) — from your offline hardware wallet or personal cold Bitcoin wallet (`https://nahkahmotors.com`). All surplus `sats` and `nahs` your Station harvests sweep here automatically.
2. **Starting Vault Capital (Held in Your Own Station's Self-Custody Vault):**
   * **For a Public Directory Station** (`STATION_PUBLIC_URL` set):
     * **`75,000` to `100,000` plain `sats`** (`0.00075` – `0.001 BTC`) sent as regular Bitcoin (`0 nahs`). Funding `75,000+ sats` lets your 4 fanned-out fee coins (~`18,700+ sats` each) keep `>= 50,000` confirmed `sats` untouched while your one-time `NAH1` directory beacon and parallel `nah` packet split confirm **together in 6 blocks**, clears the `60,000-sat` `MIN_NAH_SWEEP_GAS_SATS` threshold for future `nah` profit sweeps, and stays at or below `VAULT_KEEP_SATS=100,000` so your starting `sats` are never swept back out to Cold Storage. *(Deposits of `60,000–74,000 sats` also work hands-off — the packet split simply waits 3 extra blocks for the beacon's change coin to confirm. To hold more than `100,000` plain `sats` in your hot Vault, raise `VAULT_KEEP_SATS` in `nah_station.env`.)*
     * **`100,000,000` to `100,000,000,000` `nahs`** (`100M` minimum directory bond; `10B`–`100B nahs` recommended to provide merchant receiving room — stays at or below `VAULT_KEEP_NAHS=100,000,000,000` so initial working liquidity stays in the Vault).
   * **For a Private / Family / Single-Shop Station** (no public URL):
     * **`60,000` to `100,000` plain `sats`** + **any `nah` amount** (`<= 100B` stays in Vault by default).
3. **A Domain Name on a Free Cloudflare Account (For Public Stations):**
   * Any ~$10/year domain (e.g. `yourdomain.com`) on a free [Cloudflare](https://www.cloudflare.com) account so your Station gets a clean `https://station.yourdomain.com` URL.

---

## 4. Path 1: The Easiest Path (Google Cloud App on iPhone + Cloudflare)

Take each step one box at a time. Every command below is formatted as a clean single-action block so it pastes directly into the **Google Cloud iPhone SSH app** *(if Google Cloud prints a yellow `gcloud` project scope prompt when you connect, answer `y` and continue)*.

### Step 1 — Open Your Google Cloud VM Terminal on iPhone

1. If you need a fresh server, create a **Compute Engine VM** in Google Cloud (`e2-micro` Free Tier, **Debian 12** or **Ubuntu 24.04 LTS**, `10 GB` standard disk — leave HTTP/HTTPS firewall boxes **unchecked**, since Cloudflare Tunnel needs zero open ports).
2. Open the **Google Cloud app** on your iPhone, tap **Compute Engine**, select your VM, and tap **Connect via SSH**. *(If you already host another website or API on this VM, you can safely run your Station on the exact same VM.)*

---

### Step 2 — Create an Isolated `nahop` Folder

Paste this single line into your SSH terminal and tap **Return**:

```bash
sudo apt update && sudo apt install -y python3 git curl && (id -u nahop >/dev/null 2>&1 || sudo adduser --system --group --home /opt/nah-core nahop) && sudo mkdir -p /opt/nah-core && sudo chown -R nahop:nahop /opt/nah-core
```

*What this does:* Ensures Python 3, Git, and `curl` are installed, and creates a restricted `/opt/nah-core` service account (`nahop`) so your Station runs isolated from the rest of Linux.

---

### Step 3 — Download `nah-core` & Verify the Math Locally (5 Seconds)

Paste this single line and tap **Return**:

```bash
sudo -H -u nahop git clone [https://github.com/geminibrc9999/nah-core.git](https://github.com/geminibrc9999/nah-core.git) /opt/nah-core && cd /opt/nah-core && sudo -H -u nahop python3 nah_core.py --selftest && sudo -H -u nahop python3 nah_back_test.py
```

*What to look for:* Within ~2 seconds, `nah_core.py --selftest` ends with `ALL ... PASSED` and `nah_back_test.py` ends with `Ran 13 tests ... OK`. Every signature check, token conservation gate, and 1-for-1 Vault rule is now verified directly on your server.

---

### Step 4 — Run the Quick Setup Wizard

```bash
cd /opt/nah-core && sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py --setup --env /opt/nah-core/nah_station.env
```

Answer the prompts one at a time (or tap **Return** to keep the bracketed defaults):

1. **`Cold Savings bc1p address`:** Paste your personal offline `bc1p...` Cold Savings Wallet address and tap **Return**.
2. **`Public HTTPS URL`:** Enter your Station's `https://` address (for example `https://station.yourdomain.com`) and tap **Return**. *(Or press **Return** / type `none` for private local mode.)*
3. **`Instant payment fee in nah per million [1]`:** Tap **Return** to keep `1` (`0.0001%`).
4. **`Bitcoin withdrawal / shared-open service fee in sats [330]`:** Tap **Return** to keep `330` sats.

*(Your Station automatically pairs `https://api.nahkahmotors.com` for `nah` balance indexing with `https://mempool.space/api` for Bitcoin failover. If you ever re-run `--setup` with flags such as `--send-fee-ppm 2` while your Station is already running, `--setup` detects the live server and reminds you to run `sudo systemctl restart nah-station` so your changes take effect.)*

**Write down your Vault Address:** Copy the **`Vault Address (bc1p...)`** printed in the summary — that is your Station's on-chain Bitcoin Vault where you will send starting `sats` and `nahs` in Step 8.

---

### Step 5 — Save Your Encrypted Backup Onto Your iPhone (Before Funding!)

Before sending a single `sat` or `nah` to your Vault, create your encrypted `station.nahbkp` file using a **12+ character passphrase** that you write down on paper offline.

1. **Create the encrypted backup inside `/opt/nah-core`:**
   Paste this line and enter your 12+ character passphrase twice:
   ```bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --backup /opt/nah-core/station.nahbkp
   ```
2. **Stage a temporary copy in your home folder for download:**
   *(Because `/opt/nah-core` is locked to `nahop`, copy `station.nahbkp` to `~` so the browser download button can read it.)*
   ```bash
   sudo cp /opt/nah-core/station.nahbkp ~/station.nahbkp && sudo chown "$USER:$USER" ~/station.nahbkp && chmod 600 ~/station.nahbkp
   ```
3. **Download `station.nahbkp` into your iPhone Files app:**
   * Open **Safari** on your iPhone, visit **`console.cloud.google.com`**, go to **Compute Engine -> VM instances**, and tap **SSH** next to your VM to open the browser SSH tab.
   * Tap the **Download File** icon at the top-right, type **`station.nahbkp`**, and tap **Download**.
   * Tap **Download** on the iPhone Safari prompt — `station.nahbkp` saves directly into your **iPhone Files** app (`Downloads` folder; keep a copy **On My iPhone** and a second offline copy on a computer or USB drive).
   * Once confirmed in your iPhone **Files** app, delete the temporary home copy:
     ```bash
     rm -f ~/station.nahbkp
     ```

### Be Real About Backups: Why `.nahbkp` Matters & How Often to Back Up

Knowing exactly what `station.nahbkp` protects prevents the two mistakes that catch self-custody operators off guard:

1. **What your Day-1 backup protects forever vs. what updates daily:**
   * `station.nahbkp` seals **three items** together (`NAHBKP80` authenticated encryption): your **32-byte Master Private Key** (`nah_station.key`, which never changes), an atomic snapshot of your **Station Ledger** (`nah_station.db`, which updates as users transact), and your `nah_station.env` config.
   * Your **Day-1 backup alone** permanently secures your on-chain Bitcoin Vault key — even months later, `--restore` can walk Bitcoin Layer 1 and recover your on-chain Vault `sats` and `nahs`.
   * **However, Bitcoin Layer 1 only records total Vault coin balances — not which off-chain user Pocket owns how many `nahs`, and not the newest safety-lock secrets from 2-of-2 accounts.** If a server fails and your newest `.nahbkp` is weeks old, your restored ledger will be missing recent off-chain Pocket updates and recent 2-of-2 breach-defense secrets.
2. **Recommended Backup Schedule (Takes 10 Seconds, Zero Downtime):**
   * **Day 1 (Mandatory):** Right after `--setup`, **before** sending any `sats` or `nahs` to your Vault (plus one quick refresh after your public directory beacon broadcasts in Step 9).
   * **Quiet or Newly Launched Station:** **Once a week**, plus anytime a merchant opens a large 2-of-2 account.
   * **Busy Public Station (Daily users & 2-of-2 volume):** **Once a day**. Because `--backup` captures a live online database snapshot inside a private `0700` folder, you can run it anytime **while the Station is running live** without dropping a single payment.
3. **Why Google Cloud Disk Snapshots Are NOT a Substitute:**
   * **Same-Account Lockout Risk:** Your VM and your Google Cloud Snapshots live under the same Google login. If an automated billing or policy flag ever suspends your cloud account, you lose access to your VM *and* every Google Snapshot at the same instant. A ~50 KB `.nahbkp` file on your iPhone stays in your possession no matter what.
   * **The 2-of-2 "Time-Travel" Penalty Trap:** **Never roll a live, funded Station VM back to an older Google Cloud disk snapshot.** Rolling a raw disk back causes your Station to wake up believing an outdated, cancelled 2-of-2 balance is still current — if it broadcasts that cancelled state onto Bitcoin, your counterparty's wallet can claim 100% of your Station's `nahs` in that account. Restoring properly via `--restore station.nahbkp` (Section 6) automatically arms anti-amnesia safety locks (`STALE_BACKUP_HOLD` and `+1,024` Pocket step counter jumps) so outdated states are **never** broadcast.

---

### Step 6 — Start Your Station 24/7 in the Background (`systemd`)

Run these three boxes **one at a time** so Linux keeps your Station online 24/7 across app closes and VM reboots:

1. **Generate and install the `systemd` service file:**
   ```bash
   sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --print-systemd --service-user nahop | sudo tee /etc/systemd/system/nah-station.service >/dev/null
   ```
2. **Enable and start `nah-station`:**
   ```bash
   sudo systemctl daemon-reload && sudo systemctl enable --now nah-station
   ```
3. **Wait 3 seconds, then verify it responds locally:**
   ```bash
   curl -sS [http://127.0.0.1:8780/healthz](http://127.0.0.1:8780/healthz) && echo ""
   ```

*What you will see:* `{"ok":true,"status":"LOW_FEE_SATS","status_note":"Initial Vault deposit needed — ..."}` (and `--status` displays `LOW_FEE_SATS (INITIAL VAULT DEPOSIT NEEDED)`) — confirming your fresh Station is healthy, online, and simply waiting for its Day-1 Vault deposit.

---

### Step 7 — Connect Your Public `https://` URL With Cloudflare Tunnel

First check whether this VM already runs a Cloudflare Tunnel (for example, if you already host another site or API on the same machine):

```bash
systemctl is-active cloudflared
```

Now open **Cloudflare Dashboard -> Zero Trust -> Networks -> Tunnels** in Safari:

* **Option A — If the check above printed `active` (Tunnel already installed on this VM):**
  1. Tap your existing tunnel -> open the **Routes** tab -> tap **Add route -> Published application** *(older Cloudflare accounts label this tab **Configure -> Public Hostname -> Add a public hostname**; do not pick CIDR or Hostname)*.
  2. Enter **`station`** in **Subdomain** (matching Step 4), select your **Domain**, and leave **Path** blank.
  3. Set the service type to **`HTTP`** *(not `HTTPS`)* and enter **`127.0.0.1:8780`** (or `http://127.0.0.1:8780` if shown as a single Service URL field).
  4. Tap **Save** — Cloudflare creates the DNS record automatically and your `https://` URL goes live in ~15 seconds.
* **Option B — If the check above printed `inactive` (No Tunnel on this VM yet):**
  1. Tap **Create a tunnel -> Cloudflared**, name it `nah-station`, and choose **Debian -> 64-bit**.
  2. Run the two install commands shown by Cloudflare (`curl -L --output cloudflared.deb ...` and `sudo cloudflared service install ...`) in your SSH terminal.
  3. Add a **Published application** (or **Public Hostname**) route with Subdomain **`station`**, your **Domain**, Type **`HTTP`** *(not `HTTPS`)*, and URL **`127.0.0.1:8780`**, then tap **Save**.

Verify your live `https://` endpoint (replace `yourdomain.com` with your domain, or test straight in iPhone Safari by visiting `https://station.yourdomain.com/station/v1/info`):

```bash
curl -sS [https://station.yourdomain.com/healthz](https://station.yourdomain.com/healthz) && echo ""
```

---

### Step 8 — Fund Your Vault & Understand the 2-Stage (~6-Block) `WARMING_UP` Cycle

Send two standard Bitcoin transactions from your wallet to the **`Vault Address (bc1p...)`** you copied in Step 4:

1. **Plain `sat` Fee Reserve (`0 nahs`):** Send **`75,000` to `100,000` plain `sats`** (`0.00075` – `0.001 BTC`) to your `Vault Address` (`60,000` – `100,000 sats` for private Stations).
   * Your Station permanently guards `50,000 sats` (`VAULT_EMERGENCY_SATS`) as an untouched operational floor (unlocked only to protect urgent on-chain payment-lock deadlines or breach sweeps) and uses the working `sats` between `50,000` and `100,000` (`VAULT_KEEP_SATS`) for fee-coin fanouts, packet splits, directory beacon publishing, and profit sweeps.
2. **Working `nah` Liquidity:** Send **`100,000,000` to `100,000,000,000` `nahs`** (`100M` minimum public bond; `10B`–`100B nahs` recommended for merchant receiving room) to that **exact same `Vault Address`**.

#### What Happens Automatically Over the Next ~6 Bitcoin Blocks (Hands-Off)
* **Stage 1 (Confirmation #3 on your deposits):** Your Station detects your confirmed deposits and immediately broadcasts an automatic **`SAT_FANOUT`** transaction splitting your single plain-BTC coin into `4` parallel fee coins (`TARGET_SAT_UTXOS=4`) so future operations never wait in single-file.
  * *Normal warmup status:* While those fanned-out `sat` coins wait for 3 confirmations, `/healthz` stays `200 OK` (`"ok": true`) and `--status` / `/station/v1/info` display **`WARMING_UP`** showing both confirmed and confirming plain `sats` (*"no deposit needed"*). **Do not send a second `sat` deposit** — simply wait 3 blocks.
* **Stage 2 (3 confirmations on `SAT_FANOUT` — ~Block +6):** With `4` parallel fee coins confirmed (`~18,700+ sats` each when funded with `75,000+ sats`), your Station broadcasts your one-time **`BEACON_ANNOUNCE`** (if enabled in Step 9) and your parallel `nah` packet **`SPLIT`** (`TARGET_VAULT_PACKETS=6`) in parallel without dipping confirmed `sats` below `50,000`, settling into **`HEALTHY`**.

> **One Simple Rule When Topping Up More `nahs` Later:**
> * **On Day 1** (before any users have opened Pockets or 2-of-2 accounts), you can fund your Vault from **any** wallet in one or multiple transactions — 100% activates immediately at 3 confirmations.
> * **Once users are active**, send any future Vault top-up (`<= 100,000,000,000 nahs`) **from your `Cold Savings Wallet` address** (Step 4). Unattributed `<= 100B nah` inflows from unknown addresses are intentionally held aside for **7 days** to protect any offline customer whose phone lost connection mid-deposit. Transfers from your Cold Savings Wallet activate immediately with zero wait.

Check your live Vault backing and earned `sats` + `nahs` anytime:

```bash
sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --status
```

---

### Step 9 — Public Directory Announcement (`AUTO_ANNOUNCE_BEACON`)

`AUTO_ANNOUNCE_BEACON` defaults to `false` during initial setup so private/test Stations stay off the public blockchain directory and public operators verify their `https://` tunnel works *before* publishing a permanent directory record onto Bitcoin Layer 1.

* **For Private / Family / Single-Shop / Test Stations:** Leave `AUTO_ANNOUNCE_BEACON=false` — you are completely done.
* **For Public Mesh Stations (Recommended once `https://station.yourdomain.com/station/v1/info` is live):**
  1. **Arm the one-time Bitcoin directory beacon** (safe to run anytime, even before your Step 8 deposits arrive — your Station strictly waits until **both** `>= 100,000,000` confirmed `nahs` and `>= ~51,000` confirmed plain `sats` are ready in the Vault):
     ```bash
     sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --setup --non-interactive --auto-announce-beacon && sudo systemctl restart nah-station
     ```
  2. **Confirm your lifetime `NAH1` beacon broadcasted** (inspect `[UPKEEP]` logs or `/station/v1/info` `announced_beacon_url`):
     ```bash
     sudo journalctl -u nah-station --no-pager | grep -E "BEACON_ANNOUNCE|UPKEEP" || echo "Waiting for 3-conf nah bond + fanned-out sats"
     ```
     Your Station checks Bitcoin Layer 1 before broadcasting and latches `announced_beacon_url` inside `nah_station.db`, so **nah Pay** wallets and peer Stations (starting from Genesis Station #1 at `https://station.nahkahmotors.com/station/v1/info`) discover you straight from Bitcoin Layer 1 with zero central registry and zero duplicate broadcasts.
  3. **Refresh your iPhone `.nahbkp` backup once:** After `BEACON_ANNOUNCE` broadcasts, repeat **Step 5** once so your offline backup permanently includes the latched beacon state.

---

## 5. Path 2: The Sovereign Path (Home Hardware + Pruned Bitcoin Core)

Choose Path 2 to run on your own home mini-PC, Raspberry Pi 4/5, or Linux box with **100% local Proof-of-Work verification and zero external web explorers**. `nah_back` v8.0 runs directly on a **pruned** Bitcoin Core node (`prune=550`), requiring less than `10 GB` of disk space instead of `700+ GB` and **no full historical transaction index**.

1. **Enable local node access on pruned Bitcoin Core (`bitcoin.conf`):**
   Add these lines to `bitcoin.conf` (Bitcoin Core v28+ recommended for native priority fee-bump package relay and input coin lookup data) and restart `bitcoind`:
   ```ini
   server=1
   prune=550
   rpcbind=127.0.0.1
   rpcallowip=127.0.0.1
   rpcookieperms=group
   ```
   Complete **Steps 2 & 3** from Path 1 to create `nahop` and clone `/opt/nah-core`, then grant `nahop` read access to Bitcoin Core's `.cookie` login file (replace `bitcoin` with the Linux group running your `bitcoind`):
   ```bash
   sudo usermod -aG bitcoin nahop
   ```
2. **Run `nah_core.py` locally (under `10 MB` verified state):**
   Create the `nah-core-verifier` service *(check `python3 /opt/nah-core/nah_core.py --help` if your Bitcoin data folder is on an external SSD and append those flags to `ExecStart=`)*:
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
   ```
   Then enable and start it:
   ```bash
   sudo systemctl daemon-reload && sudo systemctl enable --now nah-core-verifier
   ```
3. **Point your Station at your local node (`EXPLORER_API=none`):**
   Run `sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --setup --non-interactive --no-probe --explorer-api none`, then edit `/opt/nah-core/nah_station.env` (`sudo -H -u nahop nano /opt/nah-core/nah_station.env`) and set:
   ```ini
   EXPLORER_API=none
   NAH_CORE_DB=/opt/nah-core/nah_core.sqlite
   BTC_RPC_URL=[http://127.0.0.1:8332](http://127.0.0.1:8332)
   BTC_RPC_COOKIE=/home/bitcoin/.bitcoin/.cookie
   ```
   *Note for Path 2 pruned-node operators (`EXPLORER_API=none`): older spent transactions on `BEACON_ADDRESS` are pruned once spent, while unspent `546-sat` `NAH1` directory coins remain discoverable directly from Bitcoin Core's active coin database alongside `SEED_PEERS` gossip, and retained active-chain blocks are scanned automatically to recover on-chain payment unlock codes.*
4. **Back up, connect Cloudflare Tunnel & fund:**
   Follow **Steps 5 through 9** from Path 1. Cloudflare Tunnel connects outbound from your home machine — **zero ports are opened on your home router** and your home IP address stays private.

---

## 6. Everyday Operator Handbook: Harvest Status, Routine Backups & Tuning

### Routine Commands

```bash
# 1. Live Station health, 1-for-1 Vault backing, BTC fee reserves & earned fee harvest (safe while server runs)
sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --status

# 2. Save a fresh dated encrypted Station backup (.nahbkp — weekly on quiet Stations, daily on busy public Stations)
BKP="station-$(date +%F).nahbkp" && sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --backup "/opt/nah-core/$BKP" && sudo cp "/opt/nah-core/$BKP" ~/"$BKP" && sudo chown "$USER:$USER" ~/"$BKP" && chmod 600 ~/"$BKP"
# (Download ~/$BKP to your iPhone Files / computer, then run: rm -f ~/"$BKP")

# 3. Inspect any bc1p wallet's live 1-for-1 balance proof and Vault ownership signature over HTTPS
curl -sS [https://station.yourdomain.com/station/v1/state/bc1p](https://station.yourdomain.com/station/v1/state/bc1p)... && echo ""
```

### Appreciation-Tunable Configuration (`nah_station.env`)

Edit `/opt/nah-core/nah_station.env` (`sudo -H -u nahop nano /opt/nah-core/nah_station.env`) anytime as `nah` appreciates against Bitcoin and apply with `sudo systemctl restart nah-station`. *(Existing user Pockets automatically keep their grandfathered fee rates on balances deposited prior to any fee increase.)*

| Setting in `nah_station.env` | Default | Allowed Range / Behavior |
|---|---|---|
| `STATION_HOST` / `STATION_PORT` | `127.0.0.1` / `8780` | Local HTTP/1.1 bind address and port behind Cloudflare Tunnel, Caddy, or Nginx. |
| `STATION_COLD_ADDRESS` | *(empty)* | Offline `bc1p` Cold Savings Wallet receiving automatic surplus profit sweeps. |
| `STATION_PUBLIC_URL` | *(empty)* | Public `https://` URL (leave empty for private/personal local mode). |
| `TRUST_PROXY_HEADERS` | `false` | Set `true` behind local Cloudflare Tunnel, Caddy, or Nginx (`TRUSTED_PROXY_IPS=127.0.0.1,::1`). |
| `PROXY_IP_HEADER` | `AUTO` | `AUTO`, `X-Forwarded-For`, `CF-Connecting-IP`, or `X-Real-IP` (pins the trusted proxy client-IP header). |
| `EXPLORER_API` | `https://api.nahkahmotors.com` | `nah` balance explorer (`none` for Path 2 sovereign local node mode). |
| `SEND_FEE_PPM` | `1` | `0` – `50,000` (`1` `nah` per `1,000,000` `nahs` sent = `0.0001%`). |
| `DUAL_OPEN_FEE_SATS` | `330` | `0` or `330` – `50,000` `sats` earned when providing upfront 2-of-2 receiving room. |
| `L1_EXIT_FEE_SATS` | `330` | `0` or `330` – `50,000` `sats` earned on Layer 1 Bitcoin withdrawals and mutual closes. |
| `HTLC_HOLD_FEE_NAH` | `1` | `0` – `1,000,000` `nahs` retained on expired locked payments. |
| `SPONSORED_NAH_PER_KSAT` | `0` *(opt-in)* | `0` – `10,000,000,000` `nahs` per `1,000` BTC `sats` covered on zero-BTC exits (`0` = turned off). |
| `SPONSORED_MAX_FEERATE` | `25.0` | Maximum Bitcoin network fee rate (`sats/vByte`) at which zero-BTC exits remain active. |
| `MIN_TRANSFER_NAH` | `100` | Minimum instant Pocket or 2-of-2 off-chain payment (`nahs`). |
| `MIN_CHANNEL_HTLC_NAH` | `10000` | Minimum 2-of-2 locked-payment size (`10,000` `nahs`; at least `MIN_TRANSFER_NAH`). |
| `MIN_L1_WITHDRAW_NAH` | `100000` | Minimum Layer 1 Bitcoin withdrawal size (`100,000` `nahs`; at least `MIN_TRANSFER_NAH`). |
| `MIN_POCKET_BALANCE_NAH` | `100000` | Base non-zero Pocket balance floor (`100,000` `nahs`; users can always sweep `100%` to `0`). |
| `MAX_POCKET_NAHS` | `100000000000` | Maximum single Pocket balance (`100B` `nahs` — guides larger savings to 2-of-2 or Layer 1). |
| `MAX_PAYMENT_NAHS` | `100000000000` | Maximum single transfer (`100B` `nahs`). |
| `MAX_CHANNEL_NAHS` | `1000000000000` | Maximum 2-of-2 self-custody account capacity (`1T` `nahs`). |
| `MIN_INBOUND_GRANT_NAHS` | `10000000` | Minimum upfront receiving room provided on shared 2-of-2 opens (`10M` `nahs`). |
| `MAX_INBOUND_GRANT_NAHS` | `100000000000` | Maximum upfront receiving room provided per 2-of-2 open (`100B` `nahs`). |
| `VAULT_KEEP_NAHS` | `100000000000` | Free unallocated Vault `nah` working reserve kept before sweeping surplus to Cold (`100B` `nahs`). |
| `COLD_SWEEP_MIN_NAHS` | `1000000000` | Minimum `nah` profit batch swept to Cold Storage (`1B` `nahs`). |
| `VAULT_KEEP_SATS` | `100000` | Plain-BTC working reserve ceiling (`100,000` `sats`) above which Cold `sat` sweeps trigger (`>= 50,000`). |
| `COLD_SWEEP_MIN_SATS` | `25000` | Minimum plain-BTC profit batch swept to Cold Storage (`25,000` `sats`). |
| `MIN_NAH_SWEEP_GAS_SATS` | `60000` | Minimum liquid Vault `sats` required before executing a `nah`-only profit sweep (`60,000` `sats`). |
| `COLD_SWEEP_MAX_FEERATE` | `5.0` | Maximum Bitcoin network fee rate (`sats/vByte`) for automatic Cold profit sweeps. |
| `AUTO_SPLIT_MAX_FEERATE` | `5.0` | Maximum Bitcoin network fee rate (`sats/vByte`) for ongoing packet splits, fanouts & consolidations. |
| `BOOTSTRAP_SPLIT_MAX_FEERATE` | `15.0` | Maximum Bitcoin network fee rate (`sats/vByte`) for first-boot lump fanout/split & directory beacon. |
| `TARGET_VAULT_PACKETS` | `6` | Target parallel 3-conf Vault `nah` packets (`1` – `32`). |
| `TARGET_SAT_UTXOS` | `4` | Target parallel 3-conf plain-BTC fee coins (`1` – `32`). |
| `MIN_POR_RESERVE_BPS` | `1000` | Unleased free-`nah` buffer (`1000` = `10%` of user Pocket balances) reserved before leasing receiving room. |
| `MIN_PEER_BOND_NAHS` | `100000000` | Minimum 3-conf Vault `nah` bond required for public peer directory listing (`100M` `nahs`). |
| `MIN_PEER_BOND_SATS` | `50000` | Minimum 3-conf Vault `sat` bond required for public peer directory listing (`50,000` `sats`). |
| `AUTO_ANNOUNCE_BEACON` | `false` | Automatically publish `STATION_PUBLIC_URL` to `BEACON_ADDRESS` once Vault `nah` + `sat` bond is confirmed. |

### Restoring Onto a New Server From Your iPhone Backup (`--restore`)

Complete **Steps 2 & 3** on a fresh server, upload your saved `.nahbkp` file from iPhone **Files** via `console.cloud.google.com` Browser SSH (**Upload File** -> lands in `~/station.nahbkp`), and run these three steps one at a time:

```bash
sudo systemctl stop nah-station 2>/dev/null || true && sudo mv ~/station.nahbkp /tmp/station.nahbkp && sudo chown nahop:nahop /tmp/station.nahbkp && sudo chmod 600 /tmp/station.nahbkp
```
```bash
sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --restore /tmp/station.nahbkp --restore-env --force
```
```bash
sudo rm -f /tmp/station.nahbkp && sudo systemctl start nah-station
```

`--restore` walks up to 32 hops of recent Bitcoin transactions to reconcile your exact on-chain Vault `nahs` and `sats`, advances Pocket payment step numbers by `+1,024` for replay protection, pauses active 2-of-2 accounts in `STALE_BACKUP_HOLD` so users withdraw cleanly on Bitcoin with their saved recovery file (ensuring your Station never broadcasts an outdated balance), preserves lock-receipt-backed cross-Station connector claims so connectors can still settle into their Pocket, and pauses automatic Cold sweeps for 24 hours.

### Sweeping All Surplus Station Funds to Cold Storage (`--withdraw-all`)

`--withdraw-all` sweeps 100% of your own surplus Station Vault `nahs` and surplus BTC `sats` straight to your Cold Savings Wallet across up to 16 batches while keeping **100% of 1-for-1 user Pocket `nahs`** and your **`50,000-sat` emergency BTC fee reserve** protected inside the Vault (pass `--keep-sats 0` only when closing down an empty Station with zero active Pockets or 2-of-2 accounts):

```bash
sudo systemctl stop nah-station && sudo -H -u nahop python3 /opt/nah-core/nah_back_station.py --env /opt/nah-core/nah_station.env --withdraw-all && sudo systemctl start nah-station
```

---

## 7. Common Questions

### Q1: Can I run my Station on the same Google Cloud VM as another website or API?
**Yes.** Your Station uses ~25 MB of RAM and listens privately on internal port **`8780`** (`127.0.0.1:8780`). Standard websites and APIs use ports like `80`, `443`, `3000`, `5000`, `8000`, or `8080`, so port `8780` is almost always free.
* Check in 1 second with: `sudo ss -tlnp | grep 8780`
* **If it prints nothing:** Port `8780` is free — keep all defaults and simply add a Published application route (`station.yourdomain.com` -> `HTTP` `127.0.0.1:8780`) to your existing Cloudflare Tunnel.
* **Only if another app is printed on `8780`:** Set `STATION_PORT=8781` in `/opt/nah-core/nah_station.env`, run `sudo systemctl restart nah-station`, and point Cloudflare Tunnel to `127.0.0.1:8781`.

### Q2: Can I use direct-IP Caddy or Nginx instead of Cloudflare Tunnel?
Yes. Point a DNS `A` record at your VPS IP, set `TRUST_PROXY_HEADERS=true` in `/opt/nah-core/nah_station.env` *(plus `PROXY_IP_HEADER=X-Real-IP` if using Nginx with `proxy_set_header X-Real-IP $remote_addr;`)*, allow inbound ports `80` and `443` on your VPS firewall, install Caddy (`sudo apt install -y caddy`), set `/etc/caddy/Caddyfile` to `station.yourdomain.com { reverse_proxy 127.0.0.1:8780 }`, and run `sudo systemctl restart caddy && sudo systemctl restart nah-station`.

### Q3: How do I check live server logs?
Run `sudo journalctl -u nah-station -f` (`Ctrl+C` to exit), or view the latest 30 lines without streaming via `sudo journalctl -u nah-station -n 30 --no-pager`.

---

## 8. Offline Verification for Developers & Auditors

Verify raw-block Proof-of-Work, `OP_RETURN` Runestone supply conservation, BIP-340 Schnorr, BIP-327 MuSig2, Sparse Merkle-Sum 1-for-1 proofs, breach recovery, and cross-Station settlement offline on any machine with Python 3.10+:

```bash
git clone [https://github.com/geminibrc9999/nah-core.git](https://github.com/geminibrc9999/nah-core.git)
cd nah-core
python3 nah_core.py --selftest
python3 nah_back_test.py
```

---

## 9. Under the Hood: Reference Architecture (18 Pure-Stdlib Modules)

| Layer / Module | Technical Scope |
|---|---|
| **`nah_core.py` (v2.2)** | **Layer 1 Bitcoin State Verifier:** Anchors at block `946,855` (`tx 118`) to verify fixed `nah` supply, `0` divisibility, and `0%` inflation directly from on-chain data; verifies 80-byte PoW headers and `CVE-2012-2459`-hardened Merkle trees on pruned Bitcoin Core nodes (`prune=550`, no `txindex`) in `< 10 MB` SQLite. |
| **`nah_back_keys.py`** | Precomputed-window `secp256k1`, Bech32m `bc1p` addresses, BIP-340 Schnorr, zero-wiping sorted 32-byte x-only 2-party BIP-327 MuSig2 (`KeyAgg list` / `KeyAgg coefficient` over sorted 32-byte even-Y `lift_x` keys), 48-bit dyadic Shachain safety-lock trees, BIP-341/342 delayed & locked-payment Taproot trees, 83-byte-standard `ord`-exact `OP_RETURN` Runestone codecs (`Tag::take` unconditional tag consumption & `u128` supply-overflow gates), macOS/Linux symlink guards, and `NAHBKP80` backup sealing. |
| **`nah_back_rules.py`** | Sub-`sat` fee schedules, grandfathered Pocket fee slices, `5,000` / `25,000-sat` carrier-peel thresholds, shared Vault reserve/bond change formulas, address-scoped refund IDs, unified Pocket/2-of-2 locked-payment refund readiness, zero-BTC withdrawal surge pricing, Schnorr auth, receipts, `nah:` QR URIs, and Vault-bound peer proofs. |
| **`nah_back_signing.py`** | Mirrored BIP-431 `v3` 2-of-2 recovery commitments (`240-sat` P2A anchor, `1,008`-block CSV unilateral exit), unified 2-of-2 locked-payment cancellation validation, carrier-accreting shared account opens, mutual closes, Bitcoin withdrawals, zero-BTC withdrawals, and cap-bounded `1P1C` priority fee-bump children. |
| **`nah_back_vault.py`** | Copy-on-write 256-bit MVCC Sparse Merkle-Sum 1-for-1 backing tree with blinded leaves and Vault-ownership signatures; BIP-431 `v3` 0-wait 0-conf keypath breach sweeps plus TRUC-safe `v2` post-confirmation breach, CSV, and HTLC sweeps; smallest-first 7-way packet splits, fee-coin fanouts, yield-gated deposit consolidations, and non-cannibalizing Cold Wallet profit sweeps. |
| **`nah_back_pockets.py`** | 1-for-1 Vault solvency accounting, dynamic Sybil Pocket occupancy floors, unified recipient Pocket cap/floor validation, recipient-deadline-accurate `down_cltv` lock receipts, onchain-double-pay-immune route settlement, unified connector jam-fee solvency checks, 7-day unattributed deposit protection, automatic failed-deposit input lock release, and standardized wallet activity views. |
| **`nah_back_recovery.py`** | Idempotent 32-hop external-input-aware post-crash/post-restore Vault spend walker, `+1,024` Pocket counter jumps, `STALE_BACKUP_HOLD` account freezes, deduplicated single-open and shared-open rollbacks, reorged unclaimed-inflow cleanup, 24-hour post-restore sweep holds, and 30-day ledger pruning. |
| **`nah_back_storage.py`** | Exclusive-locked WAL SQLite engine (`schema 800`), pooled concurrent `query_only=ON` read snapshots, trigger-driven MVCC backing updates, trusted unconfirmed `1P1C` emergency sweep coin queries, Day-1 unfunded onboarding status detection, 1-bond-per-Station anti-Sybil peer persistence, and single-pass `/info` metrics. |
| **`nah_back_sync.py`** | Redirect-blocking HTTP client, role-namespaced circuit breakers, `api.nahkahmotors.com` + `mempool.space/api` / `blockstream.info/api` HTML-safe & multi-route broadcast failover, sub-`sat` relay floor detection, quiet-block-safe B-tree-indexed local `nah_core` SQLite reader, and pruned Bitcoin Core JSON-RPC (`txindex=0`) with active-chain-verified retained-block `getblock(..., 2)` spender/preimage recovery. |
| **`nah_back_network.py`** | 3-confirmation wallet/Vault coin verifier with fail-closed Layer 1 Runestone protection on plain-BTC fee coins, read-only 0-to-2-confirmation `confirming_utxos` progress tracking, RBF-capable deposit refund inspection, 64-input single-midstate deposit ownership checks, topological order-independent 4-hop mempool-chain peer Vault bond verifier, and `TCP_NODELAY` DNS-pinned SSRF-immune peer HTTPS calls. |
| **`nah_back_accounts.py`** | Single-funded (already-unspent broadcast-deduped) and shared-funding (upfront receiving-room) 2-of-2 account opens with 3-conf conflict guards, pre-sign free-Vault-verified instant 2-of-2-to-Pocket payments, 0-fee Pocket refills, lock-receipt-symmetric locked payments, fee-bumpable mutual closes with exact service-fee metadata, address-scoped RBF deposit refunds, and signed recovery backups. |
| **`nah_back_peers.py`** | Verified peer Station directory, skin-in-the-game cross-Station locked-payment connectors, deadlock-free downstream expiry validation, and rail-aware zero-probe read-only pre-flight `/quote` engine. |
| **`nah_back_guard.py`** | 24/7 autonomous Bitcoin timechain watcher with per-channel fault isolation: 0-wait `v3` 0-conf breach confiscation & TRUC-safe `v2` post-confirmation sweeps, urgent HTLC emergency-reserve & `1P1C` change unlocking, full RBF mutual-close candidate & exact service-fee tracking, pruned-RPC anonymous `COOP` close resolution, and pruned-safe 2-hour reorg monitoring. |
| **`nah_back_worker.py`** | Retry-safe 32-hop startup reconciler, L1-depth-verified rolled-over/unrolled deposit healer, 3-conf-conflict-gated withdrawal/channel and reorged-parent-safe `vault_tx` healer, 6-block fanout-first hands-off treasury harvester, bond-gated zero-spam lifetime-once Bitcoin directory beacon, and peer mesh gossip loops. |
| **`nah_back_bank.py`** | Top-level `StationBank` coordinator unifying `/info`, `/healthz`, `/state`, `/coins`, `/receipt`, `/htlc/preimage`, Sybil-guarded instant Pocket transfers, rolled-over-reorg-verified deposits, locked payments, and pre-sign-verified 3-conf-conflict-guarded Bitcoin withdrawals. |
| **`nah_back_setup.py`** | Validated `StationConfig` loader (enforcing rail-consistent transfer/withdrawal floors and `PROXY_IP_HEADER` policy), live-server-aware `--setup` wizard, `0700`-directory-isolated online `NAHBKP80` backup/restore engine, `LimitNOFILE`/`ReadWritePaths`-hardened `systemd` unit generator, and plain-English `--status` diagnostics. |
| **`nah_back_station.py`** | Bounded thread-pooled HTTP/1.1 keep-alive server (`TCP_NODELAY`, `16`-request cap, `>50%`-load shedding, `10s` wall-clock deadline, `GET`/`HEAD` read support, multi-header-hardened proxy IP resolution, pre-body `POST` route/size/rate gates, uniform plain-English JSON errors, IPv6 `/64` rate limiting, zero `/admin/*` HTTP routes) and everyday-English operator CLI. |
| **`nah_back_test.py`** | Concise 6-stage deterministic offline verification suite (`13` end-to-end tests) covering every module and invariant above. |

---

## 10. Zero-Admin Public HTTP/1.1 API (`/station/v1`)

**nah Pay** and third-party self-custody wallets interact exclusively with these unprivileged JSON endpoints (`0` admin endpoints over HTTP; every unknown or `/admin/*` route returns `404 NOT_FOUND`, active cooldowns return `429 COOLDOWN_ACTIVE`, and every error returns uniform plain-English `{"ok": false, "error": "...", "message": "...", "error_code": "...", "station_version": "8.0"}` JSON):

| Method & Path | Purpose |
|---|---|
| `GET /healthz` (`HEAD` & `/station/v1/healthz` supported) | Live solvency, timechain sync, safety watcher, and background worker health check (`200` / `503`). |
| `GET /station/v1/info` (`HEAD` & `/info` supported) | Public Station pubkeys, Vault address, signed Sparse Merkle-Sum root, `vault_bind_sig_hex`, fee schedule, `announced_beacon_url`, and receiving-room headroom. |
| `GET /station/v1/quote` (`HEAD` & `POST` supported) | Pure read-only rail-aware pre-flight fee, `nah:` QR decoding, and readiness quote across all instant, locked, cross-Station, and Bitcoin rails. |
| `GET /station/v1/state/<bc1p_addr>` (`HEAD` supported) | Atomic wallet snapshot + Vault-bound 1-for-1 Merkle-Sum balance proof, enriched 2-of-2 accounts, countdown-annotated pending withdrawals, and recent transfers. |
| `GET /station/v1/coins/<bc1p_addr>` (`HEAD` supported) | Confirmed 3-conf spendable `nah_utxos` and Runestone-guarded plain-BTC `sat_utxos`, plus read-only 0-to-2-conf `confirming_utxos` (`confirmations_required: 3`). |
| `GET /station/v1/receipt/<transfer_id>` (`HEAD` supported) | Station-signed Schnorr payment, deposit, or withdrawal receipt (`404 NOT_FOUND` if unknown). |
| `GET /station/v1/htlc/preimage/<hash>` · `.../channel/next_revpub/<cid>` | Public locked-payment unlock-code lookup and next 2-of-2 safety-lock pubkey lookup (`HEAD` supported). |
| `GET /station/v1/peers` · `POST .../peers/announce` | Anti-Sybil 3-conf Vault-bonded peer Station directory and dual-signed peer announcements. |
| `GET /station/v1/bridges` · `POST .../register` · `POST .../accept` | Cross-Station locked-payment connector quotes and destination lock-receipt registration. |
| `POST /station/v1/pocket/pay` · `.../deposit` | Instant 1-tap Pocket transfer and reorg-safe 0s/3-conf Bitcoin Vault deposit registration. |
| `POST /station/v1/pocket/htlc/lock` · `.../claim` · `.../cancel` | Local and cross-Station Pocket locked-payment escrow, unlock-code settlement, and expiry refund. |
| `POST /station/v1/pocket/withdraw/prepare` · `.../finalize` · `.../cancel` | Carrier-accreting 2-round user-paid Bitcoin Layer 1 withdrawal. |
| `POST /station/v1/pocket/withdraw/sponsored` | Opt-in 1-round zero-BTC Bitcoin Layer 1 withdrawal (miner fee paid in `nahs`). |
| `POST /station/v1/channel/open/presign` · `.../inbound` · `.../confirm` · `.../cancel` | Single-funded and shared-funding (upfront receiving-room) 2-of-2 Taproot account opens. |
| `POST /station/v1/channel/session` · `.../pay` · `.../refill` | Zero-nonce-reuse MuSig2 session creation, instant 2-of-2-to-Pocket payments, and 0-fee Pocket refills. |
| `POST /station/v1/channel/htlc/add` · `.../htlc/resolve` | 2-of-2 locked-payment forwarding, unlock-code claims, and anti-jamming releases/refunds. |
| `POST /station/v1/channel/close` · `.../refund` · `.../backups` | 0-delay fee-bumpable mutual Bitcoin close, address-scoped `+150-sat` RBF-capable unactivated deposit refund, and signed recovery kit export. |

---

## 11. Immutable Consensus Invariants & Genesis Reference

* **Protocol & Backup Format:** `STATION_VERSION = "8.0"`, `PROTOCOL_TAG_V = "v80"`, `SQLITE_SCHEMA_VERSION = 800`, `SEALED_BACKUP_MAGIC = b"NAHBKP80"`.
* **2-of-2 Taproot KeyAgg Convention:** `musig2_key_agg(pk_a32, pk_b32)` sorts the two 32-byte x-only Taproot keys (`p0 < p1`, lifted with even Y via `lift_x`) and computes `L = tagged_hash("KeyAgg list", p0, p1)`, `c0 = int(tagged_hash("KeyAgg coefficient", L, p0)) mod n`, and `c1 = 1` over the 32-byte x-only key bytes directly.
* **Hard Safety Floors:** `MIN_L1_CONFIRMATIONS = 3`, `VAULT_EMERGENCY_SATS = 50,000` (hard plain-BTC operational floor), `INTERNAL_CARRIER_SATS = 330`, `EXTERNAL_CARRIER_SATS = 546`, `P2A_ANCHOR_SATS = 240`, `TRUC_TX_VERSION = 3`, `CSV_EXIT_BLOCKS = 1,008`, `MAX_OP_RETURN_RELAY_BYTES = 83`.
* **Fail-Closed Plain-BTC Guard:** Any Layer 1 output targeted by a `946855:118` Runestone edict or open remainder pointer is unconditionally barred from entering Vault or user `sat_utxos`, ensuring fee fanouts and fee inputs can never burn `nah`.
* **Reserve & Cash Pair:** `BTC` (`sat` / `sats` Layer 1 Proof-of-Work reserve & settlement unit) · `NAH•SOVEREIGN•DIAMOND` (`nah` / `nahs` retail working cash, anchored at Bitcoin Block `946,855`, Transaction `118` · Divisibility: `0` · Inflation: `0%`).
* **Supply Accounting:** Verified directly from Bitcoin block `946,855` (`tx 118`) via `nah_core.py` — `148,300,000,000,000 nahs` created at genesis → `63,000,000,000,000 nahs` permanently immobilized at the Bitcoin Genesis address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` → `85,300,000,000,000 nahs` circulating (`~63T nahs` cold reserve + `~22.3T nahs` Genesis distribution pool & market float).
* **Genesis Floor Reference:** `0.000001 sat/nah` (`1,000,000 nahs = 1 sat` · `100,000,000,000 nahs` standard operator lot = `100,000 sats` / `0.001 BTC`).
* **Live Genesis Station #1:** `https://station.nahkahmotors.com/station/v1/info`
* **Technical Specification & Web Portal:** [Whitepaper & Economic Bounds (Stacker News Archive)](https://stacker.news/items/1622422) · [nahkahmotors.com](https://nahkahmotors.com)

## License

Released under the MIT License.
