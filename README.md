# nah-core

[![nah-core CI](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml/badge.svg)](https://github.com/geminibrc9999/nah-core/actions/workflows/test.yml)

Zero-dependency reference Layer 1 verifier and Stage 1 non-custodial Layer 2 channel engine for **NAH•SOVEREIGN•DIAMOND (`Rune 946855:118`)** — a fixed-supply, zero-decimal retail cash unit on Bitcoin sized to clear everyday commerce around `~3 sats` (`gcd(3, 10) = 1`, `85.3T` circulating integer units, `12.8%` working-cash M1) while preserving the 21M BTC Proof-of-Work reserve cap and settling batched volume onto Layer 1 in satoshis.

---

## Architecture & Implementation Status

| Module | Status | Footprint | Scope |
|---|---|---|---|
| `nah_core.py` | **Live (L1 Verifier v2.2)** | ~575 lines (~150-line core Runestone state machine) | Anchors at etch height `946,855` (`tx 118`) to verify fixed supply, `0` divisibility, and `0%` open-mint terms directly from the on-chain Runestone (zero hardcoded supply constants); verifies raw 80-byte PoW headers and Merkle roots (`CVE-2012-2459` hardened) from Bitcoin Core without `txindex` (`.cookie` & pruned-node compatible); prunes spent outputs past 144 blocks in `< 10 MB` SQLite. |
| `nah_channel.py` | **Stage 1 PoC (Cryptographic Engine)** | ~620 lines (0 external deps) | Pure-Python `secp256k1`, `BIP-340` Schnorr, isolated 2-party `MuSig2`-style partial signing, zero-fee `v3` (`TRUC` / `BIP-431`) asymmetric commitments with Ephemeral Pay-to-Anchor (`P2A`, `0x51024e73`), key-path breach penalty sweeps, 144-block `BIP-342` `OP_CSV` Tapscript unilateral exits, and a pre-signature Runestone (`946855:118`) Cenotaph/burn conservation gate. |

*Note on Stage 1 scope:* `nah_channel.py` verifies elliptic-curve math, Taproot key/script-path witnesses, and wire-ready transaction serialization in memory. Peer-to-peer socket transport, persistent channel storage, and automated mempool watchtowers remain open for contributors below.

---

## Quick Verification (Python 3.8+, Standard Library Only)

```bash
# Run offline L1 raw-block, Merkle, on-chain etching & reorg self-test
python3 nah_core.py --selftest

# Run Stage 1 Taproot, MuSig2, zero-fee P2A & Runestone conservation self-test
python3 nah_channel.py --selftest
```

---

## Open Engineering Problems (Contribution Model)

There is no foundation, dev tax, or bounty committee. Following early Bitcoin practice, independent engineers who verify the math and choose to build non-custodial point-of-sale infrastructure can acquire stake directly on open Layer 1 orderbooks and submit Pull Requests against the open milestones below:

1. **Stage 1.5 — Bitcoin Core 28+ Regtest / Signet Package Harness:** Wire `nah_channel.py` witness serialization (`serialize_witness()`) into automated `submitpackage` tests (`0-fee` `v3` `TRUC` commitment parent + `P2A` CPFP fee-bumping child) against a live `bitcoind -regtest` node.
2. **Stage 2 — `nah-vtxo` Shared UTXO Settlement Tree:** Generalize 2-of-2 off-chain commitments into an Ark-style `N`-party Taproot + Runestone VTXO tree amortizing a single 26-vByte Runestone output across hundreds of retail users with unilateral Layer 1 exit.
3. **Stage 3 — Memory-Safe Rust Port & POS Sweep SDK:** Port `nah_core` and channel/VTXO signing to `rust-bitcoin` + `secp256k1-zkp`, adding automated breach/expiry watchtowers and Submarine/PTLC swaps so merchants can auto-sweep register balances above 5% into cold `sats`.

---

## Protocol Constants & Genesis Reference

* **Asset:** `NAH•SOVEREIGN•DIAMOND` (`Rune ID: 946855:118` · Divisibility: `0` · Open Mint / Inflation: `0%`)
* **Supply Accounting:** Verified directly from block `946,855` (`tx 118`) via `nah_core.py` — `148,300,000,000,000` etched → `63,000,000,000,000` permanently immobilized at Satoshi's Genesis address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` → `85,300,000,000,000` circulating (`~63T` cold reserve + `~22.3T` Genesis distribution pool & market float).
* **Genesis Floor Reference:** `0.000001 sat/nah` (`100,000,000,000 NAH` standard builder lot = `100,000 sats` / `0.001 BTC`)
* **Technical Specification:** [Whitepaper & Economic Bounds (Stacker News Archive)](https://stacker.news/items/1622422) · [nahkahmotors.com](https://nahkahmotors.com)
* **Open L1 PSBT Orderbook:** [Satflow — NAH•SOVEREIGN•DIAMOND](https://www.satflow.com/runes/NAH%E2%80%A2SOVEREIGN%E2%80%A2DIAMOND)

## License

Released under the MIT License.
