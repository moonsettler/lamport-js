# lamport-js

Repository for Lamport signature experiments.
# Lamport-js — Compact Merkle-backed Lamport signatures (CashVM / BCH)

This repository implements a compact Lamport-style signature scheme designed to produce Merkle proofs compatible with a CashVM-style verification script. The signer builds 20 independent 256-leaf Merkle trees (one per byte of a 20-byte HASH160 envelope) and packs the per-tree authentication paths into a single signature blob.

## Overview

- **Purpose:** Prove a 20-byte `HASH160(message)` (the "envelope") against a single public root while keeping per-tree signatures packed and verifiable by a stack-based CashVM script.
- **High level:** For each of 20 trees, compute a 256-leaf Merkle tree from derived private children. To sign an envelope, take one leaf per tree (index = envelope[t]) and include the 8 sibling hashes, a 16-byte preimage and a control byte. The 20 per-tree blocks are concatenated into a 3540-byte signature.

Files of interest:
- `js/lamport.js` — core implementation (tree construction, signing, debug helpers)
- `js/script.js` — (CashVM/script related helpers, if present)
- `index.js` — UI glue (generate keys, compute signature) used by the demo `index.html`

## Key generation (public key/root)

- **Input:** 32-byte secret (hex), used as BIP32 seed.
- **Derivation:** `bitcoinjs.bip32.fromSeed(seed)` → derive hardened node at index `69420`; then derive `sigHashLen` child nodes (default `20`).
- **Per-tree construction:** For each child (tree t):
	- For each leaf index `i` in `0..255` derive `child.deriveHardened(i).privateKey`.
	- Compute `fullPreImage = HASH160(child.privateKey)` (20 bytes).
	- Truncate to 16 bytes: `preImage = fullPreImage.slice(0,16)` (this reduction is applied during tree construction; verification must use the same truncation).
	- Compute leaf hash: `leafHash = HASH160(op_cat(index_byte, preImage))` (index byte concatenated before preimage in this implementation).
	- Parent nodes: `parent = HASH160(op_cat(left.value, right.value))`.
- **Combined root (Lamport public key):** concatenate per-tree roots in the implemented order and then `publicKey = HASH256(root)`.

## Message envelope

- Instead of signing raw messages, the signer signs a 20-byte `HASH160(message)` called the *envelope*.
- Each tree `t` uses one byte of the envelope: `leafIndex = envelope[t]`.

## Signature structure and serialization

- **Per-tree block (177 bytes):**
	- 8 sibling hashes (20 bytes each) — the Merkle authentication siblings for the leaf.
	- 16-byte leaf preimage (the truncated `preImage`).
	- 1-byte control (the `leafIndex` - used as bitfield by the VM).
- **Packed signature:** 20 × 177 = 3540 bytes.
- **Sibling ordering:**
	- The serialized signature stores siblings reversed (root→leaf) so that when the blob is unpacked into the VM stack the VM sees siblings in the order the merkle-compression loop expects.

## Merkle tree structure
```
Level 0                               [0x2640cfd48b4813f6afa58bb4bc086164b1636c5d]
1           [0x6b11e2839fc04120d0cebc0d22eb7617b3706371]─────┴────┐
Level 1                               [0xad6c1dc9bd246d0fb63c573b23d81ee3af740486]
0                                                       ┌────┴─────[0x75feb194c99d7fb211eee2412a44db6c238c288f]
Level 2                               [0x305ece1bb3fef7927acfa438eed2e7b72114e82b]
0                                                       ┌────┴─────[0xcec49689f2eb7c7816f3981ef30da8e9ddb4bbf7]
Level 3                               [0x8f8511f2f1103e4770b008503087ced769dbb022]
0                                                       ┌────┴─────[0x209d378ef32148527c43977687e293eea9d1ec2b]
Level 4                               [0x6f1db5bb8e7b04d9074417ec8f9e400dd880f36c]
1           [0x0bd64fa1d2c72cd4a10ea41284f6b9fc1c596bc2]─────┴────┐
Level 5                               [0x25f86e94c6255b48f8413641fb55aca6282eb719]
0                                                       ┌────┴─────[0x11540db363204a157adae0268160aadf01f7db2d]
Level 6                               [0x58e25110a479f3f506d1da77914c4862f92fb501]
1           [0x67df3fa55a9df57de10ebf30ae603e1669cdba31]─────┴────┐
Level 7                               [0x14470d95205d355001eb3d2da9dbe44e339ac86d]
1           [0xafb2ae4131c240b73707a83e37dd258a94a36c65]─────┴────┐
Leaf                                  [0x60b9f73d1b28123daac6df9b3067bf52641202d2]
                                                     [0x8b]──┴──[0x752e35288156f247ab079a6b8e839a94]
```

## Control byte and VM semantics

- The control byte is the literal leaf index (0–255). The VM interprets its low bits (LSB-first) as branch selectors while compressing the path. The VM appends a stop bit and shifts until the stop bit is reached, per the CashVM merkle compression snippet.

## Verification (CashVM / script)

The VM verification follows these general steps (the repo includes an ASM snippet used for verification):

1. For a signed tree, the VM will compute the leaf hash using `HASH160(preimage || index)` (order must match signer).
2. The VM runs a merkle compression routine over 8 sibling hashes and the leaf hash using the control byte as a bitfield to decide whether to swap children before hashing. The routine expects siblings on the stack in a specific order — serialization is arranged accordingly.
3. The per-tree root values are combined in the same concatenation order the signer used to compute the global root, then compared to the public key (or its hash).

## Debugging helpers in this repo

- `Lamport.debug_print_lamport_signature_tree(treeIndex, envelope)` — prints one tree in ASM-friendly format with `// root_hash` comment, sibling hashes (`<0x...>`), leaf hash, preimage, and control byte.
- `Lamport.debug_check_merkle_compression(treeIndex, envelope)` — tries candidate concatenation/bit-interpretation rules and reports which combination reproduces the stored tree root.
- `Lamport.debug_print_full_signature(envelope)` — prints all 20 tree blocks and the packed signature hex for easy copy/paste to a VM test harness.

## Important implementation notes and gotchas

- **Truncation:** The 20‑byte `HASH160(child.privateKey)` is truncated to 16 bytes when building the `preImages`. This truncation is part of the public-key computation and must be applied identically during verification.
- **Concatenation order matters:** `op_cat(a,b)` is ordered; leaf construction uses `index||preimage` and parent nodes use `left||right` — verify all stages use the same order.
- **Serialized sibling order vs in-memory order:** The code keeps siblings in leaf→root order for inspection, but serializes them reversed so the unpacking into the VM stack yields the expected processing order.
- **Buffer vs TypedArray:** `Buffer.slice()` may return a view while `Uint8Array.slice()` copies; if you need immutable copies for safety, use `Buffer.from(...)`. 

