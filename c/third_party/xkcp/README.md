# Vendored Keccak-p[1600] cores (ARMv8 SHA3 instructions)

Two assembly files, copied unmodified from the eXtended Keccak Code Package:

| File | XKCP path | SHA-256 |
| --- | --- | --- |
| `KeccakP-1600-x1-v84a-asm.s` | `lib/low/KeccakP-1600/ARMv8A-SHA3/` | `c92db563ef0934738cdc8a5a555eaafd5083ec47023a1d087544f0842cbf6f18` |
| `KeccakP-1600-times2-x2-v84a-asm.s` | `lib/low/KeccakP-1600-times2/ARMv8A/` | `73d112ed3023c5221e5f8ccde6eb3f49c8a9b158331a52468fd4235275c219e9` |

Source: https://github.com/XKCP/XKCP, commit
`d789b57c26dd7d5f628f7527c2bd006bc33b6a93` (2026-11-20).

Both are 24-round Keccak-p[1600] permutations using the ARMv8.4-A SHA3
instructions (EOR3, RAX1, XAR, BCAX), from mlkem-native (Becker and Kannwischer,
"Hybrid scalar/vector implementations of Keccak and SPHINCS+ on AArch64",
https://eprint.iacr.org/2022/1243):

- `KeccakP1600_v84a_permute24(uint64_t state[25], const uint64_t rc[24])`: one
  state in the standard lane order.
- `KeccakP1600times2_v84a_permute24(void *lanes, const uint64_t rc[24])`: two
  states interleaved lane by lane (`lanes[2*i + k]` is lane `i` of state `k`).

They assemble to nothing unless `__ARM_FEATURE_SHA3` is defined
(`-march=armv8.2-a+sha3`). `../../fips202.c` calls them when built with
`make KECCAK=armv8-sha3`; the default build uses the portable C permutation.

## License

The files are licensed `Apache-2.0 OR ISC OR MIT` (SPDX headers in each file).
This project uses them under the MIT license, reproduced in `LICENSE-MIT`.
