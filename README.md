# allswap-addrguard

Zero-dependency MIT-licensed Go CLI and library for deterministic pre-flight verification of multi-chain cryptocurrency addresses, mandatory destination memos/tags, and address-poisoning lookalikes.

Interactive client-side reference tool: https://allswap.io/tools/address-validator

## Supported Chains (12 Families)

- **EVM** (`ETH`, `BASE`, `ARB`, `OP`, `LINEA`, `INK`, `BSC`, `POLYGON`, etc.): EIP-55 Keccak-256 checksum
- **BTC**: Base58Check (`1`/`3`) + Bech32/Bech32m (`bc1q`/`bc1p`)
- **SOL**: Base58 32-byte Ed25519
- **XRP**: Ripple Base58Check + 32-bit Destination Tag check
- **XLM**: Stellar StrKey (`G`/`M`/`C`) CRC16-XModem + 28-byte UTF-8 Memo check
- **ATOM**: Cosmos Bech32 (`cosmos1...`) + memo hint
- **TON**: User-friendly Base64url (`EQ`/`UQ`) CRC16-XModem & raw `workchain:hash`
- **TRX**: Tron Base58Check (`0x41` prefix)
- **SUI / APT**: 32-byte Move hex (`0x` + 64 hex chars)
- **HBAR**: `shard.realm.num` + memo hint
- **EOS**: 1–12 char base32 account name + 256-byte memo check

## Usage

```bash
allswap-addrguard --chain BTC --address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 --json
allswap-addrguard --chain XRP --address rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe --memo 104729
allswap-addrguard --chain EVM --address 0x... --reference 0x...
```

## Releases

Cross-platform binaries for Linux, macOS, and Windows (`amd64` / `arm64`) are built and published with [GoReleaser](https://goreleaser.com).
