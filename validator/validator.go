package validator

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

const (
	btcAlphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	xrpAlphabet = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
	bechCharset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
)

// Result describes deterministic address, memo, and poisoning verification outcome.
type Result struct {
	Valid             bool     `json:"valid"`
	Chain             string   `json:"chain"`
	Address           string   `json:"address"`
	Format            string   `json:"format"`
	MemoRequiredHint  bool     `json:"memo_required_hint"`
	MemoValid         bool     `json:"memo_valid"`
	MemoProvided      bool     `json:"memo_provided"`
	PoisoningSuspect  bool     `json:"poisoning_suspect"`
	Warnings          []string `json:"warnings,omitempty"`
	Error             string   `json:"error,omitempty"`
}

// SupportedChains returns all 12 supported deterministic validation families.
func SupportedChains() []string {
	return []string{"EVM", "BTC", "SOL", "XRP", "XLM", "ATOM", "TON", "TRX", "SUI", "APT", "HBAR", "EOS"}
}

// Validate runs deterministic syntax, checksum, memo, and optional poisoning verification.
func Validate(chain, address, memo, reference string) Result {
	c := normalizeChain(chain)
	addr := strings.TrimSpace(address)
	res := Result{
		Chain:        c,
		Address:      addr,
		MemoProvided: strings.TrimSpace(memo) != "",
		MemoValid:    true,
	}

	if addr == "" {
		res.Error = "address is required"
		return res
	}

	var ok bool
	var format, errMsg string

	switch c {
	case "EVM":
		ok, format, errMsg = validateEVM(addr)
	case "BTC":
		ok, format, errMsg = validateBTC(addr)
	case "SOL":
		ok, format, errMsg = validateSOL(addr)
	case "XRP":
		ok, format, errMsg = validateXRP(addr)
		res.MemoRequiredHint = true
	case "XLM":
		ok, format, errMsg = validateXLM(addr)
		res.MemoRequiredHint = true
	case "ATOM":
		ok, format, errMsg = validateATOM(addr)
		res.MemoRequiredHint = true
	case "TON":
		ok, format, errMsg = validateTON(addr)
		res.MemoRequiredHint = true
	case "TRX":
		ok, format, errMsg = validateTRX(addr)
	case "SUI", "APT":
		ok, format, errMsg = validateMoveHex(c, addr)
	case "HBAR":
		ok, format, errMsg = validateHBAR(addr)
		res.MemoRequiredHint = true
	case "EOS":
		ok, format, errMsg = validateEOS(addr)
		res.MemoRequiredHint = true
	default:
		res.Error = fmt.Sprintf("unsupported chain %q", chain)
		return res
	}

	res.Valid = ok
	res.Format = format
	res.Error = errMsg

	if ok && res.MemoProvided {
		mOK, mWarn := validateMemo(c, strings.TrimSpace(memo))
		res.MemoValid = mOK
		if !mOK {
			res.Valid = false
			res.Error = mWarn
		}
	} else if ok && res.MemoRequiredHint && !res.MemoProvided {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%s custodial deposits typically require a Destination Tag or Memo", c))
	}

	if strings.TrimSpace(reference) != "" && addr != strings.TrimSpace(reference) {
		if detectPoisoning(addr, strings.TrimSpace(reference)) {
			res.PoisoningSuspect = true
			res.Warnings = append(res.Warnings, "address closely resembles reference prefix/suffix (possible address poisoning)")
		}
	}

	return res
}

func normalizeChain(chain string) string {
	switch strings.ToUpper(strings.TrimSpace(chain)) {
	case "ETH", "ERC20", "BSC", "ARB", "OP", "BASE", "MATIC", "POLYGON", "AVAX", "LINEA", "INK":
		return "EVM"
	case "BITCOIN":
		return "BTC"
	case "SOLANA":
		return "SOL"
	case "RIPPLE":
		return "XRP"
	case "STELLAR":
		return "XLM"
	case "COSMOS":
		return "ATOM"
	case "TRON":
		return "TRX"
	case "APTOS":
		return "APT"
	case "HEDERA":
		return "HBAR"
	default:
		return strings.ToUpper(strings.TrimSpace(chain))
	}
}

func validateEVM(addr string) (bool, string, string) {
	if len(addr) != 42 || !strings.HasPrefix(addr, "0x") {
		return false, "", "EVM address must be 0x followed by 40 hex characters"
	}
	hexPart := addr[2:]
	if _, err := hex.DecodeString(hexPart); err != nil {
		return false, "", "EVM address contains invalid hex characters"
	}
	lower := strings.ToLower(hexPart)
	upper := strings.ToUpper(hexPart)
	if hexPart == lower || hexPart == upper {
		return true, "EVM hex (non-checksummed)", ""
	}
	expected := eip55Checksum(lower)
	if hexPart != expected {
		return false, "", "invalid EIP-55 mixed-case checksum"
	}
	return true, "EIP-55 checksummed", ""
}

func eip55Checksum(lowerHex string) string {
	h := keccak256([]byte(lowerHex))
	var b strings.Builder
	b.Grow(len(lowerHex))
	for i := 0; i < len(lowerHex); i++ {
		c := lowerHex[i]
		if c >= '0' && c <= '9' {
			b.WriteByte(c)
			continue
		}
		nibble := (h[i/2] >> (4 * (1 - (i % 2)))) & 0x0f
		if nibble >= 8 {
			b.WriteByte(c - 'a' + 'A')
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func validateBTC(addr string) (bool, string, string) {
	if strings.HasPrefix(strings.ToLower(addr), "bc1") || strings.HasPrefix(strings.ToLower(addr), "tb1") {
		if addr != strings.ToLower(addr) && addr != strings.ToUpper(addr) {
			return false, "", "Bech32 address must not mix case"
		}
		hrp, data, spec, err := bech32Decode(strings.ToLower(addr))
		if err != nil {
			return false, "", err.Error()
		}
		if (hrp != "bc" && hrp != "tb") || len(data) < 1 {
			return false, "", "invalid Bitcoin Bech32 HRP or empty witness"
		}
		witVer := data[0]
		if witVer > 16 {
			return false, "", "invalid witness version"
		}
		if (witVer == 0 && spec != "bech32") || (witVer != 0 && spec != "bech32m") {
			return false, "", "mismatched Bech32/Bech32m encoding for witness version"
		}
		prog, err := convertBits(data[1:], 5, 8, false)
		if err != nil || len(prog) < 2 || len(prog) > 40 {
			return false, "", "invalid witness program length"
		}
		if witVer == 0 && len(prog) != 20 && len(prog) != 32 {
			return false, "", "witness v0 program must be 20 or 32 bytes"
		}
		return true, strings.ToUpper(spec) + fmt.Sprintf(" (v%d)", witVer), ""
	}
	raw, err := base58DecodeCheck(addr, btcAlphabet)
	if err != nil {
		return false, "", err.Error()
	}
	if len(raw) != 21 || (raw[0] != 0x00 && raw[0] != 0x05 && raw[0] != 0x6f && raw[0] != 0xc4) {
		return false, "", "invalid Bitcoin Base58Check version or payload length"
	}
	return true, "Base58Check", ""
}

func validateSOL(addr string) (bool, string, string) {
	if len(addr) < 32 || len(addr) > 44 {
		return false, "", "Solana address length must be between 32 and 44 Base58 chars"
	}
	raw, err := base58Decode(addr, btcAlphabet)
	if err != nil || len(raw) != 32 {
		return false, "", "Solana address must decode to 32 bytes"
	}
	return true, "Base58 Ed25519 (32 bytes)", ""
}

func validateXRP(addr string) (bool, string, string) {
	if !strings.HasPrefix(addr, "r") {
		return false, "", "XRP classic address must start with 'r'"
	}
	raw, err := base58DecodeCheck(addr, xrpAlphabet)
	if err != nil {
		return false, "", err.Error()
	}
	if len(raw) != 21 || raw[0] != 0x00 {
		return false, "", "invalid XRP Base58Check payload"
	}
	return true, "Ripple Base58Check", ""
}

func validateXLM(addr string) (bool, string, string) {
	if len(addr) != 56 && len(addr) != 69 {
		return false, "", "Stellar StrKey length must be 56 (G/C) or 69 (M)"
	}
	if addr[0] != 'G' && addr[0] != 'M' && addr[0] != 'C' {
		return false, "", "Stellar StrKey must start with G, M, or C"
	}
	raw, err := decodeBase32NoPad(addr)
	if err != nil || len(raw) < 5 {
		return false, "", "invalid Stellar Base32 encoding"
	}
	payload := raw[:len(raw)-2]
	gotCRC := uint16(raw[len(raw)-2]) | (uint16(raw[len(raw)-1]) << 8)
	if crc16XModem(payload) != gotCRC {
		return false, "", "invalid Stellar CRC16-XModem checksum"
	}
	return true, fmt.Sprintf("StrKey (%c)", addr[0]), ""
}

func validateATOM(addr string) (bool, string, string) {
	if addr != strings.ToLower(addr) {
		return false, "", "Cosmos Bech32 address must be lowercase"
	}
	hrp, data, spec, err := bech32Decode(addr)
	if err != nil || spec != "bech32" || hrp != "cosmos" {
		return false, "", "invalid Cosmos Bech32 address or HRP"
	}
	prog, err := convertBits(data, 5, 8, false)
	if err != nil || len(prog) != 20 {
		return false, "", "invalid Cosmos account payload length"
	}
	return true, "Cosmos Bech32", ""
}

func validateTON(addr string) (bool, string, string) {
	if len(addr) == 48 && (strings.HasPrefix(addr, "EQ") || strings.HasPrefix(addr, "UQ") || strings.HasPrefix(addr, "kQ") || strings.HasPrefix(addr, "0Q")) {
		raw, err := base64.RawURLEncoding.DecodeString(addr)
		if err != nil {
			raw, err = base64.StdEncoding.DecodeString(addr)
		}
		if err != nil || len(raw) != 36 {
			return false, "", "invalid TON user-friendly base64 payload"
		}
		want := crc16XModem(raw[:34])
		got := (uint16(raw[34]) << 8) | uint16(raw[35])
		if want != got {
			return false, "", "invalid TON CRC16-XModem checksum"
		}
		return true, "TON Base64url CRC16", ""
	}
	parts := strings.Split(addr, ":")
	if len(parts) == 2 && (parts[0] == "0" || parts[0] == "-1") && len(parts[1]) == 64 {
		if _, err := hex.DecodeString(parts[1]); err == nil {
			return true, "TON raw workchain:hash", ""
		}
	}
	return false, "", "invalid TON user-friendly or raw address"
}

func validateTRX(addr string) (bool, string, string) {
	if !strings.HasPrefix(addr, "T") {
		return false, "", "Tron address must start with 'T'"
	}
	raw, err := base58DecodeCheck(addr, btcAlphabet)
	if err != nil {
		return false, "", err.Error()
	}
	if len(raw) != 21 || raw[0] != 0x41 {
		return false, "", "invalid Tron Base58Check prefix or payload length"
	}
	return true, "Tron Base58Check (0x41)", ""
}

func validateMoveHex(chain, addr string) (bool, string, string) {
	if !strings.HasPrefix(addr, "0x") || len(addr) != 66 {
		return false, "", chain + " address must be 0x followed by 64 hex characters"
	}
	if _, err := hex.DecodeString(addr[2:]); err != nil {
		return false, "", chain + " address contains invalid hex characters"
	}
	return true, chain + " 32-byte hex", ""
}

func validateHBAR(addr string) (bool, string, string) {
	parts := strings.Split(addr, ".")
	if len(parts) != 3 {
		return false, "", "Hedera account ID must have shard.realm.num format"
	}
	for _, p := range parts {
		if p == "" {
			return false, "", "empty Hedera account segment"
		}
		if _, err := strconv.ParseUint(p, 10, 64); err != nil {
			return false, "", "invalid numeric segment in Hedera account ID"
		}
	}
	return true, "Hedera shard.realm.num", ""
}

func validateEOS(addr string) (bool, string, string) {
	if len(addr) == 0 || len(addr) > 12 {
		return false, "", "EOS account name length must be 1..12"
	}
	for i := 0; i < len(addr); i++ {
		c := addr[i]
		valid := (c >= 'a' && c <= 'z') || (c >= '1' && c <= '5') || c == '.'
		if !valid {
			return false, "", "EOS account name may only contain a-z, 1-5, or '.'"
		}
	}
	if addr[0] == '.' || addr[len(addr)-1] == '.' {
		return false, "", "EOS account name cannot start or end with '.'"
	}
	return true, "EOS account name", ""
}

func validateMemo(chain, memo string) (bool, string) {
	switch chain {
	case "XRP":
		v, err := strconv.ParseUint(memo, 10, 32)
		if err != nil || fmt.Sprintf("%d", v) != memo {
			return false, "XRP Destination Tag must be an unsigned 32-bit integer (0..4294967295)"
		}
	case "XLM":
		if len([]byte(memo)) > 28 {
			return false, "Stellar text memo exceeds 28 UTF-8 bytes"
		}
	case "EOS":
		if len([]byte(memo)) > 256 {
			return false, "EOS memo exceeds 256 bytes"
		}
	}
	return true, ""
}

func detectPoisoning(candidate, reference string) bool {
	if len(candidate) < 12 || len(reference) < 12 {
		return false
	}
	pref := 4
	suff := 4
	if strings.HasPrefix(candidate, "0x") && strings.HasPrefix(reference, "0x") {
		pref = 6
	}
	if len(candidate) < pref+suff || len(reference) < pref+suff {
		return false
	}
	samePref := strings.EqualFold(candidate[:pref], reference[:pref])
	sameSuff := strings.EqualFold(candidate[len(candidate)-suff:], reference[len(reference)-suff:])
	return samePref && sameSuff
}

func base58Decode(s, alphabet string) ([]byte, error) {
	var idx [256]int
	for i := range idx {
		idx[i] = -1
	}
	for i := 0; i < len(alphabet); i++ {
		idx[alphabet[i]] = i
	}
	out := []byte{0}
	for i := 0; i < len(s); i++ {
		c := idx[s[i]]
		if c < 0 {
			return nil, fmt.Errorf("invalid Base58 character %q", s[i])
		}
		carry := c
		for j := len(out) - 1; j >= 0; j-- {
			carry += int(out[j]) * 58
			out[j] = byte(carry & 0xff)
			carry >>= 8
		}
		for carry > 0 {
			out = append([]byte{byte(carry & 0xff)}, out...)
			carry >>= 8
		}
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == alphabet[0] {
		zeros++
	}
	trim := 0
	for trim < len(out) && out[trim] == 0 {
		trim++
	}
	res := make([]byte, zeros+len(out)-trim)
	copy(res[zeros:], out[trim:])
	return res, nil
}

func base58DecodeCheck(s, alphabet string) ([]byte, error) {
	raw, err := base58Decode(s, alphabet)
	if err != nil || len(raw) < 5 {
		return nil, fmt.Errorf("invalid Base58Check payload")
	}
	payload := raw[:len(raw)-4]
	sum := raw[len(raw)-4:]
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	for i := 0; i < 4; i++ {
		if sum[i] != h2[i] {
			return nil, fmt.Errorf("Base58Check checksum mismatch")
		}
	}
	return payload, nil
}

func decodeBase32NoPad(s string) ([]byte, error) {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var buf uint32
	var bits uint
	out := make([]byte, 0, len(s)*5/8)
	for i := 0; i < len(s); i++ {
		v := strings.IndexByte(alpha, s[i])
		if v < 0 {
			return nil, fmt.Errorf("invalid Base32 character")
		}
		buf = (buf << 5) | uint32(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte((buf>>bits)&0xff))
		}
	}
	return out, nil
}

func crc16XModem(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>i)&1 != 0 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32Decode(s string) (string, []byte, string, error) {
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) || len(s) > 90 {
		return "", nil, "", fmt.Errorf("invalid Bech32 length or separator")
	}
	hrp := s[:pos]
	data := make([]byte, 0, len(s)-pos-1)
	for i := pos + 1; i < len(s); i++ {
		idx := strings.IndexByte(bechCharset, s[i])
		if idx < 0 {
			return "", nil, "", fmt.Errorf("invalid Bech32 data character")
		}
		data = append(data, byte(idx))
	}
	pm := bech32Polymod(append(bech32HRPExpand(hrp), data...))
	switch pm {
	case 1:
		return hrp, data[:len(data)-6], "bech32", nil
	case 0x2bc830a3:
		return hrp, data[:len(data)-6], "bech32m", nil
	default:
		return "", nil, "", fmt.Errorf("Bech32 checksum mismatch")
	}
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	acc := 0
	bits := uint(0)
	maxv := (1 << toBits) - 1
	out := make([]byte, 0)
	for _, value := range data {
		acc = (acc << fromBits) | int(value)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, fmt.Errorf("invalid bit conversion padding")
	}
	return out, nil
}

// keccak256 implements standard Keccak-256 (pre-NIST FIPS-202 padding 0x01) for EIP-55.
func keccak256(msg []byte) [32]byte {
	var state [25]uint64
	const rate = 136

	padded := make([]byte, len(msg), ((len(msg)/rate)+1)*rate)
	copy(padded, msg)
	rem := rate - (len(msg) % rate)
	if rem == 1 {
		padded = append(padded, 0x81)
	} else {
		padded = append(padded, 0x01)
		for i := 0; i < rem-2; i++ {
			padded = append(padded, 0x00)
		}
		padded = append(padded, 0x80)
	}

	for off := 0; off < len(padded); off += rate {
		for i := 0; i < rate/8; i++ {
			var v uint64
			for b := 0; b < 8; b++ {
				v |= uint64(padded[off+i*8+b]) << (8 * b)
			}
			state[i] ^= v
		}
		keccakF1600(&state)
	}

	var out [32]byte
	for i := 0; i < 4; i++ {
		for b := 0; b < 8; b++ {
			out[i*8+b] = byte(state[i] >> (8 * b))
		}
	}
	return out
}

func keccakF1600(a *[25]uint64) {
	rc := [24]uint64{
		0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
		0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
		0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
		0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
		0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
		0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
	}
	rotc := [24]uint{1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44}
	piln := [24]int{10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1}

	for round := 0; round < 24; round++ {
		var bc [5]uint64
		for i := 0; i < 5; i++ {
			bc[i] = a[i] ^ a[i+5] ^ a[i+10] ^ a[i+15] ^ a[i+20]
		}
		for i := 0; i < 5; i++ {
			t := bc[(i+4)%5] ^ ((bc[(i+1)%5] << 1) | (bc[(i+1)%5] >> 63))
			for j := 0; j < 25; j += 5 {
				a[j+i] ^= t
			}
		}
		t := a[1]
		for i := 0; i < 24; i++ {
			j := piln[i]
			bc[0] = a[j]
			r := rotc[i]
			a[j] = (t << r) | (t >> (64 - r))
			t = bc[0]
		}
		for j := 0; j < 25; j += 5 {
			for i := 0; i < 5; i++ {
				bc[i] = a[j+i]
			}
			for i := 0; i < 5; i++ {
				a[j+i] ^= (^bc[(i+1)%5]) & bc[(i+2)%5]
			}
		}
		a[0] ^= rc[round]
	}
}
