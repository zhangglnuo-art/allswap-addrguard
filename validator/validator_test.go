package validator

import "testing"

func TestValidateAddresses(t *testing.T) {
	cases := []struct {
		name      string
		chain     string
		address   string
		memo      string
		reference string
		wantValid bool
		wantPois  bool
	}{
		{"EVM valid EIP-55", "EVM", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "", "", true, false},
		{"EVM invalid checksum", "EVM", "0x5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed", "", "", false, false},
		{"BTC P2PKH valid", "BTC", "12ZEw5Hcv1hTb6YUQJ69y1V7uhcoDz92PH", "", "", true, false},
		{"BTC Bech32 valid", "BTC", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "", "", true, false},
		{"BTC Bech32 bad checksum", "BTC", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", "", "", false, false},
		{"SOL valid", "SOL", "11111111111111111111111111111111", "", "", true, false},
		{"XRP valid with tag", "XRP", "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe", "104729", "", true, false},
		{"XRP invalid non-numeric tag", "XRP", "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe", "abc", "", false, false},
		{"XLM valid StrKey", "XLM", "GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H", "invoice-42", "", true, false},
		{"XLM bad CRC16", "XLM", "GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2X", "", "", false, false},
		{"XLM memo >28 bytes", "XLM", "GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H", "012345678901234567890123456789", "", false, false},
		{"TON raw valid", "TON", "0:a3935861f79daf59a13d6d182e1640210c02f98e3df18fd74b8f5442cde19e3c", "", "", true, false},
		{"TRX valid", "TRX", "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL", "", "", true, false},
		{"SUI valid", "SUI", "0x0000000000000000000000000000000000000000000000000000000000000002", "", "", true, false},
		{"HBAR valid", "HBAR", "0.0.98", "deposit-1", "", true, false},
		{"EOS valid", "EOS", "binancecold1", "1001", "", true, false},
		{"Poisoning match", "EVM", "0x5aAeb6000000000000000000000000000000eAed", "", "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed", false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Validate(tc.chain, tc.address, tc.memo, tc.reference)
			if got.Valid != tc.wantValid {
				t.Fatalf("Validate(%s, %s) valid=%v, want %v (err=%s)", tc.chain, tc.address, got.Valid, tc.wantValid, got.Error)
			}
			if got.PoisoningSuspect != tc.wantPois {
				t.Fatalf("poisoning=%v, want %v", got.PoisoningSuspect, tc.wantPois)
			}
		})
	}
}
