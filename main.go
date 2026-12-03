package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/zhangglnuo-art/allswap-addrguard/validator"
)

var version = "dev"

func main() {
	chain := flag.String("chain", "", "Chain symbol (EVM, BTC, SOL, XRP, XLM, ATOM, TON, TRX, SUI, APT, HBAR, EOS)")
	address := flag.String("address", "", "Recipient address to validate")
	memo := flag.String("memo", "", "Optional memo or destination tag")
	reference := flag.String("reference", "", "Optional known recipient address for poisoning comparison")
	jsonOut := flag.Bool("json", false, "Emit JSON output")
	listChains := flag.Bool("list-chains", false, "Print supported chains")
	showVersion := flag.Bool("version", false, "Print CLI version")
	flag.Parse()

	if *showVersion {
		fmt.Printf("allswap-addrguard %s\n", version)
		return
	}
	if *listChains {
		fmt.Println(strings.Join(validator.SupportedChains(), ","))
		return
	}
	if *chain == "" || *address == "" {
		fmt.Fprintln(os.Stderr, "Usage: allswap-addrguard --chain <CHAIN> --address <ADDR> [--memo <MEMO>] [--reference <KNOWN_ADDR>] [--json]")
		os.Exit(2)
	}

	res := validator.Validate(*chain, *address, *memo, *reference)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else {
		fmt.Printf("[%s] valid=%v format=%q", res.Chain, res.Valid, res.Format)
		if res.Error != "" {
			fmt.Printf(" error=%q", res.Error)
		}
		if len(res.Warnings) > 0 {
			fmt.Printf(" warnings=%q", strings.Join(res.Warnings, "; "))
		}
		fmt.Println()
	}

	if !res.Valid {
		os.Exit(1)
	}
}
