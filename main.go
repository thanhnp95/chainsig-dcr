//go:build js && wasm

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"syscall/js"

	"github.com/decred/dcrd/chaincfg/chainhash"
	chaincfg "github.com/decred/dcrd/chaincfg/v3"
	"github.com/decred/dcrd/txscript/v4"
	"github.com/decred/dcrd/txscript/v4/stdaddr"
	"github.com/decred/dcrd/wire"
)

type getScriptReq struct {
	Address string `json:"address"`
	Network string `json:"network"`
}

type applySigsReq struct {
	UnsignedTxHex string   `json:"unsignedTxHex"`
	Signatures    []string `json:"signatures"` // hex-encoded 64-byte raw sig
}

// =======================
//  Helpers & types
// =======================

func jsError(err error) js.Value {
	return js.ValueOf(map[string]interface{}{"error": err.Error()})
}

func getNetParams(network string) (*chaincfg.Params, stdaddr.AddressParams) {
	var netParams *chaincfg.Params

	switch network {
	case "mainnet":
		netParams = chaincfg.MainNetParams()
	case "testnet":
		netParams = chaincfg.TestNet3Params()
	default:
		netParams = chaincfg.MainNetParams()
	}

	// V0 = script version 0
	addrParams := stdaddr.AddressParamsV0(netParams)
	return netParams, addrParams
}

type deriveAddressReq struct {
	PubKeyHex string `json:"pubKeyHex"`
	Network   string `json:"network"`
}

type buildInput struct {
	Txid         string `json:"txid"`
	Vout         uint32 `json:"vout"`
	Value        int64  `json:"value"`        // atoms
	ScriptPubKey string `json:"scriptPubKey"` // hex of scriptPubKey UTXO
}

type buildOutput struct {
	Address string `json:"address"` // Ds... / Ts...
	Value   int64  `json:"value"`   // atoms
}

type buildUnsignedTxReq struct {
	Inputs   []buildInput  `json:"inputs"`
	Outputs  []buildOutput `json:"outputs"`
	LockTime uint32        `json:"lockTime"`
	Expiry   uint32        `json:"expiry"`
	Network  string        `json:"network"`
}

// =======================
//  deriveAddress wrapper
// =======================
//
// Input:  { pubKeyHex, network }
// Output: { address } or { error: ... }

func deriveAddressWrapper(this js.Value, args []js.Value) interface{} {
	if len(args) != 1 {
		return js.ValueOf(map[string]interface{}{"error": "expected 1 arg (json)"})
	}

	var req deriveAddressReq
	if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
		return jsError(err)
	}

	_, addrParams := getNetParams(req.Network)

	pubKeyBytes, err := hex.DecodeString(req.PubKeyHex)
	if err != nil {
		return jsError(err)
	}

	// Create pubkey secp256k1 ECDSA address version 0
	pubKeyAddr, err := stdaddr.NewAddressPubKeyEcdsaSecp256k1V0Raw(pubKeyBytes, addrParams)
	if err != nil {
		return jsError(err)
	}

	// Get P2PKH addr from pubkey
	p2pkh := pubKeyAddr.AddressPubKeyHash()

	return js.ValueOf(map[string]interface{}{
		"address": p2pkh.String(), // Ds... or Ts...
	})
}

// =======================
//  buildUnsignedTx wrapper
// =======================
//
// Input:  buildUnsignedTxReq JSON
// Output: { unsignedTxHex, hashesToSign[] } or { error: ... }

func buildUnsignedTxWrapper(this js.Value, args []js.Value) interface{} {
	if len(args) != 1 {
		return js.ValueOf(`{"error":"expected 1 arg (json)"}`)
	}

	var req buildUnsignedTxReq
	if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
		return js.ValueOf(`{"error":"` + err.Error() + `"}`)
	}

	_, addrParams := getNetParams(req.Network)

	msgTx := wire.NewMsgTx()
	msgTx.Version = wire.TxVersion
	msgTx.LockTime = req.LockTime
	msgTx.Expiry = req.Expiry

	// ---------- INPUTS ----------
	for _, in := range req.Inputs {
		h, err := chainhash.NewHashFromStr(in.Txid)
		if err != nil {
			return js.ValueOf(`{"error":"` + err.Error() + `"}`)
		}

		outPoint := wire.NewOutPoint(h, in.Vout, wire.TxTreeRegular)
		txIn := wire.NewTxIn(outPoint, in.Value, nil)
		msgTx.AddTxIn(txIn)
	}

	// ---------- OUTPUTS ----------
	for _, out := range req.Outputs {
		addr, err := stdaddr.DecodeAddressV0(out.Address, addrParams)
		if err != nil {
			return js.ValueOf(`{"error":"` + err.Error() + `"}`)
		}

		scriptVersion, pkScript := addr.PaymentScript()

		txOut := wire.NewTxOut(out.Value, pkScript)
		txOut.Version = scriptVersion

		msgTx.AddTxOut(txOut)
	}

	// ---------- HASHES ----------
	hashes := make([]string, len(msgTx.TxIn))

	for i := range msgTx.TxIn {
		pkScriptBytes, err := hex.DecodeString(req.Inputs[i].ScriptPubKey)
		if err != nil {
			return js.ValueOf(`{"error":"` + err.Error() + `"}`)
		}

		sigHash, err := txscript.CalcSignatureHash(
			pkScriptBytes,
			txscript.SigHashAll,
			msgTx,
			i,
			nil,
		)
		if err != nil {
			return js.ValueOf(`{"error":"` + err.Error() + `"}`)
		}

		hashes[i] = hex.EncodeToString(sigHash)
	}

	var buf bytes.Buffer
	if err := msgTx.Serialize(&buf); err != nil {
		return js.ValueOf(`{"error":"` + err.Error() + `"}`)
	}

	result := map[string]interface{}{
		"unsignedTxHex": hex.EncodeToString(buf.Bytes()),
		"hashesToSign":  hashes,
	}

	jsonBytes, _ := json.Marshal(result)
	return js.ValueOf(string(jsonBytes))
}

func getPkScriptWrapper(this js.Value, args []js.Value) interface{} {
	if len(args) != 1 {
		return js.ValueOf(map[string]interface{}{"error": "expected 1 arg"})
	}

	var req getScriptReq
	if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
		return jsError(err)
	}

	_, addrParams := getNetParams(req.Network)

	addr, err := stdaddr.DecodeAddressV0(req.Address, addrParams)
	if err != nil {
		return jsError(err)
	}

	scriptVersion, pkScript := addr.PaymentScript()

	return js.ValueOf(map[string]interface{}{
		"scriptVersion": scriptVersion,
		"scriptPubKey":  hex.EncodeToString(pkScript),
	})
}

func applySignaturesWrapper(this js.Value, args []js.Value) interface{} {
	if len(args) != 1 {
		return jsError(fmt.Errorf("expected 1 arg"))
	}

	var req applySigsReq
	if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
		return jsError(err)
	}

	raw, err := hex.DecodeString(req.UnsignedTxHex)
	if err != nil {
		return jsError(err)
	}

	msgTx := wire.NewMsgTx()
	if err := msgTx.Deserialize(bytes.NewReader(raw)); err != nil {
		return jsError(err)
	}

	if len(req.Signatures) != len(msgTx.TxIn) {
		return jsError(fmt.Errorf("signature count mismatch"))
	}

	for i := range msgTx.TxIn {
		sigBytes, err := hex.DecodeString(req.Signatures[i])
		if err != nil {
			return jsError(err)
		}

		// Build scriptSig (Decred scriptSig = push sig + push pubkey)
		sigScript := txscript.NewScriptBuilder()
		sigScript.AddData(sigBytes)

		// You ALSO need pubkey — so inside unsignedTx you must embed pubkey or pass it externally.
		// For now, assume pubkey is inside Signature (R|S|V not needed in Decred)
		// Probably you must pass pubkey from TS also!
		// Example:
		// sigScript.AddData(pubkeyBytes)

		finalSigScript, _ := sigScript.Script()
		msgTx.TxIn[i].SignatureScript = finalSigScript
	}

	var buf bytes.Buffer
	msgTx.Serialize(&buf)

	return js.ValueOf(map[string]any{
		"signedTxHex": hex.EncodeToString(buf.Bytes()),
	})
}

// =======================
//  main: export to JS
// =======================

func main() {
	// Create module objects
	module := map[string]interface{}{
		"deriveAddress":   js.FuncOf(deriveAddressWrapper),
		"buildUnsignedTx": js.FuncOf(buildUnsignedTxWrapper),
		"getPkScript":     js.FuncOf(getPkScriptWrapper),
		"applySignatures": js.FuncOf(applySignaturesWrapper),
	}

	// Export by module type: globalThis.decredWasm
	js.Global().Set("decredWasm", js.ValueOf(module))

	// export each func
	js.Global().Set("dcr_deriveAddress", module["deriveAddress"])
	js.Global().Set("dcr_buildUnsignedTx", module["buildUnsignedTx"])
	js.Global().Set("dcr_getPkScript", module["getPkScript"])
	js.Global().Set("dcr_applySignatures", module["applySignatures"])

	// block forever
	select {}
}
