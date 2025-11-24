//go:build js && wasm

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"syscall/js"

	"github.com/decred/dcrd/chaincfg/chainhash"
	chaincfg "github.com/decred/dcrd/chaincfg/v3"
	"github.com/decred/dcrd/txscript/v4"
	"github.com/decred/dcrd/txscript/v4/stdaddr"
	"github.com/decred/dcrd/wire"
)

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

// convert R|S from MPC signature to DER encoded signature + sighash byte
func rsToDER(sigBytes []byte) ([]byte, error) {
	if len(sigBytes) != 64 {
		return nil, fmt.Errorf("signature must be 64 bytes R||S, got %d", len(sigBytes))
	}

	r := new(big.Int).SetBytes(sigBytes[:32])
	s := new(big.Int).SetBytes(sigBytes[32:])

	// R,S must be > 0
	if r.Sign() <= 0 || s.Sign() <= 0 {
		return nil, fmt.Errorf("R or S is zero or negative")
	}

	rb := r.Bytes()
	sb := s.Bytes()

	// If high bit set → prepend 0x00 to avoid being interpreted as a negative number
	if rb[0]&0x80 != 0 {
		rb = append([]byte{0x00}, rb...)
	}
	if sb[0]&0x80 != 0 {
		sb = append([]byte{0x00}, sb...)
	}

	// DER = 0x30 len(0x02 lenR R 0x02 lenS S)
	// SUM payload = 2+len(rb) + 2+len(sb)
	seqLen := 2 + len(rb) + 2 + len(sb)

	der := make([]byte, 0, 2+seqLen)
	der = append(der, 0x30, byte(seqLen))
	der = append(der, 0x02, byte(len(rb)))
	der = append(der, rb...)
	der = append(der, 0x02, byte(len(sb)))
	der = append(der, sb...)

	return der, nil
}

type getScriptReq struct {
	Address string `json:"address"`
	Network string `json:"network"`
}

type applySigsReq struct {
	UnsignedTxHex string   `json:"unsignedTxHex"`
	Signatures    []string `json:"signatures"` // hex-encoded 64-byte raw R||S
	PubKeyHex     string   `json:"pubKeyHex"`  // hex-encoded 33-byte compressed pubkey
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
//
//	deriveAddress wrapper
//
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
//
//	buildUnsignedTx wrapper
//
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

// Get pkscript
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

	pubKeyBytes, err := hex.DecodeString(req.PubKeyHex)
	if err != nil {
		return jsError(fmt.Errorf("invalid pubKeyHex: %w", err))
	}

	for i := range msgTx.TxIn {
		sigBytes, err := hex.DecodeString(req.Signatures[i])
		if err != nil {
			return jsError(fmt.Errorf("invalid signature hex: %w", err))
		}

		// R||S -> DER
		sigDER, err := rsToDER(sigBytes)
		if err != nil {
			return jsError(err)
		}

		// append SigHashAll
		sigDER = append(sigDER, byte(txscript.SigHashAll))

		// scriptSig = PUSH(sigDER+hashType) PUSH(pubkey)
		sigScript := txscript.NewScriptBuilder().
			AddData(sigDER).
			AddData(pubKeyBytes)

		finalSigScript, err := sigScript.Script()
		if err != nil {
			return jsError(err)
		}

		msgTx.TxIn[i].SignatureScript = finalSigScript
	}

	var buf bytes.Buffer
	if err := msgTx.Serialize(&buf); err != nil {
		return jsError(err)
	}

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

	select {}
}
