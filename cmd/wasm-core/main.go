//go:build js && wasm

// Command wasm-core compiles the Go Sans-IO 20-byte Overlay Header + Tuned KCP + E2EE
// protocol core into WebAssembly so Browser Web Workers can optionally run the exact
// same Go protocol primitives alongside the native JS zero-dependency fallback engine.
//
// Exposed global: `OverlayWasm` with functions (all inputs/outputs are Web-compatible
// strings, numbers, plain objects or Uint8Array; on error a function returns `null` and
// stores the message in `OverlayWasmLastError`):
//
//	generateNodeID() -> hex string (Ed25519 -> 64-bit Crypto-ID)
//	deriveNodeID(pubKeyBytes) -> hex string
//	encodeHeader(srcHex, dstHex, packetType, ttl, flags) -> Uint8Array (20 bytes)
//	decodeHeader(packetBytes) -> {magic, version, type, ttl, flags, srcNodeId, dstNodeId}
//	decrementTTLInPlace(packetBytes) -> dstNodeId hex (mutates packet in place)
//	seal(secret, srcHex, dstHex, kcpFrame) -> Uint8Array ciphertext (len + 16 tag)
//	open(secret, srcHex, dstHex, cipherFrame) -> Uint8Array plaintext KCP frame
//	packSignaling(srcHex, dstHex, action, sdp, candidate, udpAddr) -> Uint8Array packet
//	compressSignaling(text) -> Uint8Array raw-deflate bytes
//	decompressSignaling(bytes) -> string
//	hexEncode(bytes) -> hex string
package main

import (
	"encoding/hex"
	"errors"
	"syscall/js"

	"github.com/p2p-overlay-net/overlay/pkg/overlay"
)

var lastError = ""

func bytesFromJS(v js.Value) ([]byte, error) {
	if v.Type() != js.TypeObject {
		return nil, errors.New("expected Uint8Array or ArrayBuffer")
	}
	if v.InstanceOf(js.Global().Get("Uint8Array")) {
		b := make([]byte, v.Get("byteLength").Int())
		js.CopyBytesToGo(b, v)
		return b, nil
	}
	if v.InstanceOf(js.Global().Get("ArrayBuffer")) {
		u := js.Global().Get("Uint8Array").New(v)
		b := make([]byte, u.Get("byteLength").Int())
		js.CopyBytesToGo(b, u)
		return b, nil
	}
	return nil, errors.New("expected Uint8Array or ArrayBuffer")
}

func uint8View(v js.Value) js.Value {
	if v.InstanceOf(js.Global().Get("ArrayBuffer")) {
		return js.Global().Get("Uint8Array").New(v)
	}
	return v
}

func bytesToJS(b []byte) js.Value {
	arr := js.Global().Get("Uint8Array").New(len(b))
	if len(b) > 0 {
		js.CopyBytesToJS(arr, b)
	}
	return arr
}

func parseHexID(s string) (overlay.NodeID, error) {
	return overlay.ParseNodeID(s)
}

// jsFunc adapts a Go function returning (any, error) to syscall/js' FuncOf signature.
// On error it records OverlayWasmLastError and returns null so the Worker can detect it.
func jsFunc(fn func(args []js.Value) (any, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		res, err := fn(args)
		if err != nil {
			lastError = err.Error()
			js.Global().Set("OverlayWasmLastError", lastError)
			return js.Null()
		}
		lastError = ""
		return res
	})
}

func main() {
	api := map[string]any{
		"generateNodeID": jsFunc(func(args []js.Value) (any, error) {
			id, err := overlay.GenerateIdentity()
			if err != nil {
				return nil, err
			}
			return id.NodeID.String(), nil
		}),
		"deriveNodeID": jsFunc(func(args []js.Value) (any, error) {
			if len(args) < 1 {
				return nil, errors.New("deriveNodeID(pubKeyBytes)")
			}
			pub, err := bytesFromJS(args[0])
			if err != nil {
				return nil, err
			}
			return overlay.DeriveNodeID(pub).String(), nil
		}),
		"encodeHeader": jsFunc(func(args []js.Value) (any, error) {
			if len(args) < 5 {
				return nil, errors.New("encodeHeader(srcHex, dstHex, packetType, ttl, flags)")
			}
			src, err := parseHexID(args[0].String())
			if err != nil {
				return nil, err
			}
			dst, err := parseHexID(args[1].String())
			if err != nil {
				return nil, err
			}
			hdr := overlay.Header{
				Magic:     overlay.MagicByte,
				Version:   overlay.ProtocolVersion,
				Type:      overlay.PacketType(args[2].Int() & 0x0F),
				TTL:       uint8(args[3].Int()),
				Flags:     uint8(args[4].Int()),
				SrcNodeID: src,
				DstNodeID: dst,
			}
			out := make([]byte, overlay.OverlayHeaderSize)
			if err := hdr.Encode(out); err != nil {
				return nil, err
			}
			return bytesToJS(out), nil
		}),
		"decodeHeader": jsFunc(func(args []js.Value) (any, error) {
			if len(args) < 1 {
				return nil, errors.New("decodeHeader(packetBytes)")
			}
			raw, err := bytesFromJS(args[0])
			if err != nil {
				return nil, err
			}
			hdr, err := overlay.DecodeHeader(raw)
			if err != nil {
				return nil, err
			}
			return map[string]any{
				"magic":     int(hdr.Magic),
				"version":   int(hdr.Version),
				"type":      int(hdr.Type),
				"ttl":       int(hdr.TTL),
				"flags":     int(hdr.Flags),
				"srcNodeId": hdr.SrcNodeID.String(),
				"dstNodeId": hdr.DstNodeID.String(),
			}, nil
		}),
		"decrementTTLInPlace": jsFunc(func(args []js.Value) (any, error) {
			if len(args) < 1 {
				return nil, errors.New("decrementTTLInPlace(packetBytes)")
			}
			raw, err := bytesFromJS(args[0])
			if err != nil {
				return nil, err
			}
			_, dst, err := overlay.DecrementTTLInPlace(raw)
			if err != nil {
				return nil, err
			}
			// Copy the mutated header back into the caller's JS typed array.
			view := uint8View(args[0])
			if view.InstanceOf(js.Global().Get("Uint8Array")) {
				js.CopyBytesToJS(view, raw)
			}
			return dst.String(), nil
		}),
		"seal": jsFunc(func(args []js.Value) (any, error) {
			if len(args) < 4 {
				return nil, errors.New("seal(secret, srcHex, dstHex, kcpFrame)")
			}
			src, err := parseHexID(args[1].String())
			if err != nil {
				return nil, err
			}
			dst, err := parseHexID(args[2].String())
			if err != nil {
				return nil, err
			}
			plain, err := bytesFromJS(args[3])
			if err != nil {
				return nil, err
			}
			sess, err := overlay.NewZeroRTTSession(src, dst, args[0].String())
			if err != nil {
				return nil, err
			}
			ct, err := sess.Seal(src, dst, plain)
			if err != nil {
				return nil, err
			}
			return bytesToJS(ct), nil
		}),
		"open": jsFunc(func(args []js.Value) (any, error) {
			if len(args) < 4 {
				return nil, errors.New("open(secret, srcHex, dstHex, cipherFrame)")
			}
			src, err := parseHexID(args[1].String())
			if err != nil {
				return nil, err
			}
			dst, err := parseHexID(args[2].String())
			if err != nil {
				return nil, err
			}
			ct, err := bytesFromJS(args[3])
			if err != nil {
				return nil, err
			}
			sess, err := overlay.NewZeroRTTSession(src, dst, args[0].String())
			if err != nil {
				return nil, err
			}
			pt, err := sess.Open(src, dst, ct)
			if err != nil {
				return nil, err
			}
			return bytesToJS(pt), nil
		}),
		"packSignaling": jsFunc(func(args []js.Value) (any, error) {
			if len(args) < 3 {
				return nil, errors.New("packSignaling(srcHex, dstHex, action, sdp, candidate, udpAddr)")
			}
			src, err := parseHexID(args[0].String())
			if err != nil {
				return nil, err
			}
			dst, err := parseHexID(args[1].String())
			if err != nil {
				return nil, err
			}
			env := overlay.SignalingEnvelope{Action: args[2].String()}
			if len(args) > 3 {
				env.SDP = args[3].String()
			}
			if len(args) > 4 {
				env.Candidate = args[4].String()
			}
			if len(args) > 5 {
				env.UDPAddr = args[5].String()
			}
			pkt, err := overlay.PackSignalingPacket(src, dst, env)
			if err != nil {
				return nil, err
			}
			return bytesToJS(pkt), nil
		}),
		"compressSignaling": jsFunc(func(args []js.Value) (any, error) {
			if len(args) < 1 {
				return nil, errors.New("compressSignaling(text)")
			}
			out, err := overlay.CompressSignalingSDP(args[0].String())
			if err != nil {
				return nil, err
			}
			return bytesToJS(out), nil
		}),
		"decompressSignaling": jsFunc(func(args []js.Value) (any, error) {
			if len(args) < 1 {
				return nil, errors.New("decompressSignaling(bytes)")
			}
			raw, err := bytesFromJS(args[0])
			if err != nil {
				return nil, err
			}
			return overlay.DecompressSignalingSDP(raw)
		}),
		"hexEncode": jsFunc(func(args []js.Value) (any, error) {
			if len(args) < 1 {
				return nil, errors.New("hexEncode(bytes)")
			}
			raw, err := bytesFromJS(args[0])
			if err != nil {
				return nil, err
			}
			return hex.EncodeToString(raw), nil
		}),
	}

	js.Global().Set("OverlayWasm", js.ValueOf(api))
	js.Global().Set("OverlayWasmLastError", "")
	id, _ := overlay.GenerateIdentity()
	js.Global().Set("OverlayWasmNodeID", id.NodeID.String())
	select {}
}