package subscription

import (
	"encoding/base64"
	"testing"

	"new-vpn/core/internal/model"
)

func TestParsePayloadPlainAndBase64(t *testing.T) {
	raw := "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=www.google.com&fp=chrome&pbk=PUBKEY&sid=abcd#DE-Reality\n" +
		"hysteria2://secretpass@hy.example.com:8443?sni=hy.example.com#NL-Hy2\n" +
		"ss://YWVzLTI1Ni1nY206cGFzcw==@ss.example.com:8388#FI-SS\n"

	nodes, err := ParsePayload(raw, "bot-a")
	if err != nil {
		t.Fatalf("ParsePayload plain error: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(nodes))
	}
	if nodes[0].Protocol != model.ProtocolVLESS || nodes[0].Security != "reality" || nodes[0].SNI != "www.google.com" {
		t.Fatalf("unexpected VLESS node: %+v", nodes[0])
	}
	if nodes[1].Protocol != model.ProtocolHysteria2 || nodes[1].Network != "udp" {
		t.Fatalf("unexpected Hysteria2 node: %+v", nodes[1])
	}
	if nodes[2].Protocol != model.ProtocolShadowsocks || nodes[2].Auth != "aes-256-gcm:pass" {
		t.Fatalf("unexpected SS node: %+v", nodes[2])
	}

	encoded := base64.StdEncoding.EncodeToString([]byte(raw))
	b64Nodes, err := ParsePayload(encoded, "bot-b")
	if err != nil {
		t.Fatalf("ParsePayload base64 error: %v", err)
	}
	if len(b64Nodes) != 3 {
		t.Fatalf("expected 3 base64 nodes, got %d", len(b64Nodes))
	}
}
