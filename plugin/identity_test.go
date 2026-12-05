package plugin

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"testing"

	page "filippo.io/age/plugin"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport/simulator"
)

func mustPublic(data []byte) tpm2.TPM2BPublic {
	return tpm2.BytesAs2B[tpm2.TPMTPublic](data)
}

func mustPrivate(data []byte) tpm2.TPM2BPrivate {
	return tpm2.TPM2BPrivate{
		Buffer: data,
	}
}

func mustSRK(data []byte) *tpm2.TPM2BName {
	return &tpm2.TPM2BName{
		Buffer: data,
	}
}

var data = []struct {
	key string
	t   *Identity
}{
	{
		key: "AGE-PLUGIN-TPM-1QYQQQPNSW43XC6TRQQRHQUNFWESHGEGN0E0FM",
		t: &Identity{
			Version: 1,
			Public:  mustPublic([]byte("public")),
			Private: mustPrivate([]byte("private")),
		},
	},
	{
		key: "AGE-PLUGIN-TPM-1QYQSQPNSW43XC6TRQQRHQUNFWESHGEGWKR32R",
		t: &Identity{
			Version: 1,
			PIN:     HasPIN,
			Public:  mustPublic([]byte("public")),
			Private: mustPrivate([]byte("private")),
		},
	},
	{
		key: "AGE-PLUGIN-TPM-1QGQQQPNSW43XC6TRQQRHQUNFWESHGEGQQDEHY6CUT4TFU",
		t: &Identity{
			Version: 2,
			Public:  mustPublic([]byte("public")),
			Private: mustPrivate([]byte("private")),
			SRKName: mustSRK([]byte("srk")),
		},
	},
	{
		key: "AGE-PLUGIN-TPM-1QGQSQPNSW43XC6TRQQRHQUNFWESHGEGQQDEHY6CHRM9KS",
		t: &Identity{
			Version: 2,
			PIN:     HasPIN,
			Public:  mustPublic([]byte("public")),
			Private: mustPrivate([]byte("private")),
			SRKName: mustSRK([]byte("srk")),
		},
	},
}

func TestIdentityIdentityGeneration(t *testing.T) {
	for _, d := range data {
		k := d.t.String()
		if !reflect.DeepEqual(k, d.key) {
			t.Fatalf("no the same. Got %v expected %v", k, d.key)
		}
	}
}

// func TestIdentityDecode(t *testing.T) {
// 	for _, d := range data {
// 		k, err := DecodeIdentity(d.key)
// 		if err != nil {
// 			t.Fatalf("failed to decode key: %v", err)
// 		}
// 		if !reflect.DeepEqual(k, d.t) {
// 			t.Fatalf("no the same")
// 		}
// 	}
// }

func TestIdentityCreateEncodeDecode(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	SetLogger(io.Discard)
	identity, _, err1 := CreateIdentity(tpm, nil)
	identity.Callbacks(nil, tpm, func() ([]byte, error) { return nil, nil })

	k := identity.String()

	identity2, err2 := DecodeIdentity(k)

	if err = errors.Join(err1, err2); err != nil {
		t.Fatalf("failed test: %v", err)
	}

	if identity2.String() != k {
		t.Fatalf("failed to parse identityes")
	}
}

func TestHybridIdentityCreateEncodeDecode(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	SetLogger(io.Discard)
	identity, rsp, err := CreateHybridIdentity(tpm, []byte("secret-pin"))
	if err != nil {
		t.Fatalf("CreateHybridIdentity failed: %v", err)
	}
	if !identity.IsHybrid() || identity.Version != 3 || !identity.HasPIN() {
		t.Fatalf("unexpected hybrid identity metadata: version=%d hybrid=%v pin=%v", identity.Version, identity.IsHybrid(), identity.HasPIN())
	}
	if !rsp.Hybrid() {
		t.Fatalf("expected hybrid tag recipient")
	}

	encoded := identity.String()
	decoded, err := DecodeIdentity(encoded)
	if err != nil {
		t.Fatalf("DecodeIdentity failed: %v", err)
	}
	if !decoded.IsHybrid() || decoded.Version != 3 || !decoded.HasPIN() {
		t.Fatalf("decoded metadata mismatch: version=%d hybrid=%v pin=%v", decoded.Version, decoded.IsHybrid(), decoded.HasPIN())
	}
	if decoded.String() != encoded {
		t.Fatalf("round-trip identity encoding mismatch")
	}

	decodedRsp, err := decoded.Recipient()
	if err != nil {
		t.Fatalf("decoded.Recipient failed: %v", err)
	}
	if decodedRsp.String() != rsp.String() {
		t.Fatalf("recipient mismatch: got %q want %q", decodedRsp.String(), rsp.String())
	}
}

// TestV3RejectedByLegacyDecoder ensures a Version 3 hybrid identity cannot be
// silently parsed by legacy (v1.0.1 / pre-v3) decoders into a classic recipient.
func TestV3RejectedByLegacyDecoder(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	SetLogger(io.Discard)
	id, _, err := CreateHybridIdentity(tpm, nil)
	if err != nil {
		t.Fatalf("CreateHybridIdentity: %v", err)
	}
	encoded := id.String()

	// Exact legacy v1.0.1 / d2dba4c DecodeIdentity parsing flow
	_, raw, err := page.ParseIdentity(encoded)
	if err != nil {
		t.Fatalf("ParseIdentity: %v", err)
	}
	r := bytes.NewBuffer(raw)
	var ver uint8
	var pinStatus PINStatus
	if err := binary.Read(r, binary.BigEndian, &ver); err != nil {
		t.Fatalf("read version: %v", err)
	}
	if err := binary.Read(r, binary.BigEndian, &pinStatus); err != nil {
		t.Fatalf("read pin: %v", err)
	}
	pub, err := tpm2.Unmarshal[tpm2.TPM2BPublic](r.Bytes())
	if err == nil {
		if _, ecErr := PublicToECDH(*pub); ecErr == nil {
			t.Fatalf("legacy decoder unexpectedly extracted an ECC public key from a v3 hybrid identity")
		}
	}

	// Trailing garbage bytes must be rejected by DecodeIdentity for v3.
	withTrailing := page.EncodeIdentity(PluginName, append(bytes.Clone(raw), 0x00))
	if _, err := DecodeIdentity(withTrailing); err == nil {
		t.Fatalf("expected error for v3 identity with trailing bytes")
	}
}
