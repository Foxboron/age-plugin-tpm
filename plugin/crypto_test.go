package plugin

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"testing"

	"filippo.io/age"
	"filippo.io/hpke"
	"github.com/google/go-tpm/tpm2/transport/simulator"
)

func TestEncryptionDecryption(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	SetLogger(io.Discard)

	cases := []struct {
		msg        string
		filekey    []byte
		pin        []byte
		decryptpin []byte
		shouldfail bool
	}{
		{
			msg:     "test encryption/decrypt - no pin",
			filekey: []byte("0123456789abcdef"),
		},
		{
			msg:        "test encryption/decrypt - pin",
			filekey:    []byte("0123456789abcdef"),
			pin:        []byte("123"),
			decryptpin: []byte("123"),
		},
		{
			msg:        "test encryption/decrypt - no pin for decryption",
			filekey:    []byte("0123456789abcdef"),
			pin:        []byte("123"),
			shouldfail: true,
		},
		{
			msg:        "test encryption/decrypt - no pin for key, pin for decryption",
			filekey:    []byte("0123456789abcdef"),
			pin:        []byte(""),
			decryptpin: []byte("123"),
			shouldfail: false,
		},
	}

	for n, c := range cases {
		t.Run(fmt.Sprintf("case %d, %s", n, c.msg), func(t *testing.T) {
			identity, _, err1 := CreateIdentity(tpm, c.pin)
			identity.Callbacks(nil, tpm, func() ([]byte, error) {
				return c.decryptpin, nil
			})

			// Ensure we can always use both recipients
			recipient := identity.TPMRecipient()
			stanzas, err2 := recipient.Wrap(c.filekey)
			unwrappedFileKey, err3 := identity.Unwrap(stanzas)

			rrecipient, err := identity.Recipient()
			if err != nil {
				t.Fatal(err)
			}
			stanzas, err22 := rrecipient.Wrap(c.filekey)
			unwrappedFileKey2, err33 := identity.Unwrap(stanzas)

			if errors.Join(err, err1, err2, err3, err22, err33) != nil {
				if c.shouldfail {
					return
				}
				t.Fatalf("failed test: %v", err)
			}

			if c.shouldfail {
				t.Fatalf("test should be failing")
			}

			if !bytes.Equal(c.filekey, unwrappedFileKey) {
				t.Fatalf("filkeys are not the same")
			}
			if !bytes.Equal(c.filekey, unwrappedFileKey2) {
				t.Fatalf("filkeys are not the same")
			}
		})
	}
}

func TestP256TagV1AndV2Compat(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	SetLogger(io.Discard)
	identity, rsp, err := CreateIdentity(tpm, nil)
	if err != nil {
		t.Fatalf("failed creating identity: %v", err)
	}
	identity.Callbacks(nil, tpm, func() ([]byte, error) { return nil, nil })

	fileKey := []byte("0123456789abcdef")

	// v2 stanza produced by filippo.io/age v1.4.0
	v2Stanzas, err := rsp.Wrap(fileKey)
	if err != nil {
		t.Fatalf("wrap v2: %v", err)
	}
	if v2Stanzas[0].Type != "p256tagv2" {
		t.Fatalf("expected p256tagv2 stanza, got %q", v2Stanzas[0].Type)
	}
	gotV2, err := identity.Unwrap(v2Stanzas)
	if err != nil || !bytes.Equal(gotV2, fileKey) {
		t.Fatalf("unwrap v2 failed: got=%x err=%v", gotV2, err)
	}

	// Legacy v1 p256tag stanza compatibility
	pk, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(identity.Publickey().Bytes())
	if err != nil {
		t.Fatalf("hpke pubkey: %v", err)
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("age-encryption.org/p256tag"))
	if err != nil {
		t.Fatalf("hpke sender: %v", err)
	}
	ct, err := sender.Seal(nil, fileKey)
	if err != nil {
		t.Fatalf("hpke seal: %v", err)
	}
	v1Tag, err := rsp.Tag(enc)
	if err != nil {
		t.Fatalf("v1 tag: %v", err)
	}
	v1Stanza := &age.Stanza{
		Type: "p256tag",
		Args: []string{b64Encode(v1Tag), b64Encode(enc)},
		Body: ct,
	}
	gotV1, err := identity.Unwrap([]*age.Stanza{v1Stanza})
	if err != nil || !bytes.Equal(gotV1, fileKey) {
		t.Fatalf("unwrap v1 failed: got=%x err=%v", gotV1, err)
	}

	// Malformed body length must fail (partitioning oracle protection)
	badBody := &age.Stanza{
		Type: "p256tagv2",
		Args: v2Stanzas[0].Args,
		Body: []byte("too-short"),
	}
	if _, err := identity.Unwrap([]*age.Stanza{badBody}); err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatalf("expected malformed stanza error for bad body length, got %v", err)
	}
}

func TestHybridEncryptionDecryption(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	SetLogger(io.Discard)
	fileKey := []byte("0123456789abcdef")

	cases := []struct {
		name       string
		pin        []byte
		decryptPIN []byte
		shouldFail bool
	}{
		{name: "no pin"},
		{name: "with pin", pin: []byte("123456"), decryptPIN: []byte("123456")},
		{name: "wrong pin", pin: []byte("123456"), decryptPIN: []byte("wrong"), shouldFail: true},
		{name: "missing pin", pin: []byte("123456"), decryptPIN: nil, shouldFail: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, rsp, err := CreateHybridIdentity(tpm, tc.pin)
			if err != nil {
				t.Fatalf("CreateHybridIdentity: %v", err)
			}

			// Re-decode from serialized string to test real persistence path
			decoded, err := DecodeIdentity(id.String())
			if err != nil {
				t.Fatalf("DecodeIdentity: %v", err)
			}

			pinCalls := 0
			decoded.Callbacks(nil, tpm, func() ([]byte, error) {
				pinCalls++
				return append([]byte(nil), tc.decryptPIN...), nil
			})

			stanzas, labels, err := rsp.WrapWithLabels(fileKey)
			if err != nil {
				t.Fatalf("WrapWithLabels: %v", err)
			}
			if stanzas[0].Type != "mlkem768p256tagv2" {
				t.Fatalf("expected mlkem768p256tagv2 stanza, got %q", stanzas[0].Type)
			}
			if len(labels) != 1 || labels[0] != "postquantum" {
				t.Fatalf("expected [postquantum] label, got %v", labels)
			}

			got, err := decoded.Unwrap(stanzas)
			if tc.shouldFail {
				if err == nil {
					t.Fatalf("expected error, got success")
				}
				return
			}
			if err != nil {
				t.Fatalf("Unwrap failed: %v", err)
			}
			if !bytes.Equal(got, fileKey) {
				t.Fatalf("file key mismatch: got %x want %x", got, fileKey)
			}
			if len(tc.pin) > 0 && pinCalls != 1 {
				t.Fatalf("expected PIN callback to be invoked exactly once, got %d", pinCalls)
			}
			if len(tc.pin) == 0 && pinCalls != 0 {
				t.Fatalf("expected 0 PIN callbacks without PIN, got %d", pinCalls)
			}
		})
	}
}

func TestHybridV1CompatAndSecurityInvariants(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	SetLogger(io.Discard)
	fileKey := []byte("0123456789abcdef")

	id, rsp, err := CreateHybridIdentity(tpm, []byte("pin123"))
	if err != nil {
		t.Fatalf("CreateHybridIdentity: %v", err)
	}
	pinCalls := 0
	id.Callbacks(nil, tpm, func() ([]byte, error) {
		pinCalls++
		return []byte("pin123"), nil
	})

	// 1. Legacy v1 mlkem768p256tag stanza compatibility
	pk, err := hpke.MLKEM768P256().NewPublicKey(rsp.Bytes())
	if err != nil {
		t.Fatalf("hpke pubkey: %v", err)
	}
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("age-encryption.org/mlkem768p256tag"))
	if err != nil {
		t.Fatalf("hpke sender: %v", err)
	}
	ct, err := sender.Seal(nil, fileKey)
	if err != nil {
		t.Fatalf("hpke seal: %v", err)
	}
	v1Tag, err := rsp.Tag(enc)
	if err != nil {
		t.Fatalf("v1 tag: %v", err)
	}
	v1Stanza := &age.Stanza{
		Type: "mlkem768p256tag",
		Args: []string{b64Encode(v1Tag), b64Encode(enc)},
		Body: ct,
	}
	gotV1, err := id.Unwrap([]*age.Stanza{v1Stanza})
	if err != nil || !bytes.Equal(gotV1, fileKey) {
		t.Fatalf("unwrap v1 hybrid failed: got=%x err=%v", gotV1, err)
	}

	// 2. Downgrade protection: hybrid identity MUST NOT unwrap a classic p256tagv2 stanza
	// encrypted to its P-256 subkey, and MUST NOT prompt for PIN.
	pinCalls = 0
	classicRsp, err := NewTagRecipient(id.Publickey())
	if err != nil {
		t.Fatalf("NewTagRecipient: %v", err)
	}
	classicStanzas, err := classicRsp.Wrap(fileKey)
	if err != nil {
		t.Fatalf("classic wrap: %v", err)
	}
	if _, err := id.Unwrap(classicStanzas); !errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatalf("expected ErrIncorrectIdentity for classic stanza on hybrid identity, got %v", err)
	}
	if pinCalls != 0 {
		t.Fatalf("expected 0 PIN prompts for rejected classic stanza, got %d", pinCalls)
	}

	// 3. Unrelated hybrid recipient stanza MUST skip without prompting for PIN
	_, otherRsp, err := CreateHybridIdentity(tpm, nil)
	if err != nil {
		t.Fatalf("CreateHybridIdentity(other): %v", err)
	}
	otherStanzas, err := otherRsp.Wrap(fileKey)
	if err != nil {
		t.Fatalf("other wrap: %v", err)
	}
	if _, err := id.Unwrap(otherStanzas); !errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatalf("expected ErrIncorrectIdentity for other recipient, got %v", err)
	}
	if pinCalls != 0 {
		t.Fatalf("expected 0 PIN prompts for non-matching tag, got %d", pinCalls)
	}

	// 4. Tampered ML-KEM public key MUST be detected after unsealing
	otherID, _, err := CreateHybridIdentity(tpm, nil)
	if err != nil {
		t.Fatalf("CreateHybridIdentity(tamper): %v", err)
	}
	tampered := *id
	tampered.MLKEMPublic = append([]byte(nil), otherID.MLKEMPublic...)
	tampered.mlkemPubKey = otherID.mlkemPubKey
	tamperedRsp, err := tampered.Recipient()
	if err != nil {
		t.Fatalf("tampered.Recipient: %v", err)
	}
	tamperedStanzas, err := tamperedRsp.Wrap(fileKey)
	if err != nil {
		t.Fatalf("tampered wrap: %v", err)
	}
	if _, err := tampered.Unwrap(tamperedStanzas); err == nil || errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatalf("expected mismatch error for tampered ML-KEM public key, got %v", err)
	}
}
