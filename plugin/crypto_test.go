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
