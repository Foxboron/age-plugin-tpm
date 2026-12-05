package plugin

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"

	"filippo.io/age"
	"filippo.io/hpke"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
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

	// 5. Public Go API guards: TPMRecipient() returns nil and NewTPMIdentity rejects hybrid identity
	if got := id.TPMRecipient(); got != nil {
		t.Fatalf("expected nil TPMRecipient for hybrid identity, got %v", got)
	}
	legacyEccRsp := NewTPMRecipient(id.Publickey())
	legacyEccStanzas, err := legacyEccRsp.Wrap(fileKey)
	if err != nil {
		t.Fatalf("legacy tpm-ecc wrap: %v", err)
	}
	if _, err := NewTPMIdentity(tpm, func() ([]byte, error) { return []byte("pin123"), nil }, id).Unwrap(legacyEccStanzas); !errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatalf("expected ErrIncorrectIdentity when calling NewTPMIdentity on hybrid identity, got %v", err)
	}
}

func TestPINCallbackSliceNotMutated(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	SetLogger(io.Discard)
	fileKey := []byte("0123456789abcdef")

	for _, hybrid := range []bool{false, true} {
		name := "classic"
		if hybrid {
			name = "hybrid"
		}
		t.Run(name, func(t *testing.T) {
			cachedPIN := []byte("reusable-pin-42")
			wantPIN := bytes.Clone(cachedPIN)

			var (
				id  *Identity
				err error
			)
			if hybrid {
				id, _, err = CreateHybridIdentity(tpm, cachedPIN)
			} else {
				id, _, err = CreateIdentity(tpm, cachedPIN)
			}
			if err != nil {
				t.Fatalf("create identity: %v", err)
			}
			id.Callbacks(nil, tpm, func() ([]byte, error) {
				// Intentionally return the same caller-owned slice every time.
				return cachedPIN, nil
			})

			rsp, err := id.Recipient()
			if err != nil {
				t.Fatalf("Recipient: %v", err)
			}
			stanzas, err := rsp.Wrap(fileKey)
			if err != nil {
				t.Fatalf("Wrap: %v", err)
			}

			for attempt := 1; attempt <= 2; attempt++ {
				got, err := id.Unwrap(stanzas)
				if err != nil {
					t.Fatalf("attempt %d Unwrap failed: %v", attempt, err)
				}
				if !bytes.Equal(got, fileKey) {
					t.Fatalf("attempt %d fileKey mismatch", attempt)
				}
				if !bytes.Equal(cachedPIN, wantPIN) {
					t.Fatalf("attempt %d mutated caller PIN slice: got %q want %q", attempt, cachedPIN, wantPIN)
				}
			}
		})
	}
}

type recordingTPM struct {
	inner transport.TPMCloser
	cmds  [][]byte
}

func (r *recordingTPM) Send(input []byte) ([]byte, error) {
	r.cmds = append(r.cmds, bytes.Clone(input))
	return r.inner.Send(input)
}

func (r *recordingTPM) Close() error {
	return r.inner.Close()
}

// TestTPMAuthSessionHidesPINAndEncryptsResponse verifies on raw TPM2 wire frames
// that Unseal and ECDHZGen use salted HMAC sessions with EncryptOut rather than
// TPM_RS_PW plaintext password auth, and that raw PIN bytes never appear on the wire.
func TestTPMAuthSessionHidesPINAndEncryptsResponse(t *testing.T) {
	sim, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer sim.Close()

	SetLogger(io.Discard)
	rec := &recordingTPM{inner: sim}
	pin := []byte("super-secret-pin-9911")
	fileKey := []byte("0123456789abcdef")

	id, rsp, err := CreateHybridIdentity(rec, pin)
	if err != nil {
		t.Fatalf("CreateHybridIdentity: %v", err)
	}
	id.Callbacks(nil, rec, func() ([]byte, error) { return pin, nil })

	stanzas, err := rsp.Wrap(fileKey)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	got, err := id.Unwrap(stanzas)
	if err != nil || !bytes.Equal(got, fileKey) {
		t.Fatalf("Unwrap failed: got=%x err=%v", got, err)
	}

	var sawUnseal, sawECDH bool
	for _, cmd := range rec.cmds {
		if bytes.Contains(cmd, pin) {
			cc := binary.BigEndian.Uint32(cmd[6:10])
			t.Fatalf("plaintext PIN found on TPM wire in command 0x%08x", cc)
		}
		if len(cmd) < 10 {
			continue
		}
		cc := tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10]))
		if cc != tpm2.TPMCCUnseal && cc != tpm2.TPMCCECDHZGen {
			continue
		}
		if cc == tpm2.TPMCCUnseal {
			sawUnseal = true
		} else {
			sawECDH = true
		}

		// Both Unseal and ECDHZGen take 1 handle (4 bytes after 10-byte header),
		// followed by 4-byte authorizationSize, then TPMS_AUTH_COMMAND:
		//   sessionHandle (4B) | nonceCaller (2B + N) | sessionAttributes (1B) | hmac (2B + M)
		if len(cmd) < 10+4+4+4+2+1 {
			t.Fatalf("command 0x%x too short: %d", cc, len(cmd))
		}
		authArea := cmd[18:]
		sessionHandle := tpm2.TPMHandle(binary.BigEndian.Uint32(authArea[0:4]))
		if sessionHandle == tpm2.TPMRSPW {
			t.Fatalf("command 0x%x used plaintext TPM_RS_PW password auth instead of HMAC session", cc)
		}
		nonceLen := int(binary.BigEndian.Uint16(authArea[4:6]))
		if len(authArea) < 6+nonceLen+1 {
			t.Fatalf("command 0x%x malformed auth area", cc)
		}
		sessionAttrs := authArea[6+nonceLen]
		const attrEncryptOut = 0x40 // TPMA_SESSION.encrypt
		if sessionAttrs&attrEncryptOut == 0 {
			t.Fatalf("command 0x%x missing EncryptOut (0x40) in session attributes: 0x%02x", cc, sessionAttrs)
		}
	}

	if !sawUnseal || !sawECDH {
		t.Fatalf("expected both TPM2_Unseal (%v) and TPM2_ECDHZGen (%v) commands", sawUnseal, sawECDH)
	}
}
