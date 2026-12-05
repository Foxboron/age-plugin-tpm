package plugin

import (
	"bytes"
	"crypto/mlkem"
	"crypto/subtle"
	"errors"
	"fmt"

	"filippo.io/age"
	"filippo.io/age/tag"
	"filippo.io/hpke"
	hpkecrypto "filippo.io/hpke/crypto"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	uncompressedP256PointSize = 65
	hybridEncapsulatedKeySize = mlkem.CiphertextSize768 + uncompressedP256PointSize
)

// TPMTagIdentity implements the p256tag/p256tagv2 and mlkem768p256tag/mlkem768p256tagv2 identity handler.
type TPMTagIdentity struct {
	tpm      transport.TPMCloser
	identity *Identity
	pin      func() ([]byte, error)
}

func NewTPMTagIdentity(tpm transport.TPMCloser, pin func() ([]byte, error), identity *Identity) *TPMTagIdentity {
	return &TPMTagIdentity{tpm, identity, pin}
}

var _ age.Identity = &TPMTagIdentity{}

func (t *TPMTagIdentity) unwrap(block *age.Stanza) ([]byte, error) {
	rsp, err := t.identity.Recipient()
	if err != nil {
		return nil, fmt.Errorf("unwrap: failed to get recipient from identity %v", err)
	}

	var (
		computeTag     func(enc []byte) ([]byte, error)
		expectedEncLen int
	)

	if t.identity.IsHybrid() {
		switch block.Type {
		case "mlkem768p256tagv2":
			computeTag = rsp.TagV2
		case "mlkem768p256tag":
			computeTag = rsp.Tag
		default:
			return nil, age.ErrIncorrectIdentity
		}
		expectedEncLen = hybridEncapsulatedKeySize
	} else {
		switch block.Type {
		case "p256tagv2":
			computeTag = rsp.TagV2
		case "p256tag":
			computeTag = rsp.Tag
		default:
			return nil, age.ErrIncorrectIdentity
		}
		expectedEncLen = uncompressedP256PointSize
	}

	if len(block.Args) != 2 {
		return nil, fmt.Errorf("malformed stanza")
	}

	tagArg, err := b64Decode(block.Args[0])
	if err != nil {
		return nil, fmt.Errorf("failed base64 decode tag: %v", err)
	}
	if len(tagArg) != 4 {
		return nil, fmt.Errorf("invalid tag length: %d", len(tagArg))
	}

	enc, err := b64Decode(block.Args[1])
	if err != nil {
		return nil, fmt.Errorf("failed base64 decode encapsulated key: %v", err)
	}
	if len(enc) != expectedEncLen {
		return nil, fmt.Errorf("invalid encapsulated key length: %d", len(enc))
	}
	if len(block.Body) != 32 {
		return nil, fmt.Errorf("invalid encrypted file key length: %d", len(block.Body))
	}

	itag, err := computeTag(enc)
	if err != nil {
		return nil, fmt.Errorf("unwrap: failed to get tag from recipient: %v", err)
	}

	// Check if we are dealing with the correct key
	if subtle.ConstantTimeCompare(tagArg, itag[:4]) != 1 {
		return nil, age.ErrIncorrectIdentity
	}

	var pin []byte
	if t.identity.HasPIN() {
		rawPin, err := t.pin()
		if err != nil {
			return nil, fmt.Errorf("failed to get pin: %v", err)
		}
		pin = bytes.Clone(rawPin)
		defer clear(pin)
	}

	var k hpke.PrivateKey
	if t.identity.IsHybrid() {
		seed, err := UnsealMLKEMSeed(t.tpm, pin, t.identity)
		if err != nil {
			return nil, fmt.Errorf("failed to unwrap file key: %v", err)
		}
		defer clear(seed)

		dk, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return nil, fmt.Errorf("failed to derive ML-KEM-768 key: %v", err)
		}
		if !bytes.Equal(dk.EncapsulationKey().Bytes(), t.identity.mlkemPubKey.Bytes()) {
			return nil, fmt.Errorf("unsealed ML-KEM-768 key does not match identity public key")
		}

		k, err = hpke.NewHybridPrivateKey(hpkecrypto.DecapsulatorFromDecapsulationKey768(dk), NewTPMKeyExchange(t.tpm, pin, t.identity))
		if err != nil {
			return nil, fmt.Errorf("failed to construct hybrid private key: %v", err)
		}
	} else {
		k, err = hpke.NewDHKEMPrivateKey(NewTPMKeyExchange(t.tpm, pin, t.identity))
		if err != nil {
			return nil, fmt.Errorf("failed to unwrap file key: %v", err)
		}
	}

	r, err := hpke.NewRecipient(enc, k, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("age-encryption.org/"+block.Type))
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap file key: %v", err)
	}
	fileKey, err := r.Open(nil, block.Body)
	if err != nil {
		// The tag is only a short hint, and might collide with the tag of a
		// different recipient.
		return nil, age.ErrIncorrectIdentity
	}
	return fileKey, nil
}

func (t *TPMTagIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	for _, s := range stanzas {
		fileKey, err := t.unwrap(s)
		if errors.Is(err, age.ErrIncorrectIdentity) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return fileKey, nil
	}
	return nil, age.ErrIncorrectIdentity
}

func (t *TPMTagIdentity) Recipient() *tag.Recipient {
	resp, err := t.identity.Recipient()
	if err != nil {
		panic("this is unexpected")
	}
	return resp
}
