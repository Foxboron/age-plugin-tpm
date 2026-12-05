package plugin

import (
	"crypto/subtle"
	"errors"
	"fmt"

	"filippo.io/age"
	"filippo.io/age/tag"
	"filippo.io/hpke"
	"github.com/google/go-tpm/tpm2/transport"
)

// TPMTagIdentity implements the p256tag identity handler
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

	var computeTag func(enc []byte) ([]byte, error)
	switch block.Type {
	case "p256tagv2":
		computeTag = rsp.TagV2
	case "p256tag":
		computeTag = rsp.Tag
	default:
		return nil, age.ErrIncorrectIdentity
	}

	if len(block.Args) != 2 {
		return nil, fmt.Errorf("malformed stanza")
	}

	tag, err := b64Decode(block.Args[0])
	if err != nil {
		return nil, fmt.Errorf("failed base64 decode tag: %v", err)
	}
	if len(tag) != 4 {
		return nil, fmt.Errorf("invalid tag length: %d", len(tag))
	}

	sessionKey, err := b64Decode(block.Args[1])
	if err != nil {
		return nil, fmt.Errorf("failed base64 decode session key: %v", err)
	}
	if len(sessionKey) != 65 {
		return nil, fmt.Errorf("invalid session key length: %d", len(sessionKey))
	}
	if len(block.Body) != 32 {
		return nil, fmt.Errorf("invalid encrypted file key length: %d", len(block.Body))
	}

	itag, err := computeTag(sessionKey)
	if err != nil {
		return nil, fmt.Errorf("unwrap: failed to get tag from recipient: %v", err)
	}

	// Check if we are dealing with the correct key
	if subtle.ConstantTimeCompare(tag, itag[:4]) != 1 {
		return nil, age.ErrIncorrectIdentity
	}
	var pin []byte
	if t.identity.HasPIN() {
		pin, err = t.pin()
		if err != nil {
			return nil, fmt.Errorf("failed to get pin: %v", err)
		}
	}

	k, err := hpke.NewDHKEMPrivateKey(NewTPMKeyExchange(t.tpm, pin, t.identity))
	if err != nil {
		return nil, fmt.Errorf("failed to unwrap file key: %v", err)
	}
	r, err := hpke.NewRecipient(sessionKey, k, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("age-encryption.org/"+block.Type))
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
	resp, err := NewTagRecipient(t.identity.publickey)
	if err != nil {
		panic("this is unexpected")
	}
	return resp
}
