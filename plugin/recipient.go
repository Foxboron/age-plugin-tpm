package plugin

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"fmt"
	"io"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"filippo.io/nistec"
	"github.com/google/go-tpm/tpm2"
)

func NewTagRecipientFromBytes(s []byte) (*tag.Recipient, error) {
	ecdhKey, err := PublicToECDH(tpm2.BytesAs2B[tpm2.TPMTPublic](s))
	if err != nil {
		return nil, err
	}
	return NewTagRecipient(ecdhKey)
}

func NewTagRecipient(ecc *ecdh.PublicKey) (*tag.Recipient, error) {
	//lint:ignore SA1019 intentional: classic P-256 TPM identities remain supported for backwards compatibility.
	return tag.NewClassicRecipient(MarshalCompressedEC(ecc))
}

func NewHybridTagRecipient(ek *mlkem.EncapsulationKey768, ecc *ecdh.PublicKey) (*tag.Recipient, error) {
	if ek == nil || ecc == nil {
		return nil, fmt.Errorf("missing hybrid public key component")
	}
	ekBytes := ek.Bytes()
	eccBytes := ecc.Bytes() // 65-byte uncompressed P-256 point
	raw := make([]byte, 0, len(ekBytes)+len(eccBytes))
	raw = append(raw, ekBytes...)
	raw = append(raw, eccBytes...)
	return tag.NewHybridRecipient(raw)
}

type TPMRecipient struct {
	Pubkey *ecdh.PublicKey
	tag    []byte
}

func (r *TPMRecipient) Tag() []byte {
	return r.tag
}

func (r *TPMRecipient) Bytes() []byte {
	p, err := nistec.NewP256Point().SetBytes(r.Pubkey.Bytes())
	if err != nil {
		panic("internal error: invalid P-256 public key")
	}
	return p.BytesCompressed()
}

func (r *TPMRecipient) String() string {
	return plugin.EncodeRecipient(PluginName, r.Bytes())
}

func (r *TPMRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	wrapped, sessionKey, err := EncryptFileKey(fileKey, r.Pubkey)
	if err != nil {
		return nil, err
	}
	return []*age.Stanza{{
		Type: "tpm-ecc",
		Args: []string{b64Encode(r.Tag()), b64Encode(sessionKey)},
		Body: wrapped,
	}}, nil
}

func NewTPMRecipient(ecc *ecdh.PublicKey) *TPMRecipient {
	sum := sha256.Sum256(ecc.Bytes())
	return &TPMRecipient{
		Pubkey: ecc,
		tag:    sum[:4],
	}
}

func ParseTPMRecipient(s string) (*TPMRecipient, error) {
	name, b, err := plugin.ParseRecipient(s)
	if err != nil {
		return nil, fmt.Errorf("failed to decode recipient: %v", err)
	}
	if name != PluginName {
		return nil, fmt.Errorf("invalid plugin for type %s", name)
	}
	p, err := nistec.NewP256Point().SetBytes(b)
	if err != nil {
		return nil, err
	}
	pubkey, err := ecdh.P256().NewPublicKey(p.Bytes())
	if err != nil {
		return nil, err
	}
	return NewTPMRecipient(pubkey), nil
}

func MarshalRecipient(recipient fmt.Stringer, w io.Writer) error {
	fmt.Fprintf(w, "%s\n", recipient.String())
	return nil
}
