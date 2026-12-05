package plugin

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// We need to know if the TPM handle has a pin set
type PINStatus uint8

const (
	NoPIN PINStatus = iota
	HasPIN
)

func (p PINStatus) String() string {
	switch p {
	case NoPIN:
		return "NoPIN"
	case HasPIN:
		return "HasPIN"
	}
	return "Not a PINStatus"
}

// Identity is the base Identity file for serialziation/deserialization
type Identity struct {
	Version     uint8
	PIN         PINStatus
	Private     tpm2.TPM2BPrivate
	Public      tpm2.TPM2BPublic
	SRKName     *tpm2.TPM2BName
	SeedPrivate tpm2.TPM2BPrivate
	SeedPublic  tpm2.TPM2BPublic
	MLKEMPublic []byte

	// Private fields for implementation details
	publickey   *ecdh.PublicKey
	mlkemPubKey *mlkem.EncapsulationKey768
	p           *plugin.Plugin
	tpm         transport.TPMCloser
	pin         func() ([]byte, error)
}

var _ age.Identity = &Identity{}

func (i *Identity) checktpm() bool {
	// We need to check if we have passed a hw device
	// TODO: Figure out a better relationship between identities
	// identity -> TPM enabled identity -> ( TPMTagIdentity || TPMIdentity )
	return i.tpm == nil
}

func (i *Identity) Callbacks(plugin *plugin.Plugin, tpm transport.TPMCloser, pin func() ([]byte, error)) {
	i.p = plugin
	i.tpm = tpm
	i.pin = pin
}

func (i *Identity) IsHybrid() bool {
	return i.Version >= 3 && i.mlkemPubKey != nil
}

func (i *Identity) Unwrap(stanzas []*age.Stanza) (fileKey []byte, err error) {
	if i.checktpm() {
		panic("missing tpm or age.Plugin access")
	}
	var resp age.Identity
	for _, stanza := range stanzas {
		if i.IsHybrid() {
			switch stanza.Type {
			case "mlkem768p256tagv2", "mlkem768p256tag":
				resp = NewTPMTagIdentity(i.tpm, i.pin, i)
			default:
				// Never allow a PQ hybrid identity to unwrap classic stanzas.
				continue
			}
		} else {
			switch stanza.Type {
			case "p256tag", "p256tagv2":
				resp = NewTPMTagIdentity(i.tpm, i.pin, i)
			case "tpm-ecc":
				if i.p != nil {
					if err := i.p.DisplayMessage("The file was encrypted with a previous version of age-plugin-tpm. Please re-encrypt the file!"); err != nil {
						return nil, fmt.Errorf("failed displaying message: %v", err)
					}
				}
				resp = NewTPMIdentity(i.tpm, i.pin, i)
			default:
				continue
			}
		}
		fileKey, err := resp.Unwrap([]*age.Stanza{stanza})
		if errors.Is(err, age.ErrIncorrectIdentity) {
			continue
		}
		return fileKey, err
	}
	return nil, age.ErrIncorrectIdentity
}

func (i *Identity) Publickey() *ecdh.PublicKey {
	return i.publickey
}

func (i *Identity) Serialize() []any {
	return []interface{}{
		&i.Version,
		&i.PIN,
	}
}

// TPMRecipient returns the legacy tpm-ecc recipient for classic (v1/v2) identities,
// or nil for post-quantum hybrid identities (which must never be downgraded to classic).
func (i *Identity) TPMRecipient() *TPMRecipient {
	if i.IsHybrid() {
		return nil
	}
	return NewTPMRecipient(i.publickey)
}

func (i *Identity) Recipient() (*tag.Recipient, error) {
	if i.IsHybrid() {
		return NewHybridTagRecipient(i.mlkemPubKey, i.publickey)
	}
	return NewTagRecipient(i.publickey)
}

func (i *Identity) HasPIN() bool {
	return i.PIN == HasPIN
}

func (i *Identity) String() string {
	var b bytes.Buffer
	for _, v := range i.Serialize() {
		binary.Write(&b, binary.BigEndian, v)
	}

	var pub []byte
	if i.Version >= 3 {
		// Version 3 places the TPMAlgKeyedHash sealed seed before the ECC key so
		// legacy decoders (v1.0.1 / pre-v3) fail in PublicToECDH instead of
		// silently exporting a classic age1tag1... recipient.
		pub = append(pub, tpm2.Marshal(i.SeedPublic)...)
		pub = append(pub, tpm2.Marshal(i.SeedPrivate)...)
		pub = binary.BigEndian.AppendUint16(pub, uint16(len(i.MLKEMPublic)))
		pub = append(pub, i.MLKEMPublic...)
		pub = append(pub, tpm2.Marshal(i.Public)...)
		pub = append(pub, tpm2.Marshal(i.Private)...)
		pub = append(pub, tpm2.Marshal(i.SRKName)...)
	} else {
		pub = append(pub, tpm2.Marshal(i.Public)...)
		pub = append(pub, tpm2.Marshal(i.Private)...)
		if i.Version > 1 {
			pub = append(pub, tpm2.Marshal(i.SRKName)...)
		}
	}
	b.Write(pub)

	return plugin.EncodeIdentity(PluginName, b.Bytes())
}

func DecodeIdentity(s string) (*Identity, error) {
	var key Identity
	name, b, err := plugin.ParseIdentity(s)
	if err != nil {
		return nil, err
	}
	if name != PluginName {
		return nil, fmt.Errorf("invalid hrp")
	}
	r := bytes.NewBuffer(b)
	for _, f := range key.Serialize() {
		if err := binary.Read(r, binary.BigEndian, f); err != nil {
			return nil, err
		}
	}
	if key.Version < 1 || key.Version > 3 {
		return nil, fmt.Errorf("unsupported identity version: %d", key.Version)
	}

	if key.Version >= 3 {
		seedPublic, err := tpm2.Unmarshal[tpm2.TPM2BPublic](r.Bytes())
		if err != nil {
			return nil, fmt.Errorf("failed parsing sealed seed TPMTPublic: %v", err)
		}
		seedContents, err := seedPublic.Contents()
		if err != nil {
			return nil, fmt.Errorf("failed reading sealed seed TPMTPublic contents: %v", err)
		}
		if seedContents.Type != tpm2.TPMAlgKeyedHash {
			return nil, fmt.Errorf("unexpected sealed seed object type: 0x%x", seedContents.Type)
		}
		r.Next(len(seedPublic.Bytes()) + 2)

		seedPrivate, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](r.Bytes())
		if err != nil {
			return nil, fmt.Errorf("failed parsing sealed seed TPMTPrivate: %v", err)
		}
		r.Next(len(seedPrivate.Buffer) + 2)

		var ekLen uint16
		if err := binary.Read(r, binary.BigEndian, &ekLen); err != nil {
			return nil, fmt.Errorf("failed reading ML-KEM public key length: %v", err)
		}
		if int(ekLen) != mlkem.EncapsulationKeySize768 {
			return nil, fmt.Errorf("invalid ML-KEM public key length: %d", ekLen)
		}
		if r.Len() < int(ekLen) {
			return nil, fmt.Errorf("truncated ML-KEM public key")
		}
		ekBytes := make([]byte, ekLen)
		copy(ekBytes, r.Next(int(ekLen)))

		ek, err := mlkem.NewEncapsulationKey768(ekBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid ML-KEM-768 public key: %v", err)
		}

		public, err := tpm2.Unmarshal[tpm2.TPM2BPublic](r.Bytes())
		if err != nil {
			return nil, fmt.Errorf("failed parsing TPMTPublic: %v", err)
		}
		r.Next(len(public.Bytes()) + 2)

		private, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](r.Bytes())
		if err != nil {
			return nil, fmt.Errorf("failed parsing TPMTPrivate: %v", err)
		}
		r.Next(len(private.Buffer) + 2)

		ecdhKey, err := PublicToECDH(*public)
		if err != nil {
			return nil, err
		}

		srkName, err := tpm2.Unmarshal[tpm2.TPM2BName](r.Bytes())
		if err != nil {
			return nil, err
		}
		r.Next(len(srkName.Buffer) + 2)

		if r.Len() != 0 {
			return nil, fmt.Errorf("unexpected trailing bytes in v3 identity: %d", r.Len())
		}

		key.SeedPublic = *seedPublic
		key.SeedPrivate = *seedPrivate
		key.MLKEMPublic = ekBytes
		key.mlkemPubKey = ek
		key.Public = *public
		key.Private = *private
		key.publickey = ecdhKey
		key.SRKName = srkName
		return &key, nil
	}

	public, err := tpm2.Unmarshal[tpm2.TPM2BPublic](r.Bytes())
	if err != nil {
		return nil, fmt.Errorf("failed parsing TPMTPublic: %v", err)
	}
	r.Next(len(public.Bytes()) + 2)

	private, err := tpm2.Unmarshal[tpm2.TPM2BPrivate](r.Bytes())
	if err != nil {
		return nil, fmt.Errorf("failed parsing TPMTPrivate: %v", err)
	}
	r.Next(len(private.Buffer) + 2)

	key.Public = *public
	key.Private = *private

	// Parse out the public key early
	ecdhKey, err := PublicToECDH(*public)
	if err != nil {
		return nil, err
	}

	key.publickey = ecdhKey

	if key.Version > 1 {
		srkName, err := tpm2.Unmarshal[tpm2.TPM2BName](r.Bytes())
		if err != nil {
			return nil, err
		}
		r.Next(len(srkName.Buffer) + 2)
		key.SRKName = srkName
	}

	return &key, nil
}

func ParseIdentity(f io.Reader) (*Identity, error) {
	// Same parser as age
	const privateKeySizeLimit = 1 << 24 // 16 MiB
	scanner := bufio.NewScanner(io.LimitReader(f, privateKeySizeLimit))
	var n int
	for scanner.Scan() {
		n++
		line := scanner.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}

		identity, err := DecodeIdentity(line)
		if err != nil {
			return nil, fmt.Errorf("error at line %d: %v", n, err)
		}
		return identity, nil
	}
	return nil, fmt.Errorf("no identities found")
}

var marshalTemplate = `
# Created: %s
`

func MarshalIdentity(i *Identity, recipient fmt.Stringer, w io.Writer) error {
	s := fmt.Sprintf(marshalTemplate, time.Now())
	s = strings.TrimSpace(s)
	fmt.Fprintf(w, "%s\n", s)
	fmt.Fprintf(w, "# Recipient: %s\n", recipient.String())
	fmt.Fprintf(w, "\n%s\n", i.String())
	return nil
}
