package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	page "filippo.io/age/plugin"
	"github.com/foxboron/age-plugin-tpm/plugin"
	"github.com/google/go-tpm/tpm2/transport/simulator"
	"github.com/spf13/cobra"
)

func TestEncryptDecrypt(t *testing.T) {
	for _, pq := range []bool{false, true} {
		name := "classic"
		if pq {
			name = "hybrid-pq"
		}
		t.Run(name, func(t *testing.T) {
			var identity *plugin.Identity
			var stanzas []*age.Stanza
			SetLogger()

			tpm, err := simulator.OpenSimulator()
			if err != nil {
				t.Fatalf("failed opening tpm: %v", err)
			}
			defer tpm.Close()

			p, err := page.New("tpm")
			if err != nil {
				t.Fatalf("%v", err)
			}

			t.Run("Create keys", func(t *testing.T) {
				var generatedKey bytes.Buffer
				pluginOptions = PluginOptions{
					Generate: true,
					PQ:       pq,
				}
				if err := RunCli(&cobra.Command{}, tpm, os.Stdin, &generatedKey); err != nil {
					t.Fatalf("Failed generating keys: %v", err)
				}
				i, err := plugin.ParseIdentity(&generatedKey)
				if err != nil {
					t.Fatalf("%v", err)
				}
				identity = i
			})

			identity.Callbacks(p, tpm, func() ([]byte, error) { return nil, nil })

			identity.Unwrap(nil)

			fileKey := []byte("0123456789abcdef")
			t.Run("Encrypt", func(t *testing.T) {
				recipient, err := identity.Recipient()
				if err != nil {
					t.Fatalf("failed getting recipient: %v", err)
				}
				stanzas, err = recipient.Wrap(fileKey)
				if err != nil {
					t.Fatalf("failed wrapping filekey: %v", err)
				}
			})

			t.Run("Decrypt", func(t *testing.T) {
				f, err := identity.Unwrap(stanzas)
				if err != nil {
					t.Fatalf("failed unwrapping filekey: %v", err)
				}
				if !bytes.Equal(fileKey, f) {
					t.Fatal("filekey are not equal")
				}
			})
		})
	}
}

func TestConvertOfflineWithoutTPMAndNoEmptyOutputOnError(t *testing.T) {
	tpm, err := simulator.OpenSimulator()
	if err != nil {
		t.Fatalf("failed opening tpm: %v", err)
	}
	defer tpm.Close()

	var generatedKey bytes.Buffer
	pluginOptions = PluginOptions{
		Generate: true,
		PQ:       true,
	}
	if err := RunCli(&cobra.Command{}, tpm, os.Stdin, &generatedKey); err != nil {
		t.Fatalf("generate hybrid key: %v", err)
	}

	tmpDir := t.TempDir()

	// 1. Conflicting --generate --pq --tpm-recipient -o must not leave a 0-byte file
	genOut := filepath.Join(tmpDir, "gen-out.txt")
	cmd := &cobra.Command{}
	pluginOptions = PluginOptions{}
	pluginFlags(cmd, &pluginOptions)
	if err := cmd.Flags().Parse([]string{"--generate", "--pq", "--tpm-recipient", "-o", genOut}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	if err := RunCli(cmd, tpm, os.Stdin, &bytes.Buffer{}); err == nil {
		t.Fatalf("expected error for --pq with --tpm-recipient")
	}
	if _, err := os.Stat(genOut); !os.IsNotExist(err) {
		t.Fatalf("expected %s not to exist after validation error, stat err=%v", genOut, err)
	}

	// 2. -y --tpm-recipient -o on a hybrid identity must fail without creating 0-byte file,
	//    and then succeed offline (tpm == nil) when retried without --tpm-recipient.
	convOut := filepath.Join(tmpDir, "recipient.txt")
	pluginOptions = PluginOptions{
		Convert:           true,
		OldStyleRecipient: true,
		OutputFile:        convOut,
	}
	if err := RunCli(&cobra.Command{}, nil, bytes.NewReader(generatedKey.Bytes()), &bytes.Buffer{}); err == nil {
		t.Fatalf("expected error converting hybrid identity with --tpm-recipient")
	}
	if _, err := os.Stat(convOut); !os.IsNotExist(err) {
		t.Fatalf("expected %s not to exist after convert error, stat err=%v", convOut, err)
	}

	// Retry offline (tpm == nil) to the same -o path
	pluginOptions = PluginOptions{
		Convert:    true,
		OutputFile: convOut,
	}
	if err := RunCli(&cobra.Command{}, nil, bytes.NewReader(generatedKey.Bytes()), &bytes.Buffer{}); err != nil {
		t.Fatalf("offline convert without TPM failed: %v", err)
	}
	data, err := os.ReadFile(convOut)
	if err != nil {
		t.Fatalf("read recipient file: %v", err)
	}
	if !strings.HasPrefix(string(data), "age1tagpq1") {
		t.Fatalf("expected age1tagpq1 recipient, got %q", string(data))
	}
}
