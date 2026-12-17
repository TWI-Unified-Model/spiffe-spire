package run

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	credentialacquisition "github.com/TWI-Unified-Model/tacra/casserver"
	"github.com/hashicorp/hcl/hcl/token"
	"github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/spire/test/spiretest"
	"github.com/stretchr/testify/require"
)

// credentialAcquisitionBlock is a credential_acquisition block with every
// kind of block that the configuration of the Plug-in has: its own settings,
// a Verifier, a Target, the Secret Vault and the Credential Authority.
const credentialAcquisitionBlock = `
        credential_acquisition {
            acceptable_evidence = ["application/vnd.veraison.tsm-report+cbor"]
            ear_max_age = "2m"
            verifier "veraison" {
                kind = "veraison"
                url = "https://localhost:8443"
                ear_key_path = "/keys/veraison.ear.jwk"
                provider = "sev_guest"
                submods = ["SEVSNP"]
            }
            target "spiffe://example.org" {
                mode = "enroll"
                verifiers = ["veraison"]
                acceptable_csk = ["ecdsa-p384-sha384"]
                measurements = ["` + launchMeasurement + `"]
            }
            secret_vault {
                kind = "json"
                url = "https://localhost:9102"
            }
            credential_authority {
                provisioner = "tacra"
            }
        }`

// parseWithExperimental writes a configuration of the Server that has the
// given text inside its experimental block, and parses the file.
func parseWithExperimental(t *testing.T, experimental string) *Config {
	path := filepath.Join(t.TempDir(), "server.conf")
	require.NoError(t, os.WriteFile(path, []byte(`
server {
    bind_address = "127.0.0.1"
    bind_port = "8081"
    trust_domain = "example.org"
    data_dir = "./.data"
    experimental {`+experimental+`
    }
}
`), 0o600))
	c, err := ParseFile(path, false)
	require.NoError(t, err)
	return c
}

// A key inside the credential_acquisition block that the Plug-in does not
// declare is recorded under the path that leads to it, whatever the block
// that holds it, and the check of the Server for unknown configuration
// reports it.
func TestParseFileRecordsUnknownCredentialAcquisitionKeys(t *testing.T) {
	for _, tt := range []struct {
		name string
		// misspell holds pairs: a text of the block, and the text that
		// replaces it.
		misspell []string
		expect   []string
	}{
		{
			name: "every key is declared",
		},
		{
			name:     "a setting of the block",
			misspell: []string{"ear_max_age =", "ear_max_agee ="},
			expect:   []string{"ear_max_agee"},
		},
		{
			name:     "a setting of a Target",
			misspell: []string{"acceptable_csk =", "acceptable_cks ="},
			expect:   []string{"target[spiffe://example.org].acceptable_cks"},
		},
		{
			name:     "a setting of a Verifier",
			misspell: []string{"submods =", "submod ="},
			expect:   []string{"verifier[veraison].submod"},
		},
		{
			name:     "a setting of the Secret Vault",
			misspell: []string{`kind = "json"`, `kindd = "json"`},
			expect:   []string{"secret_vault.kindd"},
		},
		{
			name:     "a setting of the Credential Authority",
			misspell: []string{"provisioner =", "provisoner ="},
			expect:   []string{"credential_authority.provisoner"},
		},
		{
			name:     "a block",
			misspell: []string{"secret_vault {", "secret_vaults {"},
			expect:   []string{"secret_vaults"},
		},
		{
			name:     "two settings",
			misspell: []string{"ear_max_age =", "ear_max_agee =", "acceptable_csk =", "acceptable_cks ="},
			expect:   []string{"ear_max_agee", "target[spiffe://example.org].acceptable_cks"},
		},
		{
			name: "a setting of the block, when the block is written twice",
			misspell: []string{`            verifier "veraison" {`, `        }
        credential_acquisition {
            ear_skeww = "1s"
            verifier "veraison" {`},
			expect: []string{"ear_skeww"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for i := 0; i < len(tt.misspell); i += 2 {
				require.Equal(t, 1, strings.Count(credentialAcquisitionBlock, tt.misspell[i]), tt.misspell[i])
			}
			c := parseWithExperimental(t, strings.NewReplacer(tt.misspell...).Replace(credentialAcquisitionBlock))
			require.Equal(t, tt.expect, slices.Sorted(maps.Keys(c.Server.Experimental.CredentialAcquisitionUnusedKeyPositions)))

			log, hook := test.NewNullLogger()
			err := checkForUnknownConfig(c, log)
			if tt.expect == nil {
				require.NoError(t, err)
				require.Empty(t, hook.AllEntries())
				return
			}
			require.EqualError(t, err, "unknown configuration detected")
			spiretest.AssertLogs(t, hook.AllEntries(), []spiretest.LogEntry{{
				Level:   logrus.ErrorLevel,
				Message: "Unknown configuration detected",
				Data: logrus.Fields{
					"section": "experimental.credential_acquisition",
					"keys":    strings.Join(tt.expect, ","),
				},
			}})
		})
	}
}

// A struct that embeds another struct is left as it is, and its keys are not
// recorded: HCL flattens an embedded struct or skips it.
func TestRecordingUnusedKeysLeavesAStructThatEmbedsAnother(t *testing.T) {
	embedding := reflect.TypeFor[struct {
		token.Pos
		Name string `hcl:"name"`
	}]()
	require.Equal(t, embedding, recordingUnusedKeys(embedding))

	plain := reflect.TypeFor[struct {
		Name string `hcl:"name"`
	}]()
	_, records := recordingUnusedKeys(plain).FieldByName(unusedKeyPositionsField)
	require.True(t, records)
}

// A configuration without the block does not record any key.
func TestParseFileWithoutCredentialAcquisition(t *testing.T) {
	c := parseWithExperimental(t, "")
	require.Nil(t, c.Server.Experimental.CredentialAcquisition)
	require.Empty(t, c.Server.Experimental.CredentialAcquisitionUnusedKeyPositions)
}

// The keys that ParseFile recorded reach the configuration that the run
// command checks: the merge of the file with the command line keeps them.
func TestMergeInputKeepsUnknownCredentialAcquisitionKeys(t *testing.T) {
	parsed := parseWithExperimental(t, strings.Replace(credentialAcquisitionBlock, "acceptable_csk =", "acceptable_cks =", 1))
	recorded := parsed.Server.Experimental.CredentialAcquisitionUnusedKeyPositions
	require.Len(t, recorded, 1)

	merged, err := mergeInput(parsed, &serverConfig{})
	require.NoError(t, err)
	require.Equal(t, recorded, merged.Server.Experimental.CredentialAcquisitionUnusedKeyPositions)
}

// SPIRE Server does not start with a key inside the block that the Plug-in
// does not declare, unless it is told to allow unknown configuration.
func TestNewServerConfigRefusesUnknownCredentialAcquisitionKeys(t *testing.T) {
	const target = "spiffe://example.org"
	c := defaultValidConfig()
	c.Server.Experimental.CredentialAcquisition = &credentialacquisition.Config{
		AcceptableEvidence: []string{"application/vnd.veraison.tsm-report+cbor"},
		Verifier: map[string]*credentialacquisition.VerifierConfig{"veraison": {
			URL: "https://localhost:8443", EARKeyPath: "/keys/veraison.ear.jwk", Provider: "sev_guest", Submods: []string{"SEVSNP"},
		}},
		Target: map[string]*credentialacquisition.TargetConfig{target: {
			Mode: "enroll", Verifiers: []string{"veraison"}, Measurements: []string{launchMeasurement},
		}},
	}
	c.Server.Experimental.CredentialAcquisitionUnusedKeyPositions = map[string][]token.Pos{
		"target[" + target + "].acceptable_cks": {{Line: 12, Column: 17}},
	}

	_, err := NewServerConfig(c, nil, false)
	require.EqualError(t, err, "unknown configuration detected")

	sc, err := NewServerConfig(c, nil, true)
	require.NoError(t, err)
	require.NotNil(t, sc.CredentialAcquisition)
}
