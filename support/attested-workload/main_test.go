package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"
	"testing"

	"github.com/TWI-Unified-Model/tacra/constants"
	"github.com/TWI-Unified-Model/tacra/container"
	"github.com/TWI-Unified-Model/tacra/platform"
	"github.com/TWI-Unified-Model/tacra/platform/azuretdx"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

// testPlugin is a Platform Plug-in that generates keys for the given
// algorithms: for any other algorithm it returns the same error as a plug-in
// that does not support the algorithm.
type testPlugin struct {
	platform.Plugin
	cskAlgorithms []platform.SigningAlgorithm
	cekAlgorithms []platform.EncryptionAlgorithm
}

func (p testPlugin) GenerateCSK(alg platform.SigningAlgorithm) (*platform.KeyPair, error) {
	if !slices.Contains(p.cskAlgorithms, alg) {
		return nil, fmt.Errorf("%w: %d", platform.ErrUnsupportedSigningAlgorithm, alg)
	}
	if alg == platform.SigningAlgorithmECDSAP384 {
		return platform.NewP384KeyPair()
	}
	return platform.NewP256KeyPair()
}

func (p testPlugin) GenerateCEK(alg platform.EncryptionAlgorithm) (*platform.KeyPair, error) {
	if !slices.Contains(p.cekAlgorithms, alg) {
		return nil, fmt.Errorf("%w: %d", platform.ErrUnsupportedEncryptionAlgorithm, alg)
	}
	if alg == platform.EncryptionAlgorithmMLKEM768P256 {
		return platform.NewMLKEM768P256KeyPair()
	}
	return platform.NewP256KeyPair()
}

// An Enrollment uses the first CSK algorithm of the list of acceptable
// algorithms that the Workload supports. It is an error when the list is
// empty, or when the Workload does not support any algorithm on the list.
func TestGenerateCSK(t *testing.T) {
	p256, p384 := constants.CSKAlgorithmECDSAP256, constants.CSKAlgorithmECDSAP384
	both := []platform.SigningAlgorithm{platform.SigningAlgorithmECDSAP256, platform.SigningAlgorithmECDSAP384}
	const unknown = "a name that the Workload does not know"
	for _, tt := range []struct {
		name            string
		ciphers         []string
		supported       []platform.SigningAlgorithm
		expectCurve     elliptic.Curve
		expectSignature x509.SignatureAlgorithm
	}{
		{name: "ECDSA P-256 alone", ciphers: []string{p256}, supported: both, expectCurve: elliptic.P256(), expectSignature: x509.ECDSAWithSHA256},
		{name: "ECDSA P-384 alone", ciphers: []string{p384}, supported: both, expectCurve: elliptic.P384(), expectSignature: x509.ECDSAWithSHA384},
		{name: "both, ECDSA P-384 listed first", ciphers: []string{p384, p256}, supported: both, expectCurve: elliptic.P384(), expectSignature: x509.ECDSAWithSHA384},
		{name: "both, ECDSA P-256 listed first", ciphers: []string{p256, p384}, supported: both, expectCurve: elliptic.P256(), expectSignature: x509.ECDSAWithSHA256},
		{name: "a name that the Workload does not know comes first", ciphers: []string{unknown, p384, p256}, supported: both,
			expectCurve: elliptic.P384(), expectSignature: x509.ECDSAWithSHA384},
		{name: "an algorithm that the Platform Plug-in does not support comes first", ciphers: []string{p384, p256},
			supported: []platform.SigningAlgorithm{platform.SigningAlgorithmECDSAP256}, expectCurve: elliptic.P256(), expectSignature: x509.ECDSAWithSHA256},
	} {
		t.Run(tt.name, func(t *testing.T) {
			csk, algorithm, err := generateCSK(testPlugin{cskAlgorithms: tt.supported}, tt.ciphers)
			require.NoError(t, err)
			key, ok := csk.Public().(*ecdsa.PublicKey)
			require.True(t, ok)
			require.Equal(t, tt.expectCurve, key.Curve)
			require.Equal(t, tt.expectSignature, algorithm.signature)
		})
	}

	for _, tt := range []struct {
		name      string
		ciphers   []string
		supported []platform.SigningAlgorithm
	}{
		{name: "an empty list", supported: both},
		{name: "a name that the Workload does not know", ciphers: []string{unknown}, supported: both},
		{name: "the CEK algorithms", ciphers: []string{container.AcceptableMLKEM768P256, container.AcceptableDHKEMP256}, supported: both},
		{name: "an algorithm that the Platform Plug-in does not support", ciphers: []string{p384},
			supported: []platform.SigningAlgorithm{platform.SigningAlgorithmECDSAP256}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			expected := "the Credential Authority does not name any CSK algorithm"
			if len(tt.ciphers) > 0 {
				expected = fmt.Sprintf("the Credential Authority accepts %q, and this Workload does not support any of them", tt.ciphers)
			}
			_, _, err := generateCSK(testPlugin{cskAlgorithms: tt.supported}, tt.ciphers)
			require.EqualError(t, err, expected)
		})
	}
}

// A Retrieval uses the first CEK algorithm of the list of acceptable
// algorithms that the Workload supports. It is an error when the list is
// empty, or when the Workload does not support any algorithm on the list.
func TestGenerateCEK(t *testing.T) {
	hybrid, p256 := container.AcceptableMLKEM768P256, container.AcceptableDHKEMP256
	both := []platform.EncryptionAlgorithm{platform.EncryptionAlgorithmMLKEM768P256, platform.EncryptionAlgorithmECDHP256}
	const unknown = "a name that the Workload does not know"
	for _, tt := range []struct {
		name      string
		ciphers   []string
		supported []platform.EncryptionAlgorithm
		expect    string
	}{
		{name: "both, MLKEM768-P256 listed first", ciphers: []string{hybrid, p256}, supported: both, expect: hybrid},
		{name: "both, ECDH P-256 listed first", ciphers: []string{p256, hybrid}, supported: both, expect: p256},
		{name: "a name that the Workload does not know comes first", ciphers: []string{unknown, hybrid, p256}, supported: both, expect: hybrid},
		{name: "an algorithm that the Platform Plug-in does not support comes first", ciphers: []string{hybrid, p256},
			supported: []platform.EncryptionAlgorithm{platform.EncryptionAlgorithmECDHP256}, expect: p256},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cek, name, err := generateCEK(testPlugin{cekAlgorithms: tt.supported}, tt.ciphers)
			require.NoError(t, err)
			require.Equal(t, tt.expect, name)
			cekPub, err := platform.CEKPub(cek.Public())
			require.NoError(t, err)
			suite, err := container.SuiteOfCEKPub(cekPub)
			require.NoError(t, err)
			expected, ok := container.SuiteOf(tt.expect)
			require.True(t, ok)
			require.Equal(t, expected, suite)
		})
	}

	for _, tt := range []struct {
		name      string
		ciphers   []string
		supported []platform.EncryptionAlgorithm
	}{
		{name: "an empty list", supported: both},
		{name: "a name that the Workload does not know", ciphers: []string{unknown}, supported: both},
		{name: "the CSK algorithms", ciphers: []string{constants.CSKAlgorithmECDSAP256, constants.CSKAlgorithmECDSAP384}, supported: both},
		{name: "an algorithm that the Platform Plug-in does not support", ciphers: []string{hybrid},
			supported: []platform.EncryptionAlgorithm{platform.EncryptionAlgorithmECDHP256}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			expected := "the Secret Vault does not name any CEK algorithm"
			if len(tt.ciphers) > 0 {
				expected = fmt.Sprintf("the Secret Vault accepts %q, and this Workload does not support any of them", tt.ciphers)
			}
			_, _, err := generateCEK(testPlugin{cekAlgorithms: tt.supported}, tt.ciphers)
			require.EqualError(t, err, expected)
		})
	}
}

// An empty -azurePCRs leaves the selection of the back-end; a list is read in
// its order, and an index that is not a number is refused.
func TestParsePCRs(t *testing.T) {
	pcrs, err := parsePCRs("")
	require.NoError(t, err)
	require.Nil(t, pcrs)

	const (
		firstPCR    = 11
		secondPCR   = 15
		thirdPCR    = 16
		listedPCRs  = "11, 15,16"
		invalidPCRs = "11,x"
	)
	pcrs, err = parsePCRs(listedPCRs)
	require.NoError(t, err)
	require.Equal(t, []int{firstPCR, secondPCR, thirdPCR}, pcrs)

	_, err = parsePCRs(invalidPCRs)
	require.Error(t, err)
}

// The launch of an Azure TDX Evidence is read from the TDX quote it carries,
// whatever field comes before it.
func TestDescribeAzureTDXReport(t *testing.T) {
	// The fields of the Evidence of platform/azuretdx: the quote, and a field
	// written before it in this message; then the layout of a TDX quote that
	// describeTDXQuote reads, and the values the test writes into it.
	const (
		quoteField     = 1
		varDataField   = 3
		quoteHeaderLen = 48
		quoteBodyLen   = 584
		mrtdOffset     = 136
		mrtdLen        = 48
		quoteVersion   = 4
		mrtdFill       = 0xab
	)
	quote := make([]byte, quoteHeaderLen+quoteBodyLen)
	quote[0] = quoteVersion
	copy(quote[quoteHeaderLen+mrtdOffset:], bytes.Repeat([]byte{mrtdFill}, mrtdLen))

	var token []byte
	token = protowire.AppendTag(token, varDataField, protowire.BytesType)
	token = protowire.AppendBytes(token, []byte("{}"))
	token = protowire.AppendTag(token, quoteField, protowire.BytesType)
	token = protowire.AppendBytes(token, quote)

	r := &result{}
	describeReport(r, azuretdx.MediaType, token)
	require.Equal(t, teeAzureTDX, r.ReportProvider)
	require.Equal(t, uint32(quoteVersion), r.ReportVersion)
	require.Equal(t, hex.EncodeToString(bytes.Repeat([]byte{mrtdFill}, mrtdLen)), r.ReportMeasurement)

	require.Nil(t, azureTDXQuote(token[:len(token)-1]), "expected nil for a truncated Evidence")
}
