package main

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/TWI-Unified-Model/tacra/platform"
	"github.com/TWI-Unified-Model/tacra/platform/azuretdx"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
)

// An Enrollment uses the first CSK algorithm of the Workload that the
// Credential Authority accepts, whatever the order of its list.
func TestChooseCSKAlgorithm(t *testing.T) {
	for _, tt := range []struct {
		name            string
		acceptable      []string
		expectSigning   platform.SigningAlgorithm
		expectSignature x509.SignatureAlgorithm
	}{
		{
			name:            "ECDSA P-256 alone",
			acceptable:      []string{cskECDSAP256},
			expectSigning:   platform.SigningAlgorithmECDSAP256,
			expectSignature: x509.ECDSAWithSHA256,
		},
		{
			name:            "ECDSA P-384 alone",
			acceptable:      []string{cskECDSAP384},
			expectSigning:   platform.SigningAlgorithmECDSAP384,
			expectSignature: x509.ECDSAWithSHA384,
		},
		{
			name:            "both, ECDSA P-384 listed first",
			acceptable:      []string{cskECDSAP384, cskECDSAP256},
			expectSigning:   platform.SigningAlgorithmECDSAP256,
			expectSignature: x509.ECDSAWithSHA256,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			algorithm, err := chooseCSKAlgorithm(tt.acceptable)
			require.NoError(t, err)
			require.Equal(t, tt.expectSigning, algorithm.signing)
			require.Equal(t, tt.expectSignature, algorithm.signature)
		})
	}

	const unsupported = "rsa-2048-sha256"
	_, err := chooseCSKAlgorithm([]string{unsupported})
	require.EqualError(t, err, fmt.Sprintf("the Credential Authority accepts [%s], this Workload signs with [%s %s]", unsupported, cskECDSAP256, cskECDSAP384))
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
