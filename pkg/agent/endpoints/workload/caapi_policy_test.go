package workload

import (
	"testing"

	"github.com/TWI-Unified-Model/tacra/container"
	caapiv1 "github.com/TWI-Unified-Model/tacra/gen/go/caapi/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The policy decides, not the order in which the Server lists what it
// accepts: the first allowed CEK algorithm that the Server accepts is the one
// of the Retrieval.
func TestCAAPIPolicyOrder(t *testing.T) {
	hybrid, p256 := DefaultCAAPIPolicy().cekAlgorithms[0], DefaultCAAPIPolicy().cekAlgorithms[1]
	both := []string{container.AcceptableDHKEMP256, container.AcceptableMLKEM768P256}
	for _, tt := range []struct {
		name       string
		policy     CAAPIPolicy
		acceptable []string
		expect     caapiv1.EncryptionAlgorithm
	}{
		{
			name:       "MLKEM768-P256 first, and the Server accepts both",
			policy:     CAAPIPolicy{cekAlgorithms: []caapiCEKAlgorithm{hybrid, p256}},
			acceptable: both,
			expect:     caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_MLKEM768_P256,
		},
		{
			name:       "MLKEM768-P256 first, and the Server accepts ECDH P-256 only",
			policy:     CAAPIPolicy{cekAlgorithms: []caapiCEKAlgorithm{hybrid, p256}},
			acceptable: both[:1],
			expect:     caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256,
		},
		{
			name:       "ECDH P-256 first, and the Server accepts both",
			policy:     CAAPIPolicy{cekAlgorithms: []caapiCEKAlgorithm{p256, hybrid}},
			acceptable: both,
			expect:     caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256,
		},
		{
			name:       "ECDH P-256 only, and the Server accepts both",
			policy:     CAAPIPolicy{cekAlgorithms: []caapiCEKAlgorithm{p256}},
			acceptable: both,
			expect:     caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			algorithm, err := tt.policy.encryptionAlgorithm(tt.acceptable)
			require.NoError(t, err)
			require.Equal(t, tt.expect, algorithm)
		})
	}

	// A policy that allows MLKEM768-P256 only does not fall back to an
	// algorithm that it does not list.
	_, err := CAAPIPolicy{cekAlgorithms: []caapiCEKAlgorithm{hybrid}}.encryptionAlgorithm(both[:1])
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Equal(t, `the Server accepts the CEK algorithms ["DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"]; `+
		`the policy of the Agent allows ["MLKEM768-P256+HKDF-SHA256+AES-256-GCM"]`, status.Convert(err).Message())
}

// A list of the configuration sets the order of preference, and a list that
// is not set stands for the list of the default policy.
func TestNewCAAPIPolicy(t *testing.T) {
	policy, err := NewCAAPIPolicy(nil, nil)
	require.NoError(t, err)
	require.Equal(t, DefaultCAAPIPolicy(), policy)

	// ECDSA P-384 first: the Server accepts both CSK algorithms, and the
	// policy decides. The list of CEK algorithms is not set.
	policy, err = NewCAAPIPolicy([]string{CSKAlgorithmECDSAP384, CSKAlgorithmECDSAP256}, nil)
	require.NoError(t, err)
	signing, err := policy.signingAlgorithm([]string{CSKAlgorithmECDSAP256, CSKAlgorithmECDSAP384})
	require.NoError(t, err)
	require.Equal(t, caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_ECDSA_P384, signing)
	require.Equal(t, DefaultCAAPIPolicy().cekAlgorithms, policy.cekAlgorithms)

	// ECDH P-256 alone: MLKEM768-P256 is not allowed, although the Server
	// accepts it. The list of CSK algorithms is not set.
	policy, err = NewCAAPIPolicy(nil, []string{container.AcceptableDHKEMP256})
	require.NoError(t, err)
	encryption, err := policy.encryptionAlgorithm([]string{container.AcceptableMLKEM768P256, container.AcceptableDHKEMP256})
	require.NoError(t, err)
	require.Equal(t, caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256, encryption)
	_, err = policy.encryptionAlgorithm([]string{container.AcceptableMLKEM768P256})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Equal(t, DefaultCAAPIPolicy().cskAlgorithms, policy.cskAlgorithms)

	// The CSK algorithm "ecdsa-p521-sha512" is invented for this test: TACRA
	// does not define it.
	for _, tt := range []struct {
		name       string
		allowedCSK []string
		allowedCEK []string
		expectErr  string
	}{
		{
			name:       "an empty list of CSK algorithms",
			allowedCSK: []string{},
			expectErr:  "the list of allowed CSK algorithms is empty",
		},
		{
			name:       "an empty list of CEK algorithms",
			allowedCEK: []string{},
			expectErr:  "the list of allowed CEK algorithms is empty",
		},
		{
			name:       "a CSK algorithm that the Agent does not support",
			allowedCSK: []string{CSKAlgorithmECDSAP256, "ecdsa-p521-sha512"},
			expectErr:  `"ecdsa-p521-sha512" is not a CSK algorithm that the Agent supports; the supported CSK algorithms are ["ecdsa-p256-sha256" "ecdsa-p384-sha384"]`,
		},
		{
			name:       "a CSK algorithm in the list of CEK algorithms",
			allowedCEK: []string{CSKAlgorithmECDSAP256},
			expectErr: `"ecdsa-p256-sha256" is not a CEK algorithm that the Agent supports; ` +
				`the supported CEK algorithms are ["MLKEM768-P256+HKDF-SHA256+AES-256-GCM" "DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"]`,
		},
		{
			name:       "a CSK algorithm that is listed twice",
			allowedCSK: []string{CSKAlgorithmECDSAP256, CSKAlgorithmECDSAP384, CSKAlgorithmECDSAP256},
			expectErr:  `the CSK algorithm "ecdsa-p256-sha256" is listed twice`,
		},
		{
			name:       "a CEK algorithm that is listed twice",
			allowedCEK: []string{container.AcceptableDHKEMP256, container.AcceptableDHKEMP256},
			expectErr:  `the CEK algorithm "DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM" is listed twice`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewCAAPIPolicy(tt.allowedCSK, tt.allowedCEK)
			require.EqualError(t, err, tt.expectErr)
		})
	}
}

// Every entry of the default policy has a name and a value that CAAPI
// defines, and each name is listed once.
func TestDefaultCAAPIPolicy(t *testing.T) {
	policy := DefaultCAAPIPolicy()
	require.NotEmpty(t, policy.cskAlgorithms)
	require.NotEmpty(t, policy.cekAlgorithms)

	seen := map[string]bool{}
	for _, algorithm := range policy.cskAlgorithms {
		require.NotEmpty(t, algorithm.name)
		require.False(t, seen[algorithm.name], "the CSK algorithm %q is listed twice", algorithm.name)
		seen[algorithm.name] = true
		require.Contains(t, caapiv1.SigningAlgorithm_name, int32(algorithm.caapi))
		require.NotEqual(t, caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_UNSPECIFIED, algorithm.caapi)
	}
	for _, algorithm := range policy.cekAlgorithms {
		require.NotEmpty(t, algorithm.name)
		require.False(t, seen[algorithm.name], "the CEK algorithm %q is listed twice", algorithm.name)
		seen[algorithm.name] = true
		require.Contains(t, caapiv1.EncryptionAlgorithm_name, int32(algorithm.caapi))
		require.NotEqual(t, caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_UNSPECIFIED, algorithm.caapi)
	}
}
