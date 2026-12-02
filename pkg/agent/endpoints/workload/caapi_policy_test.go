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
	hybrid, p256 := defaultCAAPIPolicy().cekAlgorithms[0], defaultCAAPIPolicy().cekAlgorithms[1]
	both := []string{container.AcceptableDHKEMP256, container.AcceptableMLKEM768P256}
	for _, tt := range []struct {
		name       string
		policy     caapiPolicy
		acceptable []string
		expect     caapiv1.EncryptionAlgorithm
	}{
		{
			name:       "MLKEM768-P256 first, and the Server accepts both",
			policy:     caapiPolicy{cekAlgorithms: []caapiCEKAlgorithm{hybrid, p256}},
			acceptable: both,
			expect:     caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_MLKEM768_P256,
		},
		{
			name:       "MLKEM768-P256 first, and the Server accepts ECDH P-256 only",
			policy:     caapiPolicy{cekAlgorithms: []caapiCEKAlgorithm{hybrid, p256}},
			acceptable: both[:1],
			expect:     caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256,
		},
		{
			name:       "ECDH P-256 first, and the Server accepts both",
			policy:     caapiPolicy{cekAlgorithms: []caapiCEKAlgorithm{p256, hybrid}},
			acceptable: both,
			expect:     caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256,
		},
		{
			name:       "ECDH P-256 only, and the Server accepts both",
			policy:     caapiPolicy{cekAlgorithms: []caapiCEKAlgorithm{p256}},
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
	_, err := caapiPolicy{cekAlgorithms: []caapiCEKAlgorithm{hybrid}}.encryptionAlgorithm(both[:1])
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Equal(t, `the Server accepts the CEK algorithms ["DHKEM(P-256, HKDF-SHA256)+HKDF-SHA256+AES-256-GCM"]; `+
		`the policy of the Agent allows ["MLKEM768-P256+HKDF-SHA256+AES-256-GCM"]`, status.Convert(err).Message())
}

// Every entry of the default policy has a name and a value that CAAPI
// defines, and each name is listed once.
func TestDefaultCAAPIPolicy(t *testing.T) {
	policy := defaultCAAPIPolicy()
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
