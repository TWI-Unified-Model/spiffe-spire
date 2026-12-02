package workload

import (
	"slices"

	"github.com/TWI-Unified-Model/tacra/container"
	caapiv1 "github.com/TWI-Unified-Model/tacra/gen/go/caapi/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// caapiPolicy lists the CSK algorithms and the CEK suites that the Agent
// allows in a CAAPI initiation, each list in the order of preference. An
// initiation answers with the first entry of a list that the Server accepts.
type caapiPolicy struct {
	cskAlgorithms []caapiCSKAlgorithm
	cekSuites     []caapiCEKSuite
}

// caapiCSKAlgorithm is a CSK algorithm: its name among the acceptable CSK
// algorithms of the Server, and its value in CAAPI.
type caapiCSKAlgorithm struct {
	name  string
	caapi caapiv1.SigningAlgorithm
}

// caapiCEKSuite is a CEK suite: its name among the acceptable CEK suites of
// the Server, and its value in CAAPI.
type caapiCEKSuite struct {
	name  string
	caapi caapiv1.EncryptionAlgorithm
}

// cskECDSAP256 is the name of ECDSA P-256 among the acceptable CSK algorithms
// of the Server.
const cskECDSAP256 = "ecdsa-p256-sha256"

// defaultCAAPIPolicy allows every algorithm that both the Server and CAAPI
// define: ECDSA P-256 for the CSK and, for the CEK, the hybrid suite of the
// hpke-base container first and the P-256 suite second.
func defaultCAAPIPolicy() caapiPolicy {
	return caapiPolicy{
		cskAlgorithms: []caapiCSKAlgorithm{
			{name: cskECDSAP256, caapi: caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_ECDSA_P256},
		},
		cekSuites: []caapiCEKSuite{
			{name: container.AcceptableMLKEM768P256, caapi: caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_MLKEM768_P256},
			{name: container.AcceptableDHKEMP256, caapi: caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256},
		},
	}
}

// signingAlgorithm maps the CSK algorithms that the Server accepts for an
// Enrollment against the policy, and returns the first entry of the policy
// among them. It is an error when the Server does not accept any of the
// allowed CSK algorithms.
func (p caapiPolicy) signingAlgorithm(acceptable []string) (caapiv1.SigningAlgorithm, error) {
	allowed := make([]string, 0, len(p.cskAlgorithms))
	for _, algorithm := range p.cskAlgorithms {
		if slices.Contains(acceptable, algorithm.name) {
			return algorithm.caapi, nil
		}
		allowed = append(allowed, algorithm.name)
	}
	return caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_UNSPECIFIED, status.Errorf(codes.FailedPrecondition,
		"the Server accepts the CSK algorithms %q; the policy of the Agent allows %q", acceptable, allowed)
}

// encryptionAlgorithm maps the CEK suites that the Server accepts for a
// Retrieval against the policy, and returns the first entry of the policy
// among them. It is an error when the Server does not accept any of the
// allowed CEK suites.
func (p caapiPolicy) encryptionAlgorithm(acceptable []string) (caapiv1.EncryptionAlgorithm, error) {
	allowed := make([]string, 0, len(p.cekSuites))
	for _, suite := range p.cekSuites {
		if slices.Contains(acceptable, suite.name) {
			return suite.caapi, nil
		}
		allowed = append(allowed, suite.name)
	}
	return caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_UNSPECIFIED, status.Errorf(codes.FailedPrecondition,
		"the Server accepts the CEK suites %q; the policy of the Agent allows %q", acceptable, allowed)
}
