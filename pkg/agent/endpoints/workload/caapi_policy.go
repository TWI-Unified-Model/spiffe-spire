package workload

import (
	"fmt"
	"slices"

	"github.com/TWI-Unified-Model/tacra/container"
	caapiv1 "github.com/TWI-Unified-Model/tacra/gen/go/caapi/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// CAAPIPolicy lists the CSK algorithms and the CEK algorithms that the Agent
// allows in a CAAPI initiation, each list in the order of preference. An
// initiation answers with the first entry of a list that the Server accepts.
type CAAPIPolicy struct {
	cskAlgorithms []caapiCSKAlgorithm
	cekAlgorithms []caapiCEKAlgorithm
}

// caapiCSKAlgorithm is a CSK algorithm: its name among the acceptable CSK
// algorithms of the Server, and its value in CAAPI.
type caapiCSKAlgorithm struct {
	name  string
	caapi caapiv1.SigningAlgorithm
}

// caapiCEKAlgorithm is a CEK algorithm: its name among the acceptable CEK
// algorithms of the Server, and its value in CAAPI.
type caapiCEKAlgorithm struct {
	name  string
	caapi caapiv1.EncryptionAlgorithm
}

// caapiAlgorithm is a CSK algorithm or a CEK algorithm, with its name among
// the acceptable algorithms of the Server.
type caapiAlgorithm interface {
	algorithmName() string
}

func (a caapiCSKAlgorithm) algorithmName() string {
	return a.name
}

func (a caapiCEKAlgorithm) algorithmName() string {
	return a.name
}

// The names of ECDSA P-256 and ECDSA P-384 among the acceptable CSK
// algorithms of the Server.
const (
	CSKAlgorithmECDSAP256 = "ecdsa-p256-sha256"
	CSKAlgorithmECDSAP384 = "ecdsa-p384-sha384"
)

// supportedCSKAlgorithms lists every CSK algorithm that both the Server and
// CAAPI define, in the order of the default policy: ECDSA P-256 first and
// ECDSA P-384 second.
var supportedCSKAlgorithms = []caapiCSKAlgorithm{
	{name: CSKAlgorithmECDSAP256, caapi: caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_ECDSA_P256},
	{name: CSKAlgorithmECDSAP384, caapi: caapiv1.SigningAlgorithm_SIGNING_ALGORITHM_ECDSA_P384},
}

// supportedCEKAlgorithms lists every CEK algorithm that both the Server and
// CAAPI define, in the order of the default policy: MLKEM768-P256, the hybrid
// KEM of the hpke-base container, first and ECDH P-256 second.
var supportedCEKAlgorithms = []caapiCEKAlgorithm{
	{name: container.AcceptableMLKEM768P256, caapi: caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_MLKEM768_P256},
	{name: container.AcceptableDHKEMP256, caapi: caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_ECDH_P256},
}

// DefaultCAAPIPolicy allows every algorithm that both the Server and CAAPI
// define: for the CSK, ECDSA P-256 first and ECDSA P-384 second, and for the
// CEK, MLKEM768-P256, the hybrid KEM of the hpke-base container, first and
// ECDH P-256 second.
func DefaultCAAPIPolicy() CAAPIPolicy {
	return CAAPIPolicy{
		cskAlgorithms: slices.Clone(supportedCSKAlgorithms),
		cekAlgorithms: slices.Clone(supportedCEKAlgorithms),
	}
}

// NewCAAPIPolicy returns the policy that allows the CSK algorithms and the CEK
// algorithms that the two lists name, each list in the order of preference. A
// nil list stands for the list of the default policy. It is an error when a
// list is empty, when it names an algorithm that the Agent does not support,
// or when it names an algorithm twice.
func NewCAAPIPolicy(allowedCSKAlgorithms, allowedCEKAlgorithms []string) (CAAPIPolicy, error) {
	policy := DefaultCAAPIPolicy()
	if allowedCSKAlgorithms != nil {
		algorithms, err := allowedAlgorithms("CSK", allowedCSKAlgorithms, supportedCSKAlgorithms)
		if err != nil {
			return CAAPIPolicy{}, err
		}
		policy.cskAlgorithms = algorithms
	}
	if allowedCEKAlgorithms != nil {
		algorithms, err := allowedAlgorithms("CEK", allowedCEKAlgorithms, supportedCEKAlgorithms)
		if err != nil {
			return CAAPIPolicy{}, err
		}
		policy.cekAlgorithms = algorithms
	}
	return policy, nil
}

// allowedAlgorithms returns the supported algorithms that the list names, in
// the order of the list. The kind is CSK or CEK, for the text of an error.
func allowedAlgorithms[A caapiAlgorithm](kind string, names []string, supported []A) ([]A, error) {
	if len(names) == 0 {
		return nil, fmt.Errorf("the list of allowed %s algorithms is empty", kind)
	}
	supportedNames := make([]string, 0, len(supported))
	for _, algorithm := range supported {
		supportedNames = append(supportedNames, algorithm.algorithmName())
	}
	allowed := make([]A, 0, len(names))
	for i, name := range names {
		position := slices.Index(supportedNames, name)
		if position < 0 {
			return nil, fmt.Errorf("%q is not a %s algorithm that the Agent supports; the supported %s algorithms are %q", name, kind, kind, supportedNames)
		}
		if slices.Contains(names[:i], name) {
			return nil, fmt.Errorf("the %s algorithm %q is listed twice", kind, name)
		}
		allowed = append(allowed, supported[position])
	}
	return allowed, nil
}

// signingAlgorithm maps the CSK algorithms that the Server accepts for an
// Enrollment against the policy, and returns the first entry of the policy
// among them. It is an error when the Server does not accept any of the
// allowed CSK algorithms.
func (p CAAPIPolicy) signingAlgorithm(acceptable []string) (caapiv1.SigningAlgorithm, error) {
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

// encryptionAlgorithm maps the CEK algorithms that the Server accepts for a
// Retrieval against the policy, and returns the first entry of the policy
// among them. It is an error when the Server does not accept any of the
// allowed CEK algorithms.
func (p CAAPIPolicy) encryptionAlgorithm(acceptable []string) (caapiv1.EncryptionAlgorithm, error) {
	allowed := make([]string, 0, len(p.cekAlgorithms))
	for _, algorithm := range p.cekAlgorithms {
		if slices.Contains(acceptable, algorithm.name) {
			return algorithm.caapi, nil
		}
		allowed = append(allowed, algorithm.name)
	}
	return caapiv1.EncryptionAlgorithm_ENCRYPTION_ALGORITHM_UNSPECIFIED, status.Errorf(codes.FailedPrecondition,
		"the Server accepts the CEK algorithms %q; the policy of the Agent allows %q", acceptable, allowed)
}
