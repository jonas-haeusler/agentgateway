package cacert

import (
	"fmt"

	"istio.io/istio/pkg/kube/krt"
	"istio.io/istio/pkg/ptr"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/cert"

	"github.com/agentgateway/agentgateway/controller/api/v1alpha1/agentgateway"
)

// DefaultKey is the data key a CA bundle is read from when a reference does not name one.
const DefaultKey = corev1.ServiceAccountRootCAKey

// Kind returns the selected Kubernetes source kind for a CA reference.
func Kind(kind string) string {
	if kind == "" {
		return "ConfigMap"
	}
	return kind
}

// Key returns the data key ref reads its CA bundle from, defaulting to ca.crt.
func Key(ref agentgateway.LocalCACertificateRef) string {
	if ref.Key == "" {
		return DefaultKey
	}
	return ref.Key
}

// ClusterTrustBundle returns the trust bundle of the named ClusterTrustBundle. clusterTrustBundles is
// nil when the cluster does not serve the ClusterTrustBundle API.
func ClusterTrustBundle(
	krtctx krt.HandlerContext,
	clusterTrustBundles krt.Collection[*certificatesv1.ClusterTrustBundle],
	name string,
) (string, error) {
	if clusterTrustBundles == nil {
		return "", fmt.Errorf("the cluster does not serve the ClusterTrustBundle API")
	}
	bundle := ptr.Flatten(krt.FetchOne(krtctx, clusterTrustBundles, krt.FilterKey(name)))
	if bundle == nil {
		return "", fmt.Errorf("ClusterTrustBundle %s not found", name)
	}
	return bundle.Spec.TrustBundle, nil
}

// Resolve validates and normalizes the CA certificate selected by ref. A ConfigMap or Secret bundle
// is read from the key named by ref.Key, or ca.crt when it is unset.
func Resolve(
	krtctx krt.HandlerContext,
	configMaps krt.Collection[*corev1.ConfigMap],
	secrets krt.Collection[*corev1.Secret],
	clusterTrustBundles krt.Collection[*certificatesv1.ClusterTrustBundle],
	namespace string,
	ref agentgateway.LocalCACertificateRef,
) (string, error) {
	nn := types.NamespacedName{Namespace: namespace, Name: string(ref.Name)}
	kind := Kind(ref.Kind)
	key := Key(ref)
	source := fmt.Sprintf("%s %s key %q", kind, nn, key)
	var caCRT []byte

	switch kind {
	case "ConfigMap":
		configMap := ptr.Flatten(krt.FetchOne(krtctx, configMaps, krt.FilterObjectName(nn)))
		if configMap == nil {
			return "", fmt.Errorf("ConfigMap %s not found", nn)
		}
		value, ok := configMap.Data[key]
		if !ok || value == "" {
			return "", fmt.Errorf("error extracting CA cert from ConfigMap %s: missing key %q", nn, key)
		}
		caCRT = []byte(value)
	case "Secret":
		secret := ptr.Flatten(krt.FetchOne(krtctx, secrets, krt.FilterObjectName(nn)))
		if secret == nil {
			return "", fmt.Errorf("Secret %s not found", nn)
		}
		var ok bool
		caCRT, ok = secret.Data[key]
		if !ok || len(caCRT) == 0 {
			return "", fmt.Errorf("error extracting CA cert from Secret %s: missing key %q", nn, key)
		}
	case "ClusterTrustBundle":
		bundle, err := ClusterTrustBundle(krtctx, clusterTrustBundles, string(ref.Name))
		if err != nil {
			return "", err
		}
		caCRT = []byte(bundle)
		source = fmt.Sprintf("%s %s", kind, ref.Name)
	default:
		return "", fmt.Errorf("unsupported CA certificate reference kind %q", ref.Kind)
	}

	certificates, err := cert.ParseCertsPEM(caCRT)
	if err != nil {
		return "", fmt.Errorf("invalid CA certificate in %s: %w", source, err)
	}
	normalized, err := cert.EncodeCertificates(certificates...)
	if err != nil {
		return "", fmt.Errorf("invalid CA certificate in %s: %w", source, err)
	}
	return string(normalized), nil
}
