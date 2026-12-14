package provision

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// The part of cert-manager's Certificate this package writes. Only these
// fields are set, and nothing else writes the spec of these objects, so a
// write from this narrower type loses nothing. Status is a subresource and
// not touched. Declared here rather than imported, to take no dependency on
// cert-manager's module for five fields.

// CertificateGVK is cert-manager's Certificate.
var CertificateGVK = schema.GroupVersionKind{Group: "cert-manager.io", Version: "v1", Kind: "Certificate"}

// Certificate is a cert-manager Certificate.
type Certificate struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              CertificateSpec `json:"spec"`
}

// CertificateSpec is what this package sets of a Certificate's spec.
type CertificateSpec struct {
	SecretName     string                  `json:"secretName"`
	SecretTemplate *CertificateSecretMeta  `json:"secretTemplate,omitempty"`
	CommonName     string                  `json:"commonName,omitempty"`
	Usages         []string                `json:"usages,omitempty"`
	PrivateKey     *CertificatePrivateKey  `json:"privateKey,omitempty"`
	Duration       *metav1.Duration        `json:"duration,omitempty"`
	RenewBefore    *metav1.Duration        `json:"renewBefore,omitempty"`
	IssuerRef      CertificateIssuerRefObj `json:"issuerRef"`
}

// CertificateSecretMeta labels the Secret cert-manager makes.
type CertificateSecretMeta struct {
	Labels map[string]string `json:"labels,omitempty"`
}

// CertificatePrivateKey is the key's algorithm and rotation.
type CertificatePrivateKey struct {
	Algorithm      string `json:"algorithm,omitempty"`
	Size           int    `json:"size,omitempty"`
	RotationPolicy string `json:"rotationPolicy,omitempty"`
}

// CertificateIssuerRefObj names the Issuer.
type CertificateIssuerRefObj struct {
	Name  string `json:"name"`
	Kind  string `json:"kind,omitempty"`
	Group string `json:"group,omitempty"`
}

// CertificateList is a list of Certificates.
type CertificateList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []Certificate `json:"items"`
}

// DeepCopyInto copies c into out.
func (c *Certificate) DeepCopyInto(out *Certificate) {
	*out = *c
	out.TypeMeta = c.TypeMeta
	c.ObjectMeta.DeepCopyInto(&out.ObjectMeta)
	s := c.Spec
	if s.SecretTemplate != nil {
		t := &CertificateSecretMeta{}
		if s.SecretTemplate.Labels != nil {
			t.Labels = make(map[string]string, len(s.SecretTemplate.Labels))
			for k, v := range s.SecretTemplate.Labels {
				t.Labels[k] = v
			}
		}
		s.SecretTemplate = t
	}
	if s.Usages != nil {
		s.Usages = append([]string(nil), s.Usages...)
	}
	if s.PrivateKey != nil {
		k := *s.PrivateKey
		s.PrivateKey = &k
	}
	if s.Duration != nil {
		d := *s.Duration
		s.Duration = &d
	}
	if s.RenewBefore != nil {
		d := *s.RenewBefore
		s.RenewBefore = &d
	}
	out.Spec = s
}

// DeepCopy returns a copy of c.
func (c *Certificate) DeepCopy() *Certificate {
	if c == nil {
		return nil
	}
	out := new(Certificate)
	c.DeepCopyInto(out)
	return out
}

// DeepCopyObject implements runtime.Object.
func (c *Certificate) DeepCopyObject() runtime.Object { return c.DeepCopy() }

// DeepCopyObject implements runtime.Object.
func (l *CertificateList) DeepCopyObject() runtime.Object {
	if l == nil {
		return nil
	}
	out := &CertificateList{TypeMeta: l.TypeMeta}
	l.ListMeta.DeepCopyInto(&out.ListMeta)
	if l.Items != nil {
		out.Items = make([]Certificate, len(l.Items))
		for i := range l.Items {
			l.Items[i].DeepCopyInto(&out.Items[i])
		}
	}
	return out
}

// AddToScheme registers the Certificate types.
func AddToScheme(s *runtime.Scheme) error {
	gv := CertificateGVK.GroupVersion()
	s.AddKnownTypeWithName(CertificateGVK, &Certificate{})
	s.AddKnownTypeWithName(gv.WithKind("CertificateList"), &CertificateList{})
	metav1.AddToGroupVersion(s, gv)
	return nil
}
