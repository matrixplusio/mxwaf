package alerting

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Store keeps the settings in a ConfigMap and the channels' secrets in a
// Secret, both of the control plane's namespace, both made empty by the
// chart: the control plane may read and update those two by name, and
// create neither.
type Store struct {
	Reader    client.Reader
	Writer    client.Writer
	Namespace string
	ConfigMap string
	Secret    string
}

var (
	// ErrMissing is a ConfigMap or Secret that is not there.
	ErrMissing = errors.New("the alerting ConfigMap or Secret does not exist")
	// ErrConflict is a write over a version that is no longer stored.
	ErrConflict = errors.New("the alerting settings were changed since they were read")
)

// updatedAnnotation keeps when each secret was last set, as a JSON object
// of key to RFC 3339 time: the Secret's data says nothing of it.
// typesAnnotation keeps the type of the channel each was set for: a secret
// is used for a channel of that type alone, so that a channel retyped
// never sends with another's URL, even after a write that stored the
// settings and not the secrets (review L-1).
const (
	updatedAnnotation = "mxwaf.matrixplus.io/alerting-updated"
	typesAnnotation   = "mxwaf.matrixplus.io/alerting-types"
)

// usable keeps of the Secret's data the keys set for their channel's type
// now.
func usable(st Settings, sec *corev1.Secret) Secrets {
	types := map[string]string{}
	_ = json.Unmarshal([]byte(sec.Annotations[typesAnnotation]), &types)
	out := Secrets{}
	for _, c := range st.Channels {
		for _, f := range SecretFields(c.Type) {
			k := SecretKey(c.ID, f)
			if v := sec.Data[k]; len(v) > 0 && types[k] == c.Type {
				out[k] = v
			}
		}
	}
	return out
}

// Where names the two objects.
func (s *Store) Where() (configMap, secret string) {
	return s.Namespace + "/" + s.ConfigMap, s.Namespace + "/" + s.Secret
}

func (s *Store) read(ctx context.Context) (*corev1.ConfigMap, *corev1.Secret, error) {
	var cm corev1.ConfigMap
	if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: s.ConfigMap}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, ErrMissing
		}
		return nil, nil, err
	}
	var sec corev1.Secret
	if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: s.Secret}, &sec); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil, ErrMissing
		}
		return nil, nil, err
	}
	return &cm, &sec, nil
}

// Load implements ConfigReader.
func (s *Store) Load(ctx context.Context) (Settings, Secrets, error) {
	cm, sec, err := s.read(ctx)
	if err != nil {
		return Settings{}, nil, err
	}
	st, err := parseStored(cm)
	if err != nil {
		return Settings{}, nil, err
	}
	return st, usable(st, sec), nil
}

func parseStored(cm *corev1.ConfigMap) (Settings, error) {
	raw := cm.Data[Key]
	if raw == "" {
		return Settings{}, nil
	}
	return Parse([]byte(raw))
}

// SecretState says of one secret whether it is set, and since when.
type SecretState struct {
	Set     bool       `json:"set"`
	Updated *time.Time `json:"updated,omitempty"`
}

// View is what may be shown: the settings, and of the secrets only whether
// each is set. Webhook URLs are shown as scheme and host.
type View struct {
	Settings Settings               `json:"settings"`
	Secrets  map[string]SecretState `json:"secrets"`
	// URLs are the channels' destinations, scheme and host only.
	URLs map[string]string `json:"urls"`
	// Versions, as last read, that a write names.
	ConfigMapVersion string `json:"configMapVersion"`
	SecretVersion    string `json:"secretVersion"`
	// Unreadable: what is stored does not pass, and is shown as empty.
	Unreadable bool `json:"unreadable,omitempty"`
}

// Get reads what may be shown.
func (s *Store) Get(ctx context.Context) (View, error) {
	cm, sec, err := s.read(ctx)
	if err != nil {
		return View{}, err
	}
	v := View{Secrets: map[string]SecretState{}, URLs: map[string]string{}, ConfigMapVersion: cm.ResourceVersion, SecretVersion: sec.ResourceVersion}
	v.Settings, err = parseStored(cm)
	if err != nil {
		v.Unreadable, v.Settings = true, Settings{}
	}
	updated := map[string]time.Time{}
	_ = json.Unmarshal([]byte(sec.Annotations[updatedAnnotation]), &updated)
	use := usable(v.Settings, sec)
	for _, c := range v.Settings.Channels {
		for _, f := range SecretFields(c.Type) {
			k := SecretKey(c.ID, f)
			st := SecretState{Set: len(use[k]) > 0}
			if t, ok := updated[k]; ok && st.Set {
				st.Updated = &t
			}
			v.Secrets[k] = st
			if f == SecretURL && st.Set {
				v.URLs[c.ID] = RedactURL(string(use[k]))
			}
		}
	}
	return v, nil
}

// Change is a write: the settings in full, and the secrets to set (a
// value) or clear (empty), by key; those not named stay as they are.
type Change struct {
	Settings         Settings
	Secrets          map[string]string
	ConfigMapVersion string
	SecretVersion    string
}

// ErrPartial is a write that stored the settings but not the secrets: the
// two are separate objects, and the Secret changed meanwhile.
var ErrPartial = errors.New("the settings were stored, the secrets were not")

// Put stores a change: the ConfigMap at its version, then the Secret at
// its, which also drops the keys no channel of the new settings has. A
// conflict on the first changes nothing; on the second, the settings are
// stored and the secrets are not (ErrPartial). Settings first: a channel
// whose secret is not there yet sends nothing, while new secrets under old
// settings could send to a destination the settings shown do not name.
func (s *Store) Put(ctx context.Context, ch Change, now time.Time) (View, error) {
	cm, sec, err := s.read(ctx)
	if err != nil {
		return View{}, err
	}
	if cm.ResourceVersion != ch.ConfigMapVersion || sec.ResourceVersion != ch.SecretVersion {
		return View{}, ErrConflict
	}
	// A channel new to the settings, or of another type than it was, starts
	// with no secrets but those this change sets: never a URL or key left
	// from another channel that had its id, or from its other type.
	prev := map[string]string{}
	if old, err := parseStored(cm); err == nil {
		for _, c := range old.Channels {
			prev[c.ID] = c.Type
		}
	}
	fresh := map[string]bool{}
	for _, c := range ch.Settings.Channels {
		if t, ok := prev[c.ID]; !ok || t != c.Type {
			fresh[c.ID] = true
		}
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	if len(ch.Settings.Channels) == 0 && ch.Settings.Rules == (Rules{}) {
		delete(cm.Data, Key)
	} else {
		cm.Data[Key] = string(Encode(ch.Settings))
	}
	if err := s.Writer.Update(ctx, cm); err != nil {
		switch {
		case apierrors.IsConflict(err):
			return View{}, ErrConflict
		case apierrors.IsNotFound(err):
			return View{}, ErrMissing
		}
		return View{}, err
	}
	keep := map[string]bool{}
	for _, c := range ch.Settings.Channels {
		for _, f := range SecretFields(c.Type) {
			keep[SecretKey(c.ID, f)] = true
		}
	}
	updated := map[string]time.Time{}
	_ = json.Unmarshal([]byte(sec.Annotations[updatedAnnotation]), &updated)
	types := map[string]string{}
	_ = json.Unmarshal([]byte(sec.Annotations[typesAnnotation]), &types)
	typeOf := map[string]string{}
	for _, c := range ch.Settings.Channels {
		typeOf[c.ID] = c.Type
	}
	if sec.Data == nil {
		sec.Data = map[string][]byte{}
	}
	for k, v := range ch.Secrets {
		if !keep[k] {
			continue
		}
		if v == "" {
			delete(sec.Data, k)
			delete(updated, k)
			delete(types, k)
		} else {
			sec.Data[k] = []byte(v)
			updated[k] = now.UTC().Truncate(time.Second)
			types[k] = typeOf[ChannelOf(k)]
		}
	}
	for k := range sec.Data {
		_, set := ch.Secrets[k]
		// Not set now, and set for another type than the channel has, or
		// for a channel new to the settings: not its.
		if !keep[k] || !set && (fresh[ChannelOf(k)] || types[k] != typeOf[ChannelOf(k)]) {
			delete(sec.Data, k)
			delete(updated, k)
			delete(types, k)
		}
	}
	for k := range updated {
		if !keep[k] {
			delete(updated, k)
		}
	}
	for k := range types {
		if _, ok := sec.Data[k]; !ok {
			delete(types, k)
		}
	}
	b, _ := json.Marshal(updated)
	tb, _ := json.Marshal(types)
	if sec.Annotations == nil {
		sec.Annotations = map[string]string{}
	}
	sec.Annotations[updatedAnnotation] = string(b)
	sec.Annotations[typesAnnotation] = string(tb)
	if err := s.Writer.Update(ctx, sec); err != nil {
		if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
			return View{}, ErrPartial
		}
		return View{}, errors.Join(ErrPartial, err)
	}
	return s.Get(ctx)
}

// SecretKeys are the keys a change may name for settings s.
func SecretKeys(s Settings) []string {
	var out []string
	for _, c := range s.Channels {
		for _, f := range SecretFields(c.Type) {
			out = append(out, SecretKey(c.ID, f))
		}
	}
	slices.Sort(out)
	return out
}

// ChannelOf names the channel a secret key is of.
func ChannelOf(key string) string {
	ch, _, _ := strings.Cut(key, ".")
	return ch
}

// Rules reads the rules alone, from the ConfigMap, never the Secret: for
// the certificates' days, asked on every Gateway view (review M-2).
func (s *Store) Rules(ctx context.Context) (Rules, error) {
	var cm corev1.ConfigMap
	if err := s.Reader.Get(ctx, client.ObjectKey{Namespace: s.Namespace, Name: s.ConfigMap}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return Rules{}, ErrMissing
		}
		return Rules{}, err
	}
	st, err := parseStored(&cm)
	if err != nil {
		return Rules{}, err
	}
	return st.Rules, nil
}
