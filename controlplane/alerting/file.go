package alerting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// FileObjects keeps, on a host (docs/design/host.md), the ConfigMap and the
// Secret a Store reads and writes in one file of the control plane's own,
// mode 0600: the Store's rules (versions, which secrets a channel keeps)
// stay those of the Kubernetes edition. It serves Get and Update of those
// two objects alone; anything else is refused.
type FileObjects struct {
	Path      string
	Namespace string
	ConfigMap string
	Secret    string

	mu sync.Mutex
}

// maxFileObjects bounds the file read: settings and a few secrets per
// channel are a few KiB.
const maxFileObjects = 1 << 20

type fileObjects struct {
	ConfigMap struct {
		Version uint64            `json:"version"`
		Data    map[string]string `json:"data,omitempty"`
	} `json:"configMap"`
	Secret struct {
		Version     uint64            `json:"version"`
		Annotations map[string]string `json:"annotations,omitempty"`
		Data        map[string][]byte `json:"data,omitempty"`
	} `json:"secret"`
}

// load reads the file; one not there yet is both objects empty, at
// version 0, so that installation need not make it.
func (f *FileObjects) load() (fileObjects, error) {
	var out fileObjects
	fh, err := os.Open(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	defer fh.Close()
	info, err := fh.Stat()
	if err != nil {
		return out, err
	}
	// It holds webhook URLs and mail passwords: refused, not read, when
	// anyone but its owner, the control plane, may read or change it.
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return out, fmt.Errorf("%s must be a regular file of mode 0600", f.Path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return out, fmt.Errorf("%s must belong to the control plane's user", f.Path)
	}
	b, err := io.ReadAll(io.LimitReader(fh, maxFileObjects+1))
	if err != nil {
		return out, err
	}
	if len(b) > maxFileObjects {
		return out, fmt.Errorf("%s is larger than %d bytes", f.Path, maxFileObjects)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, fmt.Errorf("%s: %w", f.Path, err)
	}
	return out, nil
}

// save replaces the file: a temporary file of mode 0600 in the same
// directory, synced, renamed over it, the directory synced.
func (f *FileObjects) save(o fileObjects) error {
	b, err := json.MarshalIndent(o, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(f.Path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(f.Path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, f.Path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (f *FileObjects) which(key client.ObjectKey, obj client.Object) (isMap bool, err error) {
	if key.Namespace != f.Namespace {
		return false, apierrors.NewNotFound(schema.GroupResource{}, key.Name)
	}
	switch obj.(type) {
	case *corev1.ConfigMap:
		if key.Name == f.ConfigMap {
			return true, nil
		}
	case *corev1.Secret:
		if key.Name == f.Secret {
			return false, nil
		}
	default:
		return false, fmt.Errorf("alerting file: %T is not kept", obj)
	}
	return false, apierrors.NewNotFound(schema.GroupResource{}, key.Name)
}

// Get implements client.Reader for the two objects.
func (f *FileObjects) Get(_ context.Context, key client.ObjectKey, obj client.Object, _ ...client.GetOption) error {
	isMap, err := f.which(key, obj)
	if err != nil {
		return err
	}
	f.mu.Lock()
	o, err := f.load()
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if isMap {
		cm := obj.(*corev1.ConfigMap)
		*cm = corev1.ConfigMap{Data: map[string]string{}}
		for k, v := range o.ConfigMap.Data {
			cm.Data[k] = v
		}
		cm.Namespace, cm.Name, cm.ResourceVersion = key.Namespace, key.Name, strconv.FormatUint(o.ConfigMap.Version, 10)
		return nil
	}
	sec := obj.(*corev1.Secret)
	*sec = corev1.Secret{Data: map[string][]byte{}}
	if len(o.Secret.Annotations) > 0 {
		sec.Annotations = map[string]string{}
		for k, v := range o.Secret.Annotations {
			sec.Annotations[k] = v
		}
	}
	for k, v := range o.Secret.Data {
		sec.Data[k] = append([]byte(nil), v...)
	}
	sec.Namespace, sec.Name, sec.ResourceVersion = key.Namespace, key.Name, strconv.FormatUint(o.Secret.Version, 10)
	return nil
}

// Update implements client.Writer for the two objects: refused with a
// conflict, as the API server would, unless obj is at the version stored.
func (f *FileObjects) Update(_ context.Context, obj client.Object, _ ...client.UpdateOption) error {
	isMap, err := f.which(client.ObjectKeyFromObject(obj), obj)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	o, err := f.load()
	if err != nil {
		return err
	}
	conflict := apierrors.NewConflict(schema.GroupResource{}, obj.GetName(), errors.New("changed since read"))
	if isMap {
		cm := obj.(*corev1.ConfigMap)
		if cm.ResourceVersion != strconv.FormatUint(o.ConfigMap.Version, 10) {
			return conflict
		}
		o.ConfigMap.Version++
		o.ConfigMap.Data = cm.Data
		if err := f.save(o); err != nil {
			return err
		}
		cm.ResourceVersion = strconv.FormatUint(o.ConfigMap.Version, 10)
		return nil
	}
	sec := obj.(*corev1.Secret)
	if sec.ResourceVersion != strconv.FormatUint(o.Secret.Version, 10) {
		return conflict
	}
	o.Secret.Version++
	o.Secret.Annotations, o.Secret.Data = sec.Annotations, sec.Data
	if err := f.save(o); err != nil {
		return err
	}
	sec.ResourceVersion = strconv.FormatUint(o.Secret.Version, 10)
	return nil
}

var errFileObjects = errors.New("alerting file: only Get and Update of its ConfigMap and Secret")

// List implements client.Reader; nothing is listed.
func (f *FileObjects) List(context.Context, client.ObjectList, ...client.ListOption) error {
	return errFileObjects
}

// Apply implements client.Writer, refused.
func (f *FileObjects) Apply(context.Context, runtime.ApplyConfiguration, ...client.ApplyOption) error {
	return errFileObjects
}

// Create implements client.Writer, refused.
func (f *FileObjects) Create(context.Context, client.Object, ...client.CreateOption) error {
	return errFileObjects
}

// Delete implements client.Writer, refused.
func (f *FileObjects) Delete(context.Context, client.Object, ...client.DeleteOption) error {
	return errFileObjects
}

// Patch implements client.Writer, refused.
func (f *FileObjects) Patch(context.Context, client.Object, client.Patch, ...client.PatchOption) error {
	return errFileObjects
}

// DeleteAllOf implements client.Writer, refused.
func (f *FileObjects) DeleteAllOf(context.Context, client.Object, ...client.DeleteAllOfOption) error {
	return errFileObjects
}
