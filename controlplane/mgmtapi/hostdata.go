package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/geoip"
)

// A host's own settings for its dashboard's data (docs/design/host.md): the
// traffic statistics' switch, which a cluster keeps in Helm, and the region
// database the event store places addresses with.

// TrafficSwitchStore keeps whether the gateways keep traffic statistics.
type TrafficSwitchStore interface {
	// Get gives the switch and the version it was read at; a file that does
	// not read is off, with ErrSettingsUnreadable.
	Get(ctx context.Context) (bool, string, error)
	// Put stores the switch over the version given and gives the new one.
	Put(ctx context.Context, enabled bool, version string) (string, error)
}

// TrafficSwitchKey is the key of the switch in its object.
const TrafficSwitchKey = "traffic.json"

type trafficSwitch struct {
	Enabled bool `json:"enabled"`
}

// ParseTrafficSwitch reads the switch as stored; anything else is not
// valid, and the statistics are then off.
func ParseTrafficSwitch(raw string) (bool, error) {
	if raw == "" {
		return false, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var t trafficSwitch
	if len(raw) > 1<<10 || dec.Decode(&t) != nil || dec.More() {
		return false, ErrSettingsUnreadable
	}
	return t.Enabled, nil
}

// KubeTrafficSwitch keeps the switch in one ConfigMap, on a host one object
// of a file of the control plane's own (alerting.FileObjects), so that
// versions are those of the other settings.
type KubeTrafficSwitch struct {
	Reader          client.Reader
	Writer          client.Writer
	Namespace, Name string
}

func (k *KubeTrafficSwitch) read(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	if err := k.Reader.Get(ctx, client.ObjectKey{Namespace: k.Namespace, Name: k.Name}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, ErrSettingsMissing
		}
		return nil, err
	}
	return &cm, nil
}

// Get implements TrafficSwitchStore.
func (k *KubeTrafficSwitch) Get(ctx context.Context) (bool, string, error) {
	cm, err := k.read(ctx)
	if err != nil {
		return false, "", err
	}
	on, err := ParseTrafficSwitch(cm.Data[TrafficSwitchKey])
	return on, cm.ResourceVersion, err
}

// Put implements TrafficSwitchStore.
func (k *KubeTrafficSwitch) Put(ctx context.Context, enabled bool, version string) (string, error) {
	cm, err := k.read(ctx)
	if err != nil {
		return "", err
	}
	if cm.ResourceVersion != version {
		return "", ErrSettingsConflict
	}
	b, _ := json.Marshal(trafficSwitch{Enabled: enabled})
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	cm.Data[TrafficSwitchKey] = string(b)
	if err := k.Writer.Update(ctx, cm); err != nil {
		switch {
		case apierrors.IsConflict(err):
			return "", ErrSettingsConflict
		case apierrors.IsNotFound(err):
			return "", ErrSettingsMissing
		}
		return "", err
	}
	return cm.ResourceVersion, nil
}

const trafficResource = "settings/traffic"

type trafficSwitchView struct {
	Enabled         bool   `json:"enabled"`
	ResourceVersion string `json:"resourceVersion"`
	Problem         string `json:"problem,omitempty"`
}

// getTrafficSwitch is GET /settings/traffic.
func (s *server) getTrafficSwitch(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) || !noQuery(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	on, version, err := s.cfg.TrafficSwitch.Get(ctx)
	v := trafficSwitchView{Enabled: on, ResourceVersion: version}
	switch {
	case errors.Is(err, ErrSettingsUnreadable):
		v.Problem = "unreadable"
	case err != nil:
		s.cfg.Log.Error(err, "reading the traffic switch", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	case on:
		v.Problem = s.cfg.TrafficBlocked
	}
	writeJSON(w, http.StatusOK, v)
}

// putTrafficSwitch is PUT /settings/traffic, over the version last read.
// Recorded like any write; it relaxes nothing.
func (s *server) putTrafficSwitch(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opReplace, trafficResource, "", "", http.StatusForbidden)
		return
	}
	if len(r.URL.Query()) != 0 {
		problem(w, r, http.StatusBadRequest, "no query parameters are accepted")
		return
	}
	var body struct {
		Enabled         *bool  `json:"enabled"`
		ResourceVersion string `json:"resourceVersion"`
	}
	if !readJSON(w, r, maxSettingsBody, &body) {
		return
	}
	if body.Enabled == nil {
		problem(w, r, http.StatusBadRequest, "enabled is required")
		return
	}
	if body.ResourceVersion == "" || len(body.ResourceVersion) > 64 {
		problem(w, r, http.StatusBadRequest, "resourceVersion, as last read, is required")
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), settingsTimeout)
	defer cancel()
	rec := auditRecord{op: opReplace, resource: trafficResource}
	s.auditIntent(r, rec)
	if before, rv, err := s.cfg.TrafficSwitch.Get(ctx); (err == nil || errors.Is(err, ErrSettingsUnreadable)) && rv == body.ResourceVersion {
		rec.before, _ = json.Marshal(trafficSwitch{Enabled: before})
	} else {
		rec.beforeNote = "the version named was not the stored one"
	}
	rec.after, _ = json.Marshal(trafficSwitch{Enabled: *body.Enabled})
	version, err := s.cfg.TrafficSwitch.Put(ctx, *body.Enabled, body.ResourceVersion)
	status, outcome := http.StatusOK, "applied"
	switch {
	case errors.Is(err, ErrSettingsConflict), errors.Is(err, ErrSettingsMissing):
		status, outcome = http.StatusConflict, "refused"
	case err != nil:
		s.cfg.Log.Error(err, "writing the traffic switch", "request", requestID(r))
		status, outcome = http.StatusServiceUnavailable, "unknown"
	}
	s.audit(r, rec, status, outcome)
	switch {
	case errors.Is(err, ErrSettingsConflict), errors.Is(err, ErrSettingsMissing):
		problem(w, r, http.StatusConflict, "the settings were changed since they were read; read them again")
		return
	case err != nil:
		problem(w, r, http.StatusServiceUnavailable, "the settings may or may not have been stored; read them again")
		return
	}
	v := trafficSwitchView{Enabled: *body.Enabled, ResourceVersion: version}
	if v.Enabled {
		v.Problem = s.cfg.TrafficBlocked
	}
	writeJSON(w, http.StatusOK, v)
}

// GeoIPStore keeps the region database (geoip.Store).
type GeoIPStore interface {
	Status() geoip.Status
	Download(ctx context.Context, force bool, by string) (geoip.Status, error)
	Upload(ctx context.Context, r io.Reader, name, by string) (geoip.Status, error)
}

const (
	geoipResource = "settings/geoip"
	// geoipWriteTime is how long a download or an upload may hold its
	// request: the server's own limits are for small requests.
	geoipWriteTime = geoip.DownloadTimeout + time.Minute
)

type geoipView struct {
	geoip.Status
	Loaded bool `json:"loaded"`
}

func (s *server) geoipView(ctx context.Context, st geoip.Status) geoipView {
	return geoipView{Status: st, Loaded: st.Available && s.trafficRegionsLoaded(ctx)}
}

// getGeoIP is GET /settings/geoip.
func (s *server) getGeoIP(w http.ResponseWriter, r *http.Request) {
	if !s.platformAdmin(w, r) || !noQuery(w, r) {
		return
	}
	st := s.cfg.GeoIP.Status()
	// Who put it there is the audit log's to tell, read by administrators
	// alone.
	if a, ok := accountOf(r); !ok || !a.GlobalAdmin() {
		st.UpdatedBy = ""
	}
	writeJSON(w, http.StatusOK, s.geoipView(r.Context(), st))
}

// geoipWrite answers a download or an upload, recording it either way.
func (s *server) geoipWrite(w http.ResponseWriter, r *http.Request, op writeOp, name string, do func(ctx context.Context, by string) (geoip.Status, error)) {
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	by := userOf(r).Name
	rec := auditRecord{op: op, resource: geoipResource, name: name}
	s.auditIntent(r, rec)
	before := s.cfg.GeoIP.Status()
	rec.before = geoipAudit(before)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), geoipWriteTime)
	defer cancel()
	st, err := do(ctx, by)
	status, outcome := http.StatusOK, "applied"
	detail := ""
	switch {
	case errors.Is(err, geoip.ErrBusy):
		status, outcome, detail = http.StatusConflict, "refused", "another download or upload of the region database is running; try again when it is done"
	case errors.Is(err, geoip.ErrTooLarge):
		status, outcome, detail = http.StatusRequestEntityTooLarge, "refused", err.Error()
	case errors.Is(err, geoip.ErrInvalid):
		status, outcome, detail = http.StatusUnprocessableEntity, "refused", err.Error()
	case errors.Is(err, geoip.ErrFetch):
		status, outcome, detail = http.StatusBadGateway, "refused", err.Error()
	case err != nil:
		s.cfg.Log.Error(err, "putting the region database in place", "request", requestID(r))
		status, outcome, detail = http.StatusServiceUnavailable, "unknown", "the region database could not be put in place; see the control plane's log"
	}
	// A download that found nothing newer is applied with after equal to
	// before: the record says so by its specs.
	if err == nil {
		rec.after = geoipAudit(st)
	} else {
		rec.beforeNote = detail
	}
	s.audit(r, rec, status, outcome)
	if err != nil {
		problem(w, r, status, detail)
		return
	}
	writeJSON(w, http.StatusOK, s.geoipView(r.Context(), st))
}

// geoipAudit is what the audit log keeps of a database: what it is, never
// its content.
func geoipAudit(st geoip.Status) []byte {
	b, _ := json.Marshal(map[string]any{"available": st.Available, "source": st.Source, "databaseType": st.DatabaseType,
		"buildTime": st.BuildTime, "size": st.Size, "sha256": st.SHA256, "fileName": st.FileName})
	return b
}

// downloadGeoIP is POST /settings/geoip/download.
func (s *server) downloadGeoIP(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opReplace, geoipResource, "", "download", http.StatusForbidden)
		return
	}
	if len(r.URL.Query()) != 0 {
		problem(w, r, http.StatusBadRequest, "no query parameters are accepted")
		return
	}
	var body struct {
		Force bool `json:"force"`
	}
	if r.ContentLength != 0 || r.Header.Get("Content-Type") != "" {
		if !readJSON(w, r, maxSettingsBody, &body) {
			return
		}
	}
	// The fetch may take minutes: the answer is written after it.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(geoipWriteTime + 10*time.Second))
	s.geoipWrite(w, r, opReplace, "download", func(ctx context.Context, by string) (geoip.Status, error) {
		return s.cfg.GeoIP.Download(ctx, body.Force, by)
	})
}

// uploadGeoIP is POST /settings/geoip/upload: the body is the file.
func (s *server) uploadGeoIP(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opReplace, geoipResource, "", "upload", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	for k, v := range q {
		if k != "name" || len(v) != 1 || len(v[0]) > 512 {
			problem(w, r, http.StatusBadRequest, "only name, once, is accepted")
			return
		}
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/octet-stream" {
		problem(w, r, http.StatusUnsupportedMediaType, "the body must be application/octet-stream: the file itself")
		return
	}
	if r.ContentLength > geoip.MaxSent {
		problem(w, r, http.StatusRequestEntityTooLarge, geoip.ErrTooLarge.Error())
		return
	}
	// A large file over a slow link takes longer than the server allows
	// other requests.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(geoipWriteTime))
	_ = rc.SetWriteDeadline(time.Now().Add(geoipWriteTime + 10*time.Second))
	body := http.MaxBytesReader(w, r.Body, geoip.MaxSent)
	s.geoipWrite(w, r, opReplace, "upload", func(ctx context.Context, by string) (geoip.Status, error) {
		// The store is held before the body is read, and the body is
		// written to disk as it comes, not held: a second upload while one
		// is sent is refused at once, not read into memory beside it.
		return s.cfg.GeoIP.Upload(ctx, body, q.Get("name"), by)
	})
}

// GeoIPUploadPath is the one request that may carry more than the API's
// usual body limit (ServeListener).
const GeoIPUploadPath = apiPrefix + "/settings/geoip/upload"
