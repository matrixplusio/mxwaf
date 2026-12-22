package mgmtapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/matrixplusio/mxwaf/controlplane/accesslog"
)

// A host's access log settings (docs/design/host.md): the request headers
// logged, the query string's mode and parameter names redacted beside the
// defaults. Kept in a file of the control plane's own, read again at each
// check of the configuration; changed here by global administrator
// accounts. Whatever shows more of the requests than before takes a
// confirmation and a reason, as a shorter retention does.

// AccessLogSettingsStore keeps the access log settings.
type AccessLogSettingsStore interface {
	// Get gives the settings and the version they were read at; settings
	// that do not read give ErrSettingsUnreadable.
	Get(ctx context.Context) (accesslog.Settings, string, error)
	Put(ctx context.Context, s accesslog.Settings, version string) (string, error)
	Where() string
}

// KubeAccessLogSettings keeps the settings under accesslog.SettingsKey of
// one object, on a host alerting.FileObjects.
type KubeAccessLogSettings struct {
	Reader          client.Reader
	Writer          client.Writer
	Namespace, Name string
}

// Where implements AccessLogSettingsStore.
func (k *KubeAccessLogSettings) Where() string { return k.Namespace + "/" + k.Name }

func (k *KubeAccessLogSettings) read(ctx context.Context) (*corev1.ConfigMap, error) {
	var cm corev1.ConfigMap
	if err := k.Reader.Get(ctx, client.ObjectKey{Namespace: k.Namespace, Name: k.Name}, &cm); err != nil {
		if apierrors.IsNotFound(err) {
			return nil, ErrSettingsMissing
		}
		return nil, err
	}
	return &cm, nil
}

// Get implements AccessLogSettingsStore.
func (k *KubeAccessLogSettings) Get(ctx context.Context) (accesslog.Settings, string, error) {
	cm, err := k.read(ctx)
	if err != nil {
		return accesslog.Settings{}, "", err
	}
	s, err := accesslog.ParseSettings([]byte(cm.Data[accesslog.SettingsKey]))
	if err != nil {
		return accesslog.Settings{}, cm.ResourceVersion, ErrSettingsUnreadable
	}
	return s, cm.ResourceVersion, nil
}

// Put implements AccessLogSettingsStore, over the version given only.
func (k *KubeAccessLogSettings) Put(ctx context.Context, s accesslog.Settings, version string) (string, error) {
	cm, err := k.read(ctx)
	if err != nil {
		return "", err
	}
	if cm.ResourceVersion != version {
		return "", ErrSettingsConflict
	}
	if cm.Data == nil {
		cm.Data = map[string]string{}
	}
	if b := accesslog.EncodeSettings(s); b == nil {
		delete(cm.Data, accesslog.SettingsKey)
	} else {
		cm.Data[accesslog.SettingsKey] = string(b)
	}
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

const accessLogSettingsResource = "settings/access-log"

// accessLogSettingsView is GET /settings/access-log.
type accessLogSettingsView struct {
	Settings        accesslog.Settings `json:"settings"`
	ResourceVersion string             `json:"resourceVersion"`
	File            string             `json:"file"`
	// Problem is unreadable when the stored settings do not pass: neither
	// header nor query string is then logged.
	Problem  string                   `json:"problem,omitempty"`
	Defaults accessLogSettingDefaults `json:"defaults"`
	Limits   accessLogSettingLimits   `json:"limits"`
}

type accessLogSettingDefaults struct {
	Query  string   `json:"query"`
	Redact []string `json:"redact"`
	// SensitiveHeaders are logged by length only, whatever is listed; so is
	// any header whose name holds one of SensitiveHeaderParts.
	SensitiveHeaders     []string `json:"sensitiveHeaders"`
	SensitiveHeaderParts []string `json:"sensitiveHeaderParts"`
}

type accessLogSettingLimits struct {
	MaxHeaders     int `json:"maxHeaders"`
	MaxRedactNames int `json:"maxRedactNames"`
}

func accessLogSettingsDefaults() accessLogSettingDefaults {
	names, parts := accesslog.SensitiveHeaderNames()
	return accessLogSettingDefaults{Query: accesslog.QueryRedact, Redact: accesslog.DefaultRedact,
		SensitiveHeaders: names, SensitiveHeaderParts: parts}
}

var accessLogLimits = accessLogSettingLimits{MaxHeaders: accesslog.MaxHeaders, MaxRedactNames: accesslog.MaxRedactNames}

// getAccessLogSettings is GET /settings/access-log: for those who read the
// access log itself.
func (s *server) getAccessLogSettings(w http.ResponseWriter, r *http.Request) {
	if !s.auditAdmin(w, r) || !noQuery(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), settingsTimeout)
	defer cancel()
	set, version, err := s.cfg.AccessLogSettings.Get(ctx)
	v := accessLogSettingsView{Settings: set, ResourceVersion: version, File: s.cfg.AccessLogSettings.Where(),
		Defaults: accessLogSettingsDefaults(), Limits: accessLogLimits}
	switch {
	case errors.Is(err, ErrSettingsUnreadable):
		v.Problem = "unreadable"
	case err != nil:
		s.cfg.Log.Error(err, "reading the access log settings", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

type accessLogSettingsWrite struct {
	Settings        accesslog.Settings `json:"settings"`
	ResourceVersion string             `json:"resourceVersion"`
	ConfirmRelax    bool               `json:"confirmRelax"`
	Reason          string             `json:"reason"`
}

// putAccessLogSettings is PUT /settings/access-log.
func (s *server) putAccessLogSettings(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.auditRefused(r, opReplace, accessLogSettingsResource, "", "", http.StatusForbidden)
		return
	}
	if !noQuery(w, r) {
		return
	}
	var body accessLogSettingsWrite
	if !readJSON(w, r, maxSettingsBody, &body) {
		return
	}
	if body.ResourceVersion == "" || len(body.ResourceVersion) > 64 {
		problem(w, r, http.StatusBadRequest, "resourceVersion, as last read, is required")
		return
	}
	next := body.Settings.Normalized()
	if problems := next.Problems(); len(problems) > 0 {
		s.auditRefused(r, opReplace, accessLogSettingsResource, "", "", http.StatusUnprocessableEntity)
		invalid(w, r, problems)
		return
	}
	if body.Reason != "" && !readableReason(body.Reason) {
		s.auditRefused(r, opReplace, accessLogSettingsResource, "", "", http.StatusUnprocessableEntity)
		invalid(w, r, []string{"reason must be at most 500 characters of plain text"})
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), settingsTimeout)
	defer cancel()
	before, rv, err := s.cfg.AccessLogSettings.Get(ctx)
	unknown := errors.Is(err, ErrSettingsUnreadable)
	switch {
	case err != nil && !unknown:
		s.cfg.Log.Error(err, "reading the access log settings", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	case rv != body.ResourceVersion:
		problem(w, r, http.StatusConflict, "the settings were changed since they were read; read them again")
		return
	}
	relax := accesslog.Relaxations(before, next, unknown)
	if len(relax) > 0 && (!body.ConfirmRelax || body.Reason == "") {
		s.auditRefused(r, opReplace, accessLogSettingsResource, "", "", http.StatusConflict)
		writeProblem(w, r, http.StatusConflict, problemRelaxes, "the change keeps more of the requests in the access log: confirm with confirmRelax and a reason",
			map[string]any{"relaxations": relax})
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	ns, name, _ := strings.Cut(s.cfg.AccessLogSettings.Where(), "/")
	rec := auditRecord{op: opReplace, resource: accessLogSettingsResource, namespace: ns, name: name, relaxes: len(relax) > 0, note: auditNote{Reason: body.Reason}}
	s.auditIntent(r, rec)
	if unknown {
		rec.beforeNote = "the stored settings did not read"
	} else {
		rec.before, _ = json.Marshal(before)
	}
	rec.after, _ = json.Marshal(next)
	version, err := s.cfg.AccessLogSettings.Put(ctx, next, body.ResourceVersion)
	status, outcome := http.StatusOK, "applied"
	switch {
	case errors.Is(err, ErrSettingsConflict), errors.Is(err, ErrSettingsMissing):
		status, outcome = http.StatusConflict, "refused"
	case err != nil:
		s.cfg.Log.Error(err, "writing the access log settings", "request", requestID(r))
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
	writeJSON(w, http.StatusOK, accessLogSettingsView{Settings: next, ResourceVersion: version, File: s.cfg.AccessLogSettings.Where(),
		Defaults: accessLogSettingsDefaults(), Limits: accessLogLimits})
}
