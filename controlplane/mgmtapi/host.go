package mgmtapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/matrixplusio/mxwaf/controlplane/fileconfig"
	"github.com/matrixplusio/mxwaf/controlplane/filemode"
)

// The /host paths let accounts edit the configuration file of a host
// (docs/design/host.md): read it, check a new one, write it over the digest
// last read, go back to a kept one, and keep the certificates and CA files
// it may name. Writes are an administrator account's, through its session:
// the static token reads only.

const (
	hostConfigResource = "hostconfig"
	hostFileResource   = "hostfile"
	// maxHostBody bounds a write: the file and the fields around it.
	maxHostBody = fileconfig.MaxSize + 8<<10
	// maxUploadBody bounds an upload: certificate and key, JSON-escaped.
	maxUploadBody = 2*(256<<10+16<<10) + 1<<10
	hostTimeout   = 30 * time.Second
	// hostAcceptWait is how long a write waits for the proxies to say
	// whether they took it: they answer in milliseconds when connected.
	hostAcceptWait = 5 * time.Second
	maxReason      = 500
)

// Problem types a client tells a 409 by: the file changed since it was
// read, or the document relaxes protection and was not confirmed.
const (
	problemChanged = "urn:mxwaf:problem:changed"
	problemRelaxes = "urn:mxwaf:problem:relaxes"
	// A password change refused for the current password, or for the
	// account being locked; and a write without this session's CSRF token
	// (a page left open across a new sign-in, or another site).
	problemWrongPassword = "urn:mxwaf:problem:wrong-password"
	problemLocked        = "urn:mxwaf:problem:locked"
	problemStalePage     = "urn:mxwaf:problem:stale-page"
	// A new password the rules refuse, with the rule it broke ("reason")
	// and the shortest length in force ("minLength").
	problemWeakPassword = "urn:mxwaf:problem:weak-password"
	problemSamePassword = "urn:mxwaf:problem:same-password"
)

type hostConfigView struct {
	Document  json.RawMessage `json:"document"`
	Raw       string          `json:"raw,omitempty"`
	Digest    string          `json:"digest"`
	InEffect  *bool           `json:"inEffect,omitempty"`
	Problem   string          `json:"problem,omitempty"`
	AppliedAt *time.Time      `json:"appliedAt,omitempty"`
}

type relaxationView struct {
	Where string `json:"where"`
	What  string `json:"what"`
}

func relaxationViews(rs []fileconfig.Relaxation) []relaxationView {
	if len(rs) > 200 {
		rs = rs[:200]
	}
	out := make([]relaxationView, len(rs))
	for i, r := range rs {
		out[i] = relaxationView{Where: clip(r.Where, 256), What: clip(r.What, 512)}
	}
	return out
}

func documentView(data []byte, digest string) hostConfigView {
	v := hostConfigView{Digest: digest}
	trimmed := bytes.TrimSpace(data)
	if json.Valid(trimmed) && len(trimmed) > 0 && trimmed[0] == '{' {
		v.Document = json.RawMessage(trimmed)
	} else {
		v.Document = json.RawMessage("null")
		v.Raw = string(data)
	}
	return v
}

func (s *server) hostRoutes(route func(string, map[string]http.HandlerFunc)) {
	route("/host/config", map[string]http.HandlerFunc{"GET": s.getHostConfig, "PUT": s.putHostConfig})
	route("/host/config/check", map[string]http.HandlerFunc{"POST": s.checkHostConfig})
	route("/host/config/history", map[string]http.HandlerFunc{"GET": s.hostHistory})
	route("/host/config/history/{id}", map[string]http.HandlerFunc{"GET": s.hostHistoryFile})
	route("/host/config/history/{id}/restore", map[string]http.HandlerFunc{"POST": s.restoreHostConfig})
	route("/host/files/{kind}", map[string]http.HandlerFunc{"GET": s.listHostFiles})
	route("/host/files/{kind}/{name}", map[string]http.HandlerFunc{"PUT": s.putHostFile, "DELETE": s.deleteHostFile})
	route("/host/access-log", map[string]http.HandlerFunc{"GET": s.eventLimited(s.hostAccessLog)})
	route("/host/access-log/export", map[string]http.HandlerFunc{"GET": s.hostAccessLogExport})
	if s.cfg.AccessLogSettings != nil {
		route("/settings/access-log", map[string]http.HandlerFunc{"GET": s.getAccessLogSettings, "PUT": s.putAccessLogSettings})
	}
}

func (s *server) getHostConfig(w http.ResponseWriter, r *http.Request) {
	data, digest, err := s.cfg.Host.Read()
	if err != nil {
		s.cfg.Log.Error(err, "reading the configuration file", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "the configuration file cannot be read")
		return
	}
	v := documentView(data, digest)
	p := s.cfg.Host.Problem()
	in := p == ""
	v.InEffect, v.Problem = &in, clip(p, 1024)
	if at := s.cfg.Host.Status().Applied; !at.IsZero() {
		v.AppliedAt = &at
	}
	writeJSON(w, http.StatusOK, v)
}

// readDocument reads a JSON object document and lays it out as written to
// the file: two-space indentation, keys in the order given.
func readDocument(w http.ResponseWriter, r *http.Request, doc json.RawMessage) ([]byte, bool) {
	trimmed := bytes.TrimSpace(doc)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		problem(w, r, http.StatusBadRequest, "document must be a JSON object")
		return nil, false
	}
	var out bytes.Buffer
	if err := json.Indent(&out, trimmed, "", "  "); err != nil {
		problem(w, r, http.StatusBadRequest, "document does not parse")
		return nil, false
	}
	out.WriteByte('\n')
	if out.Len() > fileconfig.MaxSize {
		problem(w, r, http.StatusRequestEntityTooLarge, "the file would be larger than it may be")
		return nil, false
	}
	return out.Bytes(), true
}

func refusalProblems(err error) []string {
	msg := err.Error()
	msg = strings.TrimPrefix(msg, "refused: ")
	msg = strings.TrimPrefix(msg, fileconfig.ErrInvalid.Error()+": ")
	parts := strings.Split(msg, "; ")
	if len(parts) > 50 {
		parts = parts[:50]
	}
	for i, p := range parts {
		parts[i] = clip(p, 1024)
	}
	return parts
}

func (s *server) checkHostConfig(w http.ResponseWriter, r *http.Request) {
	// As costly as a write, and as telling of what the file may name: an
	// administrator's, counted with the writes, before the body is read
	// (review H-2).
	if !s.hostConfigWriter(w, r) {
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	var body struct {
		Document json.RawMessage `json:"document"`
		// A kept file, checked as a restore of it would be (review L-7).
		RestoreOf string `json:"restoreOf"`
	}
	if !readJSON(w, r, maxHostBody, &body) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), hostTimeout)
	defer cancel()
	var rs []fileconfig.Relaxation
	var err error
	if body.RestoreOf != "" {
		if len(body.Document) != 0 {
			problem(w, r, http.StatusBadRequest, "give either document or restoreOf")
			return
		}
		if !filemode.ValidHistoryID(body.RestoreOf) {
			problem(w, r, http.StatusNotFound, "")
			return
		}
		rs, err = s.cfg.Host.CheckRestore(ctx, body.RestoreOf)
		if errors.Is(err, filemode.ErrNotFound) {
			problem(w, r, http.StatusNotFound, "")
			return
		}
	} else {
		data, ok := readDocument(w, r, body.Document)
		if !ok {
			return
		}
		rs, err = s.cfg.Host.CheckFile(ctx, data)
	}
	var refused *filemode.RefusedError
	out := struct {
		Problems    []string         `json:"problems"`
		Relaxations []relaxationView `json:"relaxations"`
	}{Problems: []string{}, Relaxations: relaxationViews(rs)}
	switch {
	case errors.As(err, &refused):
		out.Problems = refusalProblems(err)
	case err != nil:
		s.cfg.Log.Error(err, "checking a configuration file", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	writeJSON(w, http.StatusOK, out)
}

type hostWrite struct {
	Base         string `json:"base"`
	ConfirmRelax bool   `json:"confirmRelax"`
	Reason       string `json:"reason"`
}

func (b hostWrite) valid(w http.ResponseWriter, r *http.Request) bool {
	if !validDigest(b.Base) {
		problem(w, r, http.StatusBadRequest, "base must be the digest of the file last read")
		return false
	}
	if len(b.Reason) > maxReason {
		problem(w, r, http.StatusBadRequest, "reason is longer than 500 bytes")
		return false
	}
	return true
}

// relaxConfirmed: a relaxation needs both the confirmation and a reason,
// which the audit record keeps.
func (b hostWrite) relaxConfirmed() bool { return b.ConfirmRelax && strings.TrimSpace(b.Reason) != "" }

func validDigest(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (s *server) putHostConfig(w http.ResponseWriter, r *http.Request) {
	if !s.hostConfigWriter(w, r) {
		s.hostAudit(r, "host config write refused", map[string]any{"status": http.StatusForbidden})
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	var body struct {
		hostWrite
		Document json.RawMessage `json:"document"`
	}
	if !readJSON(w, r, maxHostBody, &body) || !body.valid(w, r) {
		return
	}
	data, ok := readDocument(w, r, body.Document)
	if !ok {
		return
	}
	s.hostWrite(w, r, body.hostWrite, func(ctx context.Context) (filemode.Written, error) {
		return s.cfg.Host.Write(ctx, data, body.Base, body.relaxConfirmed())
	}, "")
}

func (s *server) restoreHostConfig(w http.ResponseWriter, r *http.Request) {
	if !s.hostConfigWriter(w, r) {
		s.hostAudit(r, "host config restore refused", map[string]any{"status": http.StatusForbidden})
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	var body hostWrite
	if !readJSON(w, r, 4<<10, &body) || !body.valid(w, r) {
		return
	}
	id := r.PathValue("id")
	// Checked before the intent is recorded: an id of any length or form
	// is not put in the audit (review2 L-N3).
	if !filemode.ValidHistoryID(id) {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	s.hostWrite(w, r, body, func(ctx context.Context) (filemode.Written, error) {
		return s.cfg.Host.Restore(ctx, id, body.Base, body.relaxConfirmed())
	}, id)
}

// hostWrite runs a write of the file, the caller holding a write's place
// (writeAllowed).
func (s *server) hostWrite(w http.ResponseWriter, r *http.Request, b hostWrite, write func(context.Context) (filemode.Written, error), restored string) {
	op := "write"
	if restored != "" {
		op = "restore"
	}
	s.hostAudit(r, "write intent", map[string]any{"operation": op, "base": b.Base, "restored": restored})
	// The write goes on when the caller goes away, so that the record says
	// what came of it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), hostTimeout)
	defer cancel()
	res, err := write(ctx)
	rec := map[string]any{"base": b.Base}
	if restored != "" {
		rec["restored"] = restored
	}
	var refused *filemode.RefusedError
	var relax *filemode.RelaxError
	switch {
	case errors.Is(err, filemode.ErrConflict):
		rec["status"], rec["outcome"] = http.StatusConflict, "refused: changed since read"
		s.hostAudit(r, "host config write", rec)
		writeProblem(w, r, http.StatusConflict, problemChanged, "the file changed since it was read; read it again", nil)
	case errors.As(err, &relax):
		rec["status"], rec["outcome"] = http.StatusConflict, "refused: relaxes, not confirmed"
		rec["relaxations"] = relaxationViews(relax.Relaxations)
		s.hostAudit(r, "host config write", rec)
		writeProblem(w, r, http.StatusConflict, problemRelaxes, "the document relaxes protection: confirm with confirmRelax and a reason",
			map[string]any{"relaxations": relaxationViews(relax.Relaxations)})
	case errors.As(err, &refused):
		rec["status"], rec["outcome"] = http.StatusUnprocessableEntity, "refused: invalid"
		s.hostAudit(r, "host config write", rec)
		invalid(w, r, refusalProblems(err))
	case errors.Is(err, filemode.ErrNotFound):
		problem(w, r, http.StatusNotFound, "")
	case err != nil:
		s.cfg.Log.Error(err, "writing the configuration file", "request", requestID(r))
		rec["status"], rec["outcome"] = http.StatusServiceUnavailable, "unknown"
		s.hostAudit(r, "host config write", rec)
		problem(w, r, http.StatusServiceUnavailable, "")
	default:
		rec["status"], rec["outcome"], rec["digest"] = http.StatusOK, "written", res.Digest
		if len(res.Changes) > 0 {
			rec["changes"] = res.Changes
		}
		if len(res.Relaxations) > 0 {
			rec["relaxes"], rec["reason"] = true, b.Reason
			rec["relaxations"] = relaxationViews(res.Relaxations)
		}
		out := map[string]any{"digest": res.Digest}
		if res.ApplyErr != nil {
			rec["applyError"] = clip(res.ApplyErr.Error(), 1024)
			out["applyError"] = clip(res.ApplyErr.Error(), 1024)
		} else if len(res.Gateways) > 0 && s.cfg.Acceptance != nil {
			// "Saved" is not "in effect": a proxy refusing the update did not
			// take it in full, which the page must not call applied.
			rec["proxies"] = s.proxiesTook(ctx, res.Gateways)
			out["proxies"] = rec["proxies"]
		}
		s.hostAudit(r, "host config write", rec)
		writeJSON(w, http.StatusOK, out)
	}
}

func writeProblem(w http.ResponseWriter, r *http.Request, status int, typ, detail string, extra map[string]any) {
	body := map[string]any{"type": typ, "title": http.StatusText(status), "status": status, "instance": requestID(r), "detail": detail}
	for k, v := range extra {
		body[k] = v
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// hostAudit records a host write, with the caller's account and source;
// never a document, a certificate or a key.
func (s *server) hostAudit(r *http.Request, event string, fields map[string]any) {
	f := map[string]any{"event": event, "request": requestID(r), "caller": userOf(r).Name, "source": sourceOf(r), "namespace": fileconfig.Namespace}
	// What the audit log filters by: the resource and operation, and an
	// outcome in its words, the why kept beside it (review M-1).
	switch {
	case strings.HasPrefix(event, "host config"):
		f["resource"], f["operation"] = "host/config", "write"
		if _, ok := fields["restored"]; ok {
			f["operation"] = "restore"
		}
	case strings.HasPrefix(event, "host file upload"):
		f["resource"], f["operation"] = "host/files", "upload"
	case strings.HasPrefix(event, "host file delete"):
		f["resource"], f["operation"] = "host/files", "delete"
	case event == "write intent":
		f["resource"] = "host/config"
	}
	for k, v := range fields {
		f[k] = v
	}
	if n, ok := fields["name"]; ok {
		f["name"] = n
	}
	// A token's name need not be unique: which one wrote, and who made it,
	// is what the record must say (review L-4).
	if t := userOf(r).token; t != nil {
		f["callerToken"], f["callerTokenCreatedBy"] = t.ID, t.CreatedBy
	}
	if o, ok := f["outcome"].(string); ok {
		switch {
		case strings.HasPrefix(o, "refused: "):
			f["outcome"], f["why"] = "refused", strings.TrimPrefix(o, "refused: ")
		case o == "written" || o == "stored" || o == "deleted":
			f["outcome"] = "applied"
		}
	}
	s.record(f)
}

func (s *server) hostHistory(w http.ResponseWriter, r *http.Request) {
	h, err := s.cfg.Host.History()
	if err != nil {
		s.cfg.Log.Error(err, "listing kept configuration files", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	type entry struct {
		ID     string    `json:"id"`
		Time   time.Time `json:"time"`
		Digest string    `json:"digest"`
		Size   int64     `json:"size"`
	}
	items := make([]entry, 0, len(h))
	for _, e := range h {
		items = append(items, entry{e.ID, e.Time, e.Digest, e.Size})
		if len(items) == 50 {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *server) hostHistoryFile(w http.ResponseWriter, r *http.Request) {
	data, err := s.cfg.Host.HistoryFile(r.PathValue("id"))
	if errors.Is(err, filemode.ErrNotFound) {
		problem(w, r, http.StatusNotFound, "")
		return
	}
	if err != nil {
		s.cfg.Log.Error(err, "reading a kept configuration file", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	writeJSON(w, http.StatusOK, documentView(data, filemode.Digest(data)))
}

type hostFileView struct {
	Name        string     `json:"name"`
	Kind        string     `json:"kind"`
	File        string     `json:"file"`
	KeyFile     string     `json:"keyFile,omitempty"`
	DNSNames    []string   `json:"dnsNames,omitempty"`
	Subjects    []string   `json:"subjects,omitempty"`
	NotAfter    *time.Time `json:"notAfter,omitempty"`
	Fingerprint string     `json:"fingerprint,omitempty"`
	UsedBy      []string   `json:"usedBy"`
}

func uploadView(u filemode.Upload) hostFileView {
	v := hostFileView{Name: u.Name, Kind: string(u.Kind), File: u.File, KeyFile: u.KeyFile, DNSNames: u.DNSNames,
		Subjects: u.Subjects, Fingerprint: u.Fingerprint, UsedBy: u.UsedBy}
	if v.UsedBy == nil {
		v.UsedBy = []string{}
	}
	if !u.NotAfter.IsZero() {
		at := u.NotAfter.UTC()
		v.NotAfter = &at
	}
	return v
}

func uploadKind(w http.ResponseWriter, r *http.Request) (filemode.UploadKind, bool) {
	switch k := filemode.UploadKind(r.PathValue("kind")); k {
	case filemode.Certificates, filemode.CAs:
		return k, true
	}
	problem(w, r, http.StatusNotFound, "")
	return "", false
}

func (s *server) listHostFiles(w http.ResponseWriter, r *http.Request) {
	kind, ok := uploadKind(w, r)
	if !ok {
		return
	}
	list, err := s.cfg.Host.Uploads(kind)
	if err != nil {
		s.cfg.Log.Error(err, "listing uploads", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "")
		return
	}
	items := make([]hostFileView, 0, len(list))
	for _, u := range list {
		items = append(items, uploadView(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *server) putHostFile(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.hostAudit(r, "host file upload refused", map[string]any{"status": http.StatusForbidden})
		return
	}
	kind, ok := uploadKind(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if !filemode.ValidUploadName(name) {
		problem(w, r, http.StatusBadRequest, "the name must be lower-case letters, digits and dashes, at most 63")
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	var body struct {
		Certificate  string `json:"certificate"`
		PrivateKey   string `json:"privateKey"`
		ConfirmRelax bool   `json:"confirmRelax"`
		Reason       string `json:"reason"`
	}
	if !readJSON(w, r, maxUploadBody, &body) {
		return
	}
	relax := hostWrite{ConfirmRelax: body.ConfirmRelax, Reason: body.Reason}
	if len(body.Reason) > maxReason {
		problem(w, r, http.StatusBadRequest, "reason is longer than 500 bytes")
		return
	}
	if len(body.Certificate) == 0 || len(body.Certificate) > 256<<10 || len(body.PrivateKey) > 16<<10 ||
		(kind == filemode.Certificates) != (body.PrivateKey != "") {
		problem(w, r, http.StatusBadRequest, "a certificate (at most 256 KiB) is required, with its key (at most 16 KiB) for certificates only")
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), hostTimeout)
	defer cancel()
	var u filemode.Upload
	var err error
	if kind == filemode.Certificates {
		u, err = s.cfg.Host.PutCertificate(ctx, name, []byte(body.Certificate), []byte(body.PrivateKey), time.Now())
	} else {
		u, err = s.cfg.Host.PutCA(ctx, name, []byte(body.Certificate), relax.relaxConfirmed())
	}
	rec := map[string]any{"kind": string(kind), "name": name}
	var inv *filemode.InvalidUploadError
	var relaxErr *filemode.RelaxError
	switch {
	case errors.As(err, &relaxErr):
		rec["status"], rec["outcome"] = http.StatusConflict, "refused: relaxes, not confirmed"
		rec["relaxations"] = relaxationViews(relaxErr.Relaxations)
		s.hostAudit(r, "host file upload", rec)
		writeProblem(w, r, http.StatusConflict, problemRelaxes, "replacing a CA file in use changes which backends are trusted: confirm with confirmRelax and a reason",
			map[string]any{"relaxations": relaxationViews(relaxErr.Relaxations)})
	case errors.As(err, &inv):
		rec["status"], rec["outcome"] = http.StatusUnprocessableEntity, "refused: invalid"
		s.hostAudit(r, "host file upload", rec)
		invalid(w, r, []string{inv.Reason})
	case errors.Is(err, filemode.ErrTooMany):
		rec["status"], rec["outcome"] = http.StatusConflict, "refused: too many"
		s.hostAudit(r, "host file upload", rec)
		problem(w, r, http.StatusConflict, "256 files of this kind are kept already")
	case err != nil:
		s.cfg.Log.Error(err, "keeping an upload", "request", requestID(r))
		rec["status"], rec["outcome"] = http.StatusServiceUnavailable, "unknown"
		s.hostAudit(r, "host file upload", rec)
		problem(w, r, http.StatusServiceUnavailable, "")
	default:
		rec["status"], rec["outcome"] = http.StatusOK, "stored"
		rec["fingerprint"], rec["notAfter"], rec["dnsNames"], rec["usedBy"] = u.Fingerprint, u.NotAfter.UTC(), u.DNSNames, u.UsedBy
		if len(u.Relaxations) > 0 {
			rec["relaxes"], rec["reason"], rec["relaxations"] = true, body.Reason, relaxationViews(u.Relaxations)
		}
		s.hostAudit(r, "host file upload", rec)
		writeJSON(w, http.StatusOK, uploadView(u))
	}
}

func (s *server) deleteHostFile(w http.ResponseWriter, r *http.Request) {
	if !s.globalAdminAccount(w, r) {
		s.hostAudit(r, "host file delete refused", map[string]any{"status": http.StatusForbidden})
		return
	}
	kind, ok := uploadKind(w, r)
	if !ok {
		return
	}
	if !s.writeAllowed(w, r) {
		return
	}
	defer func() { <-s.forwarding }()
	name := r.PathValue("name")
	err := s.cfg.Host.DeleteUpload(kind, name)
	rec := map[string]any{"kind": string(kind), "name": clip(name, 64)}
	switch {
	case errors.Is(err, filemode.ErrNotFound):
		problem(w, r, http.StatusNotFound, "")
	case errors.Is(err, filemode.ErrInUse):
		rec["status"], rec["outcome"] = http.StatusConflict, "refused: in use"
		s.hostAudit(r, "host file delete", rec)
		problem(w, r, http.StatusConflict, "the configuration file names it")
	case err != nil:
		s.cfg.Log.Error(err, "deleting an upload", "request", requestID(r))
		rec["status"], rec["outcome"] = http.StatusServiceUnavailable, "unknown"
		s.hostAudit(r, "host file delete", rec)
		problem(w, r, http.StatusServiceUnavailable, "")
	default:
		rec["status"], rec["outcome"] = http.StatusNoContent, "deleted"
		s.hostAudit(r, "host file delete", rec)
		w.WriteHeader(http.StatusNoContent)
	}
}

// proxiesTook waits up to hostAcceptWait for the proxies of the gateways
// written to: "accepted" when all took it, "refused" as soon as any refused
// (it did not take it in full), else "unconfirmed" when some had not
// answered in time, "unknown" when none of a gateway's is connected here.
func (s *server) proxiesTook(ctx context.Context, gateways []string) string {
	deadline := time.Now().Add(hostAcceptWait)
	for {
		unconfirmed, unknown := false, false
		for _, g := range gateways {
			switch s.cfg.Acceptance(g) {
			case "refused":
				return "refused"
			case "unconfirmed":
				unconfirmed = true
			case "unknown":
				unknown = true
			}
		}
		if !unconfirmed && !unknown {
			return "accepted"
		}
		// A proxy reconnecting is not yet a proxy that is not there.
		if !time.Now().Before(deadline) {
			if unconfirmed {
				return "unconfirmed"
			}
			return "unknown"
		}
		select {
		case <-ctx.Done():
			return "unconfirmed"
		case <-time.After(100 * time.Millisecond):
		}
	}
}
