package mgmtapi

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/matrixplusio/mxwaf/controlplane/accesslog"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
)

// AccessLogSource is a host's access log (package accesslog).
type AccessLogSource interface {
	Search(ctx context.Context, q accesslog.Query) (accesslog.Result, error)
	Export(ctx context.Context, q accesslog.Query, format string) (*accesslog.ExportFile, error)
	Usage() accesslog.Usage
}

// AccessLogDecisions finds the WAF's decisions of the requests a page of
// the access log holds (eventstore.Reader).
type AccessLogDecisions interface {
	RequestDecisions(ctx context.Context, gateways, ids []string, since, until time.Time, limit int) ([]eventstore.Event, error)
}

const (
	defaultAccessLogRange = time.Hour
	defaultAccessLogLimit = 100
	maxAccessLogPath      = 2048
	defaultExportRange    = 7 * 24 * time.Hour
	// joinTimeout bounds the event store's part of a search: past it the
	// entries come back without it.
	joinTimeout = 3 * time.Second
	// joinBefore and joinAfter widen the page's range for its decisions: a
	// decision is written when the request is judged, after it started.
	joinBefore = time.Minute
	joinAfter  = 10 * time.Minute
	// maxJoinItems bounds what one decision adds to an entry.
	maxJoinItems = 32
)

var (
	accessLogRequestID = regexp.MustCompile(`^[0-9A-Za-z-]{1,64}$`)
	accessLogHost      = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,255}$`)
	accessLogMethod    = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}$")
	accessLogStatus    = regexp.MustCompile(`^[1-5][0-9][0-9]$`)
	accessLogClass     = regexp.MustCompile(`^[1-5][xX][xX]$`)
	accessLogFilters   = map[string]bool{"since": true, "until": true, "requestId": true, "host": true, "path": true, "status": true, "client": true, "method": true}
)

// accessLogItem is an entry with the WAF's decision of its request, when
// there was one that blocked or flagged it.
type accessLogItem struct {
	accesslog.Entry
	WAF *accessLogWAF `json:"waf,omitempty"`
}

// accessLogWAF is what the WAF decided of a request: blocked or flagged
// (detection only), the status it answered, the rules and the categories
// of the signals, and when the event was written, to find it by request id.
type accessLogWAF struct {
	Action     string   `json:"action"`
	Status     *int32   `json:"status,omitempty"`
	RuleIDs    []string `json:"ruleIds,omitempty"`
	Categories []string `json:"categories,omitempty"`
	Layers     []string `json:"layers,omitempty"`
	Route      string   `json:"route,omitempty"`
	EventTime  string   `json:"eventTime"`
}

// accessLogView is GET /host/access-log.
type accessLogView struct {
	Since        time.Time       `json:"since"`
	Until        time.Time       `json:"until"`
	Items        []accessLogItem `json:"items"`
	Partial      bool            `json:"partial"`
	Reason       string          `json:"reason,omitempty"`
	ScannedFrom  *time.Time      `json:"scannedFrom,omitempty"`
	ScannedBytes int64           `json:"scannedBytes"`
	SkippedLines int64           `json:"skippedLines"`
	// WAFUnavailable says the WAF's decisions could not be looked up
	// (WAFReason: not-configured, or unavailable): the entries come
	// without them, which says nothing about whether there were any.
	WAFUnavailable bool   `json:"wafUnavailable"`
	WAFReason      string `json:"wafReason,omitempty"`
}

const accessLogResource = "host/access-log"

// hostAccessLog is GET /host/access-log: who asked for what, for the
// administrators who read the audit log, never a viewer or an API token.
func (s *server) hostAccessLog(w http.ResponseWriter, r *http.Request) {
	if !s.auditAdmin(w, r) {
		s.auditAccessLog(r, "search", nil, http.StatusForbidden, "refused", nil)
		return
	}
	if s.cfg.AccessLog == nil {
		problem(w, r, http.StatusServiceUnavailable, "this control plane keeps no access log")
		return
	}
	q, _, ok := accessLogQuery(w, r, time.Now(), false)
	if !ok {
		s.auditAccessLog(r, "search", nil, http.StatusBadRequest, "refused", nil)
		return
	}
	res, err := s.cfg.AccessLog.Search(r.Context(), q)
	switch {
	case errors.Is(err, accesslog.ErrBusy):
		s.auditAccessLog(r, "search", &q, http.StatusTooManyRequests, "refused", nil)
		w.Header().Set("Retry-After", "1")
		problem(w, r, http.StatusTooManyRequests, "")
		return
	case err != nil:
		s.auditAccessLog(r, "search", &q, http.StatusServiceUnavailable, "failed", nil)
		s.cfg.Log.Error(err, "searching the access log", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "the access log cannot be read")
		return
	}
	v := accessLogView{Since: q.Since.UTC(), Until: q.Until.UTC(), Items: make([]accessLogItem, len(res.Items)), Partial: res.Partial, Reason: res.Reason,
		ScannedBytes: res.ScannedBytes, SkippedLines: res.SkippedLines}
	for i, e := range res.Items {
		v.Items[i].Entry = e
	}
	if !res.ScannedFrom.IsZero() {
		at := res.ScannedFrom.UTC()
		v.ScannedFrom = &at
	}
	v.WAFReason = s.joinDecisions(r.Context(), v.Items)
	v.WAFUnavailable = v.WAFReason != ""
	s.auditAccessLog(r, "search", &q, http.StatusOK, "done", map[string]any{"count": len(v.Items), "partial": v.Partial})
	writeJSON(w, http.StatusOK, v)
}

// joinDecisions adds to the items the WAF's decisions of their requests,
// with one query bounded by the page's request ids, gateways and range. It
// returns why it could not, or "".
func (s *server) joinDecisions(ctx context.Context, items []accessLogItem) string {
	if s.cfg.AccessLogDecisions == nil {
		return "not-configured"
	}
	if len(items) == 0 {
		return ""
	}
	var ids, gateways []string
	seenID, seenGW := map[string]bool{}, map[string]bool{}
	var first, last time.Time
	for _, it := range items {
		t, err := time.Parse(time.RFC3339Nano, it.Time)
		if err != nil || it.RequestID == "" {
			continue
		}
		if first.IsZero() || t.Before(first) {
			first = t
		}
		if t.After(last) {
			last = t
		}
		if !seenID[it.RequestID] {
			seenID[it.RequestID] = true
			ids = append(ids, it.RequestID)
		}
		if !seenGW[it.Gateway] {
			seenGW[it.Gateway] = true
			gateways = append(gateways, it.Gateway)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, joinTimeout)
	defer cancel()
	events, err := s.cfg.AccessLogDecisions.RequestDecisions(ctx, gateways, ids, first.Add(-joinBefore), last.Add(joinAfter), 2*len(ids)+10)
	if err != nil {
		s.cfg.Log.Error(eventstore.SafeError(err), "looking up the access log's decisions")
		return "unavailable"
	}
	// By gateway and request id: an id is the gateway's own.
	byReq := map[[2]string]*accessLogWAF{}
	for _, e := range events {
		key := [2]string{e.Gateway, e.RequestID}
		d := byReq[key]
		if d == nil {
			d = &accessLogWAF{Action: e.Outcome, Status: e.VerdictStatus, Route: e.Route, EventTime: e.Time.UTC().Format(time.RFC3339Nano)}
			byReq[key] = d
		} else if e.Outcome == "blocked" && d.Action != "blocked" {
			d.Action, d.Status, d.EventTime = e.Outcome, e.VerdictStatus, e.Time.UTC().Format(time.RFC3339Nano)
		}
		for _, sig := range e.Signals {
			if sig.Layer == "rules" {
				d.RuleIDs = addOnce(d.RuleIDs, sig.ID)
			}
			d.Categories = addOnce(d.Categories, sig.Category)
			d.Layers = addOnce(d.Layers, sig.Layer)
		}
	}
	for i := range items {
		items[i].WAF = byReq[[2]string{items[i].Gateway, items[i].RequestID}]
	}
	return ""
}

func addOnce(list []string, v string) []string {
	if v == "" || len(list) >= maxJoinItems || slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

// hostAccessLogExport is GET /host/access-log/export: every entry the
// filters match, gzip-compressed, refused rather than cut short.
func (s *server) hostAccessLogExport(w http.ResponseWriter, r *http.Request) {
	if !s.auditAdmin(w, r) {
		s.auditAccessLog(r, "export", nil, http.StatusForbidden, "refused", nil)
		return
	}
	if s.cfg.AccessLog == nil {
		problem(w, r, http.StatusServiceUnavailable, "this control plane keeps no access log")
		return
	}
	q, format, ok := accessLogQuery(w, r, time.Now(), true)
	if !ok {
		s.auditAccessLog(r, "export", nil, http.StatusBadRequest, "refused", nil)
		return
	}
	if !s.exports.allow(callerKey(userOf(r))) {
		s.auditAccessLog(r, "export", nil, http.StatusTooManyRequests, "refused", nil)
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(1/exportRate))))
		problem(w, r, http.StatusTooManyRequests, "too many exports: wait a few seconds")
		return
	}
	// The response may take longer than the server's write timeout: the
	// export's own bounds hold instead.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(exportDeadline))
	f, err := s.cfg.AccessLog.Export(r.Context(), q, format)
	extra := map[string]any{"format": format}
	switch {
	case errors.Is(err, accesslog.ErrExportBusy):
		s.auditAccessLog(r, "export", &q, http.StatusTooManyRequests, "refused", extra)
		w.Header().Set("Retry-After", "5")
		problem(w, r, http.StatusTooManyRequests, "an export is under way; one runs at a time")
		return
	case errors.Is(err, accesslog.ErrExportTooLarge):
		s.auditAccessLog(r, "export", &q, http.StatusRequestEntityTooLarge, "refused", extra)
		problem(w, r, http.StatusRequestEntityTooLarge, "the entries matched are more than 1 GiB uncompressed: narrow the range or the filters")
		return
	case errors.Is(err, accesslog.ErrExportNoSpace):
		s.auditAccessLog(r, "export", &q, http.StatusServiceUnavailable, "failed", extra)
		problem(w, r, http.StatusServiceUnavailable, "the export would take more than half of the free disk space: narrow the range or the filters")
		return
	case errors.Is(err, accesslog.ErrExportTimeout):
		s.auditAccessLog(r, "export", &q, http.StatusServiceUnavailable, "failed", extra)
		problem(w, r, http.StatusServiceUnavailable, "the export did not end within 5 minutes: narrow the range or the filters")
		return
	case err != nil:
		s.auditAccessLog(r, "export", &q, http.StatusServiceUnavailable, "failed", extra)
		s.cfg.Log.Error(err, "exporting the access log", "request", requestID(r))
		problem(w, r, http.StatusServiceUnavailable, "the access log cannot be exported")
		return
	}
	defer f.Close()
	size := int64(-1)
	if info, err := f.Stat(); err == nil {
		size = info.Size()
	}
	extra["entries"], extra["bytes"], extra["compressedBytes"] = f.Entries, f.Bytes, size
	if f.FilesGone > 0 {
		// Deleted by age or size while it ran: said, not hidden.
		extra["filesGone"] = f.FilesGone
		w.Header().Set(exportPartialHeader, "files-deleted="+strconv.Itoa(f.FilesGone))
	}
	s.auditAccessLog(r, "export", &q, http.StatusOK, "done", extra)
	name := "access-log-" + q.Since.UTC().Format("20060102T150405Z") + "-" + q.Until.UTC().Format("20060102T150405Z") + "." + format + ".gz"
	h := w.Header()
	h.Set("Content-Type", "application/gzip")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("Cache-Control", "no-store")
	if size >= 0 {
		h.Set("Content-Length", strconv.FormatInt(size, 10))
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

// exportRate and exportBurst bound one caller's exports: an export's audit
// record is never dropped for its class's rate, so its count is bounded
// here.
const (
	exportRate  = 1.0 / 6
	exportBurst = 10
)

// callerKey tells callers apart for a limit: an account, or a token by id.
func callerKey(u User) string {
	if u.token != nil {
		return "token " + u.token.ID
	}
	return "user " + u.Name
}

// exportPartialHeader marks an export some of whose files were deleted,
// by age or size, while it ran.
const exportPartialHeader = "Mxwaf-Export-Partial"

// exportDeadline is the export's time limit and as long again to send it.
const exportDeadline = 15 * time.Minute

// auditAccessLog records who read the access log, with what filters and
// what came of it: never what the entries hold.
func (s *server) auditAccessLog(r *http.Request, op string, q *accesslog.Query, status int, outcome string, extra map[string]any) {
	if s.cfg.Audit == nil {
		return
	}
	// Refusals before a query is known, at most a few a second per source.
	if q == nil && !s.refusedLog.allow(sourceOf(r)) {
		return
	}
	u := userOf(r)
	f := map[string]any{"event": "access log " + op, "request": requestID(r), "caller": u.Name, "uid": u.UID, "source": sourceOf(r),
		"operation": op, "resource": accessLogResource, "status": status, "outcome": outcome}
	if t := u.token; t != nil {
		f["callerToken"], f["callerTokenCreatedBy"] = t.ID, t.CreatedBy
	}
	if q != nil {
		f["since"], f["until"] = q.Since.UTC().Format(time.RFC3339), q.Until.UTC().Format(time.RFC3339)
		filters := map[string]any{}
		for k, v := range map[string]string{"requestId": q.RequestID, "host": q.Host, "path": q.PathPrefix, "method": q.Method} {
			if v != "" {
				filters[k] = v
			}
		}
		if q.Status != 0 {
			filters["status"] = q.Status
		}
		if q.StatusClass != 0 {
			filters["status"] = strconv.Itoa(q.StatusClass) + "xx"
		}
		if q.Client.IsValid() {
			filters["client"] = q.Client.String()
		}
		if q.Limit != 0 {
			filters["limit"] = q.Limit
		}
		if len(filters) > 0 {
			f["filters"] = filters
		}
	}
	for k, v := range extra {
		f[k] = v
	}
	s.cfg.Audit.Record(f)
}

// accessLogQuery reads the parameters strictly: anything unknown, given
// twice or out of bounds is a 400. An export takes a format and no limit,
// looks back 7 days by default and up to 90.
func accessLogQuery(w http.ResponseWriter, r *http.Request, now time.Time, export bool) (accesslog.Query, string, bool) {
	q := accesslog.Query{Limit: defaultAccessLogLimit}
	defaultRange, maxRange := defaultAccessLogRange, accesslog.MaxRange
	if export {
		q.Limit = 0
		defaultRange, maxRange = defaultExportRange, accesslog.MaxExportRange
	}
	bad := func(detail string) (accesslog.Query, string, bool) {
		problem(w, r, http.StatusBadRequest, detail)
		return accesslog.Query{}, "", false
	}
	values := r.URL.Query()
	get := map[string]string{}
	for k, v := range values {
		known := accessLogFilters[k] || (!export && k == "limit") || (export && k == "format")
		if !known {
			return bad("unknown query parameter")
		}
		if len(v) != 1 {
			return bad("a query parameter is given more than once")
		}
		get[k] = v[0]
	}
	format := ""
	if export {
		format = accesslog.FormatNDJSON
		if v, ok := get["format"]; ok {
			if v != accesslog.FormatNDJSON && v != accesslog.FormatCSV {
				return bad("format is ndjson or csv")
			}
			format = v
		}
	}
	var since, until time.Time
	for _, p := range []struct {
		name string
		to   *time.Time
	}{{"since", &since}, {"until", &until}} {
		if v, ok := get[p.name]; ok {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return bad(p.name + " is a time in RFC 3339")
			}
			*p.to = t
		}
	}
	switch {
	case until.IsZero() && since.IsZero():
		until, since = now, now.Add(-defaultRange)
	case until.IsZero():
		until = now
	case since.IsZero():
		since = until.Add(-defaultRange)
	}
	if !since.Before(until) {
		return bad("since is before until")
	}
	if until.Sub(since) > maxRange {
		if export {
			return bad("the range is at most 90 days")
		}
		return bad("the range is at most 7 days")
	}
	q.Since, q.Until = since, until
	if v, ok := get["requestId"]; ok {
		if !accessLogRequestID.MatchString(v) {
			return bad("requestId is 1 to 64 letters, digits and dashes")
		}
		q.RequestID = v
	}
	if v, ok := get["host"]; ok {
		if !accessLogHost.MatchString(v) {
			return bad("host is a host name or address, with a port or not")
		}
		q.Host = strings.ToLower(v)
	}
	if v, ok := get["path"]; ok {
		if v == "" || v[0] != '/' || len(v) > maxAccessLogPath || !utf8.ValidString(v) || strings.ContainsAny(v, "?#") || hasControl(v) {
			return bad("path is a path prefix starting with /, at most 2048 bytes, without a query string")
		}
		q.PathPrefix = v
	}
	if v, ok := get["status"]; ok {
		switch {
		case accessLogStatus.MatchString(v):
			q.Status, _ = strconv.Atoi(v)
		case accessLogClass.MatchString(v):
			q.StatusClass = int(v[0] - '0')
		default:
			return bad("status is a status code such as 404, or a class such as 5xx")
		}
	}
	if v, ok := get["client"]; ok {
		p, err := clientPrefix(v)
		if err != nil {
			return bad("client is an IP address or a CIDR")
		}
		q.Client = p
	}
	if v, ok := get["method"]; ok {
		if !accessLogMethod.MatchString(v) {
			return bad("method is an HTTP method")
		}
		q.Method = v
	}
	if v, ok := get["limit"]; ok && !export {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > accesslog.MaxLimit {
			return bad("limit is a number from 1 to 1000")
		}
		q.Limit = n
	}
	return q, format, true
}

func hasControl(s string) bool {
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

// clientPrefix reads an address as the prefix of itself alone, or a CIDR.
func clientPrefix(v string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(v); err == nil {
		if a.Zone() != "" {
			return netip.Prefix{}, errors.New("zone")
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	// The entries hold IPv4 as IPv4: one written in IPv6 would match none.
	if p.Addr().Is4In6() {
		return netip.Prefix{}, errors.New("IPv4 in IPv6")
	}
	return p.Masked(), nil
}
