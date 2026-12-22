package accesslog

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// exportDir is the exports' directory, in the log's own: emptied at
	// start and after each export. The log's files are never in it.
	exportDir = "export"
	// MaxExportBytes is the most an export writes before compression:
	// past it the export is refused, never cut short.
	MaxExportBytes = 1 << 30
	// MaxExportRange is the longest window exported.
	MaxExportRange = 90 * 24 * time.Hour
	// exportTimeout bounds an export: past it the export fails whole.
	exportTimeout = 5 * time.Minute
)

// The export formats.
const (
	FormatNDJSON = "ndjson"
	FormatCSV    = "csv"
)

var (
	// ErrExportBusy: one export runs at a time.
	ErrExportBusy = errors.New("an access log export is under way")
	// ErrExportTooLarge: the entries matched are more than an export holds.
	ErrExportTooLarge = errors.New("the entries matched are more than an export holds")
	// ErrExportTimeout: the export did not end in time.
	ErrExportTimeout = errors.New("the export did not end in time")
	// ErrExportNoSpace: the export would take more than half of what its
	// file system has free.
	ErrExportNoSpace = errors.New("the export would take more than half of the free disk space")
)

// ExportFile is an export written: a gzip file of the control plane's own,
// open for reading from its start. Close removes it and lets the next
// export run.
type ExportFile struct {
	*os.File
	// Entries and Bytes are what was written, Bytes before compression.
	Entries int64
	Bytes   int64
	// FilesGone counts the files of the range deleted, by age or size,
	// while the export ran: their entries are missing from it.
	FilesGone int
	release   func()
}

// Close closes and removes the file.
func (f *ExportFile) Close() error {
	err := f.File.Close()
	_ = os.Remove(f.File.Name())
	f.release()
	return err
}

// exportBounds are an export's, lowered by tests.
type exportBounds struct {
	maxBytes int64
	timeout  time.Duration
}

func (l *Log) exportPath() string { return filepath.Join(l.cfg.Dir, exportDir) }

// cleanExports makes the exports' directory and removes what an export
// stopped part way left in it.
func (l *Log) cleanExports() error {
	dir := l.exportPath()
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
	return nil
}

// Export writes every entry the query matches, oldest file first, to a
// gzip file, refusing rather than cutting short: past the size bound or
// the time limit it removes what it wrote and returns an error. The
// query's Limit is not used.
func (l *Log) Export(ctx context.Context, q Query, format string) (*ExportFile, error) {
	if format != FormatNDJSON && format != FormatCSV {
		return nil, fmt.Errorf("unknown export format %q", format)
	}
	select {
	case l.exports <- struct{}{}:
	default:
		return nil, ErrExportBusy
	}
	release := func() { <-l.exports }
	f, err := l.export(ctx, q, format)
	if err != nil {
		release()
		return nil, err
	}
	f.release = release
	return f, nil
}

func (l *Log) export(ctx context.Context, q Query, format string) (*ExportFile, error) {
	b := l.exportBounds
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	f, err := os.CreateTemp(l.exportPath(), "export-*.gz")
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*ExportFile, error) {
		f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(err)
	}
	// What it writes to disk takes at most half of what is free, so that an
	// export never fills the file system the databases share.
	var disk io.Writer = f
	if free, err := l.cfg.FreeBytes(l.exportPath()); err == nil {
		disk = &capped{w: f, max: free / 2, err: ErrExportNoSpace}
	}
	buf := bufio.NewWriterSize(disk, bufferSize)
	gz := gzip.NewWriter(buf)
	cw := &capped{w: gz, max: b.maxBytes, err: ErrExportTooLarge}
	enc := newEncoder(cw, format)
	out := &ExportFile{File: f}
	hours, byHour, err := filesOf(l.cfg.Dir, q.Since, q.Until)
	if err != nil {
		return fail(err)
	}
	slices.SortFunc(hours, func(a, b time.Time) int { return a.Compare(b) })
	flt := newFilter(q)
	var werr error
	for _, h := range hours {
		group := byHour[h]
		slices.SortFunc(group, func(a, b file) int { return a.seg - b.seg })
		for _, fl := range group {
			stop := eachLine(ctx, filepath.Join(l.cfg.Dir, fl.name), func(int) bool { return werr == nil }, func(line []byte) {
				if werr != nil {
					return
				}
				e, ok, _ := flt.keep(line)
				if !ok {
					return
				}
				if werr = enc.write(e); werr == nil {
					out.Entries++
				}
			}, func() {})
			switch {
			case errors.Is(werr, ErrExportTooLarge):
				return fail(ErrExportTooLarge)
			case errors.Is(werr, ErrExportNoSpace):
				return fail(ErrExportNoSpace)
			case werr != nil:
				return fail(werr)
			case stop == "timeout":
				return fail(ErrExportTimeout)
			case stop == gone:
				out.FilesGone++
			}
		}
	}
	for _, err := range []error{enc.flush(), gz.Close(), buf.Flush()} {
		switch {
		case errors.Is(err, ErrExportTooLarge):
			return fail(ErrExportTooLarge)
		case errors.Is(err, ErrExportNoSpace):
			return fail(ErrExportNoSpace)
		case err != nil:
			return fail(err)
		}
	}
	if ctx.Err() != nil {
		return fail(ErrExportTimeout)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	out.Bytes = cw.n
	return out, nil
}

// capped counts what goes through and refuses past max with err.
type capped struct {
	w   io.Writer
	n   int64
	max int64
	err error
}

func (c *capped) Write(p []byte) (int, error) {
	if c.n+int64(len(p)) > c.max {
		return 0, c.err
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type encoder interface {
	write(Entry) error
	flush() error
}

func newEncoder(w io.Writer, format string) encoder {
	if format == FormatCSV {
		c := csv.NewWriter(w)
		return &csvEncoder{w: c}
	}
	return &jsonEncoder{w: w}
}

type jsonEncoder struct{ w io.Writer }

func (j *jsonEncoder) write(e Entry) error {
	b, err := encodeLine(e)
	if err != nil {
		return err
	}
	_, err = j.w.Write(b)
	return err
}

func (j *jsonEncoder) flush() error { return nil }

// CSVColumns are the CSV export's columns, in order; headers is the
// logged headers as one JSON object.
var CSVColumns = []string{
	"time", "requestId", "gateway", "client", "peer", "country", "method", "scheme", "host", "path", "query",
	"protocol", "status", "responseFlags", "responseDetails", "bytesIn", "bytesOut", "requestHeaderBytes",
	"responseHeaderBytes", "durationMs", "upstreamMs", "timeToLastRxMs", "timeToFirstUpstreamTxMs",
	"timeToLastUpstreamTxMs", "timeToLastUpstreamRxMs", "timeToFirstDownstreamTxMs", "timeToLastDownstreamTxMs",
	"route", "upstreamCluster", "upstreamHost", "attempts", "upstreamFailure", "terminationDetails",
	"listenerPort", "tlsVersion", "tlsCipher", "sni", "ja3", "userAgent", "referer", "forwardedFor", "headers",
}

type csvEncoder struct {
	w      *csv.Writer
	header bool
}

func (c *csvEncoder) write(e Entry) error {
	if !c.header {
		c.header = true
		if err := c.w.Write(CSVColumns); err != nil {
			return err
		}
	}
	if err := c.w.Write(csvRow(e)); err != nil {
		return err
	}
	// Flushed at every row, so that the size bound is met as it is passed.
	c.w.Flush()
	return c.w.Error()
}

func (c *csvEncoder) flush() error {
	if !c.header {
		c.header = true
		if err := c.w.Write(CSVColumns); err != nil {
			return err
		}
	}
	c.w.Flush()
	return c.w.Error()
}

func csvRow(e Entry) []string {
	u := func(v uint64) string { return strconv.FormatUint(v, 10) }
	ms := func(v *int64) string {
		if v == nil {
			return ""
		}
		return strconv.FormatInt(*v, 10)
	}
	port := ""
	if e.ListenerPort != 0 {
		port = strconv.FormatUint(uint64(e.ListenerPort), 10)
	}
	headers := ""
	if len(e.Headers) > 0 {
		b, _ := json.Marshal(e.Headers)
		headers = string(b)
	}
	row := []string{
		e.Time, e.RequestID, e.Gateway, e.Client, e.Peer, e.Country, e.Method, e.Scheme, e.Host, e.Path, e.Query,
		e.Protocol, strconv.Itoa(e.Status), e.ResponseFlags, e.ResponseDetails, u(e.BytesIn), u(e.BytesOut), u(e.RequestHeaderBytes),
		u(e.ResponseHeaderBytes), strconv.FormatInt(e.DurationMs, 10), ms(e.UpstreamMs), ms(e.TimeToLastRxMs), ms(e.TimeToFirstUpstreamTxMs),
		ms(e.TimeToLastUpstreamTxMs), ms(e.TimeToLastUpstreamRxMs), ms(e.TimeToFirstDownstreamTxMs), ms(e.TimeToLastDownstreamTxMs),
		e.Route, e.UpstreamCluster, e.UpstreamHost, u(uint64(e.Attempts)), e.UpstreamFailure, e.TerminationDetails,
		port, e.TLSVersion, e.TLSCipher, e.SNI, e.JA3, e.UserAgent, e.Referer, e.ForwardedFor, headers,
	}
	for i, v := range row {
		row[i] = spreadsheetSafe(v)
	}
	return row
}

// spreadsheetSafe keeps a spreadsheet from reading a cell as a formula
// (OWASP CSV injection): a ' goes at the start of the cell, and right after
// each ; , tab, CR or LF (a line break inside a quoted field still
// starts a cell for some readers), when what follows, spaces and quotes aside, is = + - @,
// a tab, CR or LF. A spreadsheet whose list separator is ; (as in German,
// French, Spanish, Italian, Russian or Portuguese locales) splits a
// comma-separated line there, and the part after it is a cell of its own,
// whose leading quotes it may read as quoting: a ' before them leaves the
// cell text.
func spreadsheetSafe(v string) string {
	if v == "" {
		return v
	}
	var b strings.Builder
	b.Grow(len(v) + 4)
	start := true
	for i := 0; i < len(v); i++ {
		c := v[i]
		if start {
			j := i
			for j < len(v) && (v[j] == ' ' || v[j] == '"' || v[j] == '\'') {
				j++
			}
			if j < len(v) && strings.IndexByte("=+-@\t\r\n", v[j]) >= 0 {
				b.WriteByte('\'')
			}
			start = false
		}
		b.WriteByte(c)
		if c == ';' || c == ',' || c == '\t' || c == '\n' || c == '\r' {
			start = true
		}
	}
	return b.String()
}
