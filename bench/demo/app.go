package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/net/websocket"
)

// Bounds on untrusted input. The demo stands behind gateways that are being
// attacked on purpose (the attack share of the traffic mix), so it must stay
// boring whatever it is sent.
const (
	maxLoginBody  = 4 << 10
	maxUpload     = 8 << 20
	maxParts      = 16
	maxPageSize   = 100
	maxPage       = 1000
	maxQuery      = 128
	maxChatFrame  = 64 << 10
	maxOrderID    = 64
	catalogLength = 5000
)

type item struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Price int    `json:"price_cents"`
}

var catalog = func() []item {
	words := []string{"lamp", "desk", "chair", "mug", "notebook", "cable", "backpack", "bottle"}
	out := make([]item, catalogLength)
	for i := range out {
		out[i] = item{ID: i + 1, Name: fmt.Sprintf("%s %d", words[i%len(words)], i+1), Price: 100 + (i*37)%9900}
	}
	return out
}()

// Static assets live in memory: the demo never maps a URL to the file system,
// so path traversal in the traffic mix finds nothing to read.
var assets = map[string]struct{ typ, body string }{
	"app.js":    {"text/javascript", "document.title='demo shop';\n"},
	"style.css": {"text/css", "body{font-family:sans-serif}\n"},
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func healthz(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
}

// authRoutes checks one demo account. The password comes from the
// environment (the runner generates it per run); none is built in.
func authRoutes(user, password string) http.Handler {
	mux := http.NewServeMux()
	healthz(mux)
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBody))
		if err := dec.Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		// Both compared in constant time, and both always, so that timing does
		// not tell a wrong user from a wrong password.
		okUser := subtle.ConstantTimeCompare([]byte(in.Username), []byte(user))
		okPass := subtle.ConstantTimeCompare([]byte(in.Password), []byte(password))
		if okUser&okPass != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
			return
		}
		tok := make([]byte, 24)
		_, _ = rand.Read(tok)
		writeJSON(w, http.StatusOK, map[string]string{"token": base64.RawURLEncoding.EncodeToString(tok)})
	})
	return mux
}

func intParam(r *http.Request, name string, def, lo, hi int) (int, error) {
	s := r.URL.Query().Get(name)
	if s == "" {
		return def, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < lo || v > hi {
		return 0, fmt.Errorf("%s must be %d..%d", name, lo, hi)
	}
	return v, nil
}

func catalogRoutes() http.Handler {
	mux := http.NewServeMux()
	healthz(mux)
	mux.HandleFunc("GET /api/items", func(w http.ResponseWriter, r *http.Request) {
		page, err := intParam(r, "page", 1, 1, maxPage)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		size, err := intParam(r, "size", 20, 1, maxPageSize)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		q := r.URL.Query().Get("q")
		if len(q) > maxQuery {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "q too long"})
			return
		}
		// A plain substring match: the query never reaches an interpreter.
		var hits []item
		skip := (page - 1) * size
		total := 0
		for _, it := range catalog {
			if q != "" && !strings.Contains(it.Name, q) {
				continue
			}
			total++
			if total > skip && len(hits) < size {
				hits = append(hits, it)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"page": page, "size": size, "total": total, "items": hits})
	})
	mux.HandleFunc("GET /api/items/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil || id < 1 || id > len(catalog) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		writeJSON(w, http.StatusOK, catalog[id-1])
	})
	mux.HandleFunc("GET /static/{name}", func(w http.ResponseWriter, r *http.Request) {
		a, ok := assets[r.PathValue("name")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", a.typ)
		_, _ = io.WriteString(w, a.body)
	})
	return mux
}

// uploadRoutes reads multipart uploads and throws the content away: it counts
// bytes, never stores or parses a file.
func uploadRoutes() http.Handler {
	mux := http.NewServeMux()
	healthz(mux)
	mux.HandleFunc("POST /api/upload", func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxUpload)
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "multipart/form-data" {
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil {
				uploadError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"parts": 0, "bytes": n})
			return
		}
		mr, err := r.MultipartReader()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad multipart"})
			return
		}
		var parts int
		var total int64
		for {
			p, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				uploadError(w, err)
				return
			}
			parts++
			if parts > maxParts {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "too many parts"})
				return
			}
			n, err := io.Copy(io.Discard, p)
			total += n
			if err != nil {
				uploadError(w, err)
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"parts": parts, "bytes": total})
	})
	return mux
}

func uploadError(w http.ResponseWriter, err error) {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "too large"})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad upload"})
}

func realtimeRoutes() http.Handler {
	mux := http.NewServeMux()
	healthz(mux)
	mux.Handle("GET /ws/chat", websocket.Server{
		// Origin is not checked: the chat only echoes, and load tools send none.
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler: func(ws *websocket.Conn) {
			ws.MaxPayloadBytes = maxChatFrame
			defer func() { _ = ws.Close() }()
			for {
				var msg string
				if err := websocket.Message.Receive(ws, &msg); err != nil {
					return
				}
				if err := websocket.Message.Send(ws, "echo:"+msg); err != nil {
					return
				}
			}
		},
	})
	return mux
}

func order(_ context.Context, req []byte) ([]byte, error) {
	if len(req) == 0 || len(req) > maxOrderID {
		return nil, errBadOrder
	}
	id := string(req)
	for _, c := range id {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c == '-') {
			return nil, errBadOrder
		}
	}
	return json.Marshal(map[string]any{"id": id, "status": "shipped", "items": 3})
}
