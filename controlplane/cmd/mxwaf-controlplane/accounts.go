package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	crmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/matrixplusio/mxwaf/controlplane/accounts"
	"github.com/matrixplusio/mxwaf/controlplane/eventstore"
)

// initialisedAnnotation records, outside the account database, that the
// UI's accounts were made. The database is reachable by whoever holds its
// role's password; this ConfigMap only by who may patch it in Kubernetes.
const initialisedAnnotation = "mxwaf.matrixplus.io/ui-accounts-initialised"

// accountsEmptied says the account table was found empty after accounts had
// been made, and no first administrator was made again.
var accountsEmptied = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "mxwaf_controlplane_ui_accounts_emptied",
	Help: "1 when the UI's account table was found empty although accounts had been made: nobody can sign in, and no administrator is made again until the ConfigMap's annotation is removed",
})

// initMarker reads and sets the annotation on the control plane's own
// ConfigMap, which the chart lets it get and patch, and nothing else.
type initMarker struct {
	client          kubernetes.Interface
	namespace, name string
}

func newInitMarker(cfg *rest.Config, namespace, name string) (*initMarker, error) {
	if namespace == "" || name == "" {
		return nil, errors.New("--ui-state-configmap needs POD_NAMESPACE and a ConfigMap name")
	}
	c := rest.CopyConfig(cfg)
	c.Timeout = 10 * time.Second
	client, err := kubernetes.NewForConfig(c)
	if err != nil {
		return nil, err
	}
	crmetrics.Registry.MustRegister(accountsEmptied)
	return &initMarker{client: client, namespace: namespace, name: name}, nil
}

func (m *initMarker) initialised(ctx context.Context) (bool, error) {
	cm, err := m.client.CoreV1().ConfigMaps(m.namespace).Get(ctx, m.name, metav1.GetOptions{})
	if err != nil {
		return false, fmt.Errorf("reading ConfigMap %s/%s: %w", m.namespace, m.name, err)
	}
	_, ok := cm.Annotations[initialisedAnnotation]
	return ok, nil
}

func (m *initMarker) mark(ctx context.Context) error {
	patch, _ := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]string{
		initialisedAnnotation: time.Now().UTC().Format(time.RFC3339)}}})
	_, err := m.client.CoreV1().ConfigMaps(m.namespace).Patch(ctx, m.name, types.MergePatchType, patch, metav1.PatchOptions{})
	if err != nil {
		return fmt.Errorf("marking ConfigMap %s/%s: %w", m.namespace, m.name, err)
	}
	return nil
}

func tryAccounts(ctx context.Context, cfg *pgxpool.Config, password string, mark *initMarker) (*accounts.PG, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	log := ctrl.Log.WithName("api")
	initialised, err := mark.initialised(ctx)
	if err != nil {
		return nil, err
	}
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if password != "" {
		made, err := pg.Bootstrap(ctx, password, initialised)
		switch {
		case errors.Is(err, accounts.ErrEmptied):
			// The UI runs with nobody able to sign in; the metric and the
			// log say why. Who may remove the annotation may decide.
			accountsEmptied.Set(1)
			log.Error(err, "nobody can sign into the UI; once the cause is known, remove the annotation "+initialisedAnnotation+" from the ConfigMap and restart to make the first administrator again",
				"configmap", mark.namespace+"/"+mark.name)
			return pg, nil
		case err != nil:
			pg.Close()
			return nil, fmt.Errorf("creating the first administrator: %w", err)
		case made:
			log.Info("created the first administrator, admin; its password is in the file given, and must be changed at the first sign-in")
		}
	}
	accountsEmptied.Set(0)
	if !initialised {
		has, err := pg.HasAccounts(ctx)
		if err == nil && has {
			err = mark.mark(ctx)
		}
		if err != nil {
			pg.Close()
			return nil, err
		}
	}
	return pg, nil
}

// accountsCommand runs mxwaf-controlplane accounts ..., from inside the
// control plane's container (kubectl exec), with its connection string:
// Kubernetes decides who may run it, and records it in its audit log.
func accountsCommand(args []string, stdin io.Reader, out io.Writer) int {
	fs := flag.NewFlagSet("accounts", flag.ContinueOnError)
	fs.SetOutput(out)
	dsnFile := fs.String("dsn-file", "/etc/mxwaf/ui-db/ui-dsn", "the account database's connection string, as mounted by the chart")
	passwordFile := fs.String("password-file", "", "reset-password: read the new password from this file instead of standard input, such as a Secret mounted into a Job")
	fs.Usage = func() {
		fmt.Fprintln(out, `usage: mxwaf-controlplane accounts [-dsn-file FILE] unlock NAME
       mxwaf-controlplane accounts [-dsn-file FILE] [-password-file FILE] reset-password NAME
         (the new password on standard input, or in the file)
       mxwaf-controlplane accounts [-dsn-file FILE] reset-totp NAME

unlock ends every lock on the account and its failures; reset-password also
sets a password that must be changed at the next sign-in, and ends the
account's sessions; reset-totp turns the account's two-step verification
off, its recovery codes with it, and ends its sessions.`)
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 || !accounts.ValidName(fs.Arg(1)) || (fs.Arg(0) != "unlock" && fs.Arg(0) != "reset-password" && fs.Arg(0) != "reset-totp") {
		fs.Usage()
		return 2
	}
	dsn, err := os.ReadFile(*dsnFile)
	if err != nil {
		fmt.Fprintln(out, "reading the connection string:", err)
		return 1
	}
	cfg, err := eventstore.CheckDSN(strings.TrimSpace(string(dsn)))
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pg, err := accounts.Open(ctx, cfg)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	defer pg.Close()
	name := fs.Arg(1)
	switch fs.Arg(0) {
	case "unlock":
		err = pg.Unlock(ctx, name)
	case "reset-totp":
		err = pg.ResetTOTP(ctx, name)
	default:
		from := stdin
		if *passwordFile != "" {
			f, ferr := os.Open(*passwordFile)
			if ferr != nil {
				fmt.Fprintln(out, "reading the password:", ferr)
				return 1
			}
			defer f.Close()
			from = f
		}
		var b []byte
		b, err = io.ReadAll(io.LimitReader(from, accounts.MaxPassword+2))
		if err == nil {
			err = pg.ResetPassword(ctx, name, strings.TrimRight(string(b), "\r\n"))
		}
	}
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	fmt.Fprintf(out, "%s: done for %s\n", fs.Arg(0), name)
	return 0
}

// loadTOTPKey reads the two-step verification key, if one is named, and
// says why there is none otherwise: without it two-step verification is
// unavailable, and nothing else stops.
func loadTOTPKey(path, flagName string) (*accounts.TOTPKey, string) {
	if path == "" {
		return nil, "no two-step verification key is configured (" + flagName + ")"
	}
	k, err := accounts.LoadTOTPKey(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "two-step verification is unavailable:", err)
		return nil, "the two-step verification key file does not read: see the control plane's log"
	}
	return k, ""
}
