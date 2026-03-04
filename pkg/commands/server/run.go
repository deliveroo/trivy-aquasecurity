package server

import (
	"context"

	"golang.org/x/xerrors"

	"github.com/deliveroo/trivy-aquasecurity/pkg/cache"
	"github.com/deliveroo/trivy-aquasecurity/pkg/commands/operation"
	"github.com/deliveroo/trivy-aquasecurity/pkg/db"
	"github.com/deliveroo/trivy-aquasecurity/pkg/flag"
	"github.com/deliveroo/trivy-aquasecurity/pkg/log"
	"github.com/deliveroo/trivy-aquasecurity/pkg/module"
	rpcServer "github.com/deliveroo/trivy-aquasecurity/pkg/rpc/server"
	xhttp "github.com/deliveroo/trivy-aquasecurity/pkg/x/http"
)

// Run runs the scan
func Run(ctx context.Context, opts flag.Options) (err error) {
	log.InitLogger(opts.Debug, opts.Quiet)

	// Set the default HTTP transport
	xhttp.SetDefaultTransport(xhttp.NewTransport(xhttp.Options{
		Insecure: opts.Insecure,
		CACerts:  opts.CACerts,
		Timeout:  opts.Timeout,
	}))

	// configure cache dir
	cacheClient, cleanup, err := cache.New(opts.CacheOpts())
	if err != nil {
		return xerrors.Errorf("server cache error: %w", err)
	}
	defer cleanup()

	// download the database file
	if err = operation.DownloadDB(ctx, opts.AppVersion, opts.CacheDir, opts.DBRepositories,
		true, opts.SkipDBUpdate, opts.RegistryOpts()); err != nil {
		return err
	}

	if opts.DownloadDBOnly {
		return nil
	}

	if err = db.Init(db.Dir(opts.CacheDir)); err != nil {
		return xerrors.Errorf("error in vulnerability DB initialize: %w", err)
	}

	// Initialize WASM modules
	m, err := module.NewManager(ctx, module.Options{
		Dir:            opts.ModuleDir,
		EnabledModules: opts.EnabledModules,
	})
	if err != nil {
		return xerrors.Errorf("WASM module error: %w", err)
	}
	m.Register()

	server := rpcServer.NewServer(opts.AppVersion, opts.Listen, opts.CacheDir, opts.Token, opts.TokenHeader,
		opts.PathPrefix, opts.DBRepositories, opts.RegistryOpts())
	return server.ListenAndServe(ctx, cacheClient, opts.SkipDBUpdate)
}
