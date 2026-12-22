package clientcmd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/bubbleofmoon/rdp-broker/internal/adminapi"
	"github.com/bubbleofmoon/rdp-broker/internal/autostart"
	"github.com/bubbleofmoon/rdp-broker/internal/client"
	"github.com/bubbleofmoon/rdp-broker/internal/obs"
	"github.com/bubbleofmoon/rdp-broker/internal/profile"
	"github.com/bubbleofmoon/rdp-broker/internal/updater"
)

// WithUpdateRoute chooses once for the entire manual update, including the
// release check, confirmation and verifier. Never guess a listener from the
// configured port, and never retry a failed client route on another network.
// A nil service lookup uses the platform registration.
func WithUpdateRoute(ctx context.Context, explicit string, lookup func() (adminapi.RuntimeState, error), update func(string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	viaClient := func(addr string) error {
		if err := update(addr); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("update over the local connection failed, check the client and retry: %w", err)
		}
		return nil
	}
	if explicit != "" {
		addr, err := updater.LocalProxyAddr(explicit)
		if err != nil {
			return err
		}
		return viaClient(addr)
	}
	if lookup == nil {
		lookup = serviceStateForUpdate
	}
	st, err := lookup()
	if errors.Is(err, adminapi.ErrNoRuntimeState) {
		path, pathErr := adminapi.DefaultStatePath(adminapi.ClientStateFile)
		if pathErr != nil {
			return pathErr
		}
		st, err = adminapi.LookupLiveRuntimeState(path)
	}
	switch {
	case err == nil:
		addr, err := liveUpdateAddr(ctx, st)
		if err != nil {
			return err
		}
		return viaClient(addr)
	case !errors.Is(err, adminapi.ErrNoRuntimeState) && !errors.Is(err, adminapi.ErrStaleRuntimeState):
		return fmt.Errorf("cannot verify the running client, retry after reconnecting: %w", err)
	}

	store, err := profile.DefaultStore()
	if err != nil {
		return err
	}
	settings, err := store.Load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read update profile: %w", err)
	}
	if settings.Mode == profile.Server || settings.Mode == profile.Service {
		return update("")
	}
	link, err := autostart.New(autostart.Options{}).SavedLink()
	if errors.Is(err, os.ErrNotExist) && settings.Mode == "" {
		return update("")
	}
	if err != nil {
		return errors.New("cannot use the saved connection, check your link in settings and retry")
	}

	// A manually requested update can use a saved pinned link even when
	// the dashboard is closed. This private lifetime does not register a
	// service, expose an admin endpoint, or take the user's normal port.
	temp := client.New(client.Config{
		ServerAddr: link.ServerAddr, PSK: link.PSK, CertPins: link.CertPins, SNI: link.SNI,
		SOCKSAddr: "127.0.0.1:0", PoolSize: 1, LogStore: obs.NewLogStore(obs.LogStoreOptions{}),
	})
	defer temp.Close()
	if err := temp.Start(); err != nil {
		return fmt.Errorf("start temporary update connection: %w", err)
	}
	return viaClient(temp.Addr().String())
}

func liveUpdateAddr(ctx context.Context, st adminapi.RuntimeState) (string, error) {
	if st.AdminScheme != "https" || st.CertPin == "" || st.ClientIdentity == "" || st.Token == "" ||
		adminapi.ValidateLoopbackAdminConfig(st.AdminAddr) != nil {
		return "", errors.New("cannot authenticate the local client, restart it and retry")
	}
	addr, err := updater.LocalProxyAddr(st.SOCKSAddr)
	if err != nil {
		return "", errors.New("the running client needs a loopback listener for updates")
	}
	api, err := adminapi.NewClient(adminapi.ClientConfig{
		AdminAddr: st.AdminAddr, RequireHTTPS: true, CertPin: st.CertPin,
		ClientIdentity: st.ClientIdentity, Token: st.Token, Timeout: 3 * time.Second,
	})
	if err != nil {
		return "", errors.New("invalid local client identity, restart it and retry")
	}
	defer api.Close()
	var status struct {
		SOCKSAddr string `json:"socks_addr"`
	}
	if err := api.DoJSON(ctx, http.MethodGet, "/api/v1/status", nil, &status); err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", errors.New("the local client is unavailable, reconnect and retry")
	}
	if status.SOCKSAddr != st.SOCKSAddr {
		return "", errors.New("the local client endpoint changed, retry the update")
	}
	return addr, nil
}
