package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	httppkg "github.com/fatedier/frp/pkg/util/http"
	"github.com/fatedier/frp/server/proxy"
	"github.com/fatedier/frp/server/registry"
)

func TestRegisterRouteHandlersWebLoginMounting(t *testing.T) {
	cfg := &v1.ServerConfig{WebServer: v1.WebServerConfig{
		Port: 7500,
		Dashboard: v1.DashboardConfig{
			Auth: v1.DashboardAuthConfig{
				Mode:     v1.DashboardAuthWeb,
				Username: "admin",
				Password: "secret-password",
			},
		},
	}}
	require.NoError(t, cfg.Complete())

	d, err := newDashboardLayer(&cfg.WebServer.Dashboard)
	require.NoError(t, err)
	require.NotNil(t, d)
	require.True(t, d.Active())

	svr := &Service{
		cfg:            cfg,
		clientRegistry: registry.NewClientRegistry(),
		pxyManager:     proxy.NewManager(),
		dashboard:      d,
	}

	router := mux.NewRouter()
	helper := &httppkg.RouterRegisterHelper{
		Router:         router,
		AssetsFS:       http.Dir(t.TempDir()),
		AuthMiddleware: func(next http.Handler) http.Handler { return next },
	}
	svr.registerRouteHandlers(helper)

	// /healthz stays public.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	// The login page is public.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/meta/login", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	// The API requires a session.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/serverinfo", nil))
	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestRegisterRouteHandlersBasicModeUsesBasicAuth(t *testing.T) {
	cfg := &v1.ServerConfig{WebServer: v1.WebServerConfig{Port: 7500}}
	require.NoError(t, cfg.Complete())

	authApplied := false
	svr := &Service{
		cfg:            cfg,
		clientRegistry: registry.NewClientRegistry(),
		pxyManager:     proxy.NewManager(),
		dashboard:      nil,
	}

	router := mux.NewRouter()
	helper := &httppkg.RouterRegisterHelper{
		Router:   router,
		AssetsFS: http.Dir(t.TempDir()),
		AuthMiddleware: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				authApplied = true
				next.ServeHTTP(w, r)
			})
		},
	}
	svr.registerRouteHandlers(helper)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/serverinfo", nil))
	require.True(t, authApplied, "basic-auth middleware must run in non-web mode")
}
