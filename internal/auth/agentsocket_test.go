package auth_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/openmanet/openmanetd/internal/auth"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
)

const testServicePath = "/openmanet.test.v1.TestService/Ping"

func TestAgentSocketHandler_peers(t *testing.T) {
	self := os.Geteuid()

	tests := []struct {
		name    string
		withUID bool
		uid     int
		want    int
	}{
		{name: "daemon's own uid", withUID: true, uid: self, want: http.StatusOK},
		{name: "another uid", withUID: true, uid: self + 1, want: http.StatusForbidden},
		{name: "no peer credentials", want: http.StatusForbidden},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var user string

			h := auth.AgentSocketHandler(zerolog.Nop(), http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				user = auth.UsernameFromContext(r.Context())
			}))

			req := httptest.NewRequest(http.MethodPost, testServicePath, nil)
			if tt.withUID {
				req = req.WithContext(auth.ContextWithPeerUID(req.Context(), tt.uid))
			}

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			assert.Equal(t, tt.want, rec.Code)

			if tt.want == http.StatusOK {
				assert.Equal(t, auth.AgentUsername, user)
			} else {
				assert.Empty(t, user)
			}
		})
	}
}

func TestAgentSocketHandler_onlyServiceCalls(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		want   int
	}{
		{name: "service call", method: http.MethodPost, path: testServicePath, want: http.StatusOK},
		{name: "service path by GET", method: http.MethodGet, path: testServicePath, want: http.StatusNotFound},
		{name: "login", method: http.MethodPost, path: "/auth/login", want: http.StatusNotFound},
		{name: "change password", method: http.MethodPost, path: "/auth/change-password", want: http.StatusNotFound},
		{name: "firmware upload", method: http.MethodPost, path: "/api/sysupgrade/upload", want: http.StatusNotFound},
		{name: "root", method: http.MethodPost, path: "/", want: http.StatusNotFound},
		{name: "dot-dot to login", method: http.MethodPost, path: "/openmanet.x/../auth/login", want: http.StatusNotFound},
		{name: "double slash", method: http.MethodPost, path: "/openmanet.test.v1.TestService//Ping", want: http.StatusNotFound},
		{name: "trailing slash", method: http.MethodPost, path: testServicePath + "/", want: http.StatusNotFound},
	}

	h := auth.AgentSocketHandler(zerolog.Nop(), http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			req = req.WithContext(auth.ContextWithPeerUID(req.Context(), os.Geteuid()))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			assert.Equal(t, tt.want, rec.Code)
		})
	}
}
