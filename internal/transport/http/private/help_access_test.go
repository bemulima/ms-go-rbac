package private

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/example/ms-rbac-service/internal/domain"
)

type helpReaderSpy struct{ calls int }

func (s *helpReaderSpy) ReadHelpAccess(_ context.Context, id string) (domain.HelpAccess, error) {
	s.calls++
	return domain.HelpAccess{SchemaVersion: domain.HelpAccessSchema, Subject: id, Role: "student", Permissions: []string{"help.article.read"}}, nil
}
func TestHelpAccessServiceBoundary(t *testing.T) {
	spy := &helpReaderSpy{}
	mux := http.NewServeMux()
	token := strings.Repeat("X", 40)
	RegisterHelpAccessRoutes(mux, &HelpAccessHandler{Token: token, Reader: spy})
	path := "/help/v1/principals/00000000-0000-0000-0000-000000000001/access"
	for _, tc := range []struct {
		token, service string
		want           int
	}{{"", "ms-go-help", 403}, {token, "ms-go-teacher-agent", 403}, {token, "ms-go-help", 200}} {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("X-Internal-Token", tc.token)
		r.Header.Set("X-Service-Name", tc.service)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("code=%d want=%d", w.Code, tc.want)
		}
	}
	if spy.calls != 1 {
		t.Fatalf("owner calls=%d", spy.calls)
	}
}
