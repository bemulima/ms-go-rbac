package private

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"

	"github.com/example/ms-rbac-service/internal/domain"
)

type HelpAccessHandler struct {
	Token  string
	Reader domain.HelpAccessReader
}

func RegisterHelpAccessRoutes(mux *http.ServeMux, h *HelpAccessHandler) {
	if mux == nil || h == nil || h.Reader == nil || !validIDEStudentRoleCapability(h.Token) {
		return
	}
	mux.HandleFunc("GET /help/v1/principals/{id}/access", h.read)
}
func (h *HelpAccessHandler) read(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	tokens, services := r.Header.Values("X-Internal-Token"), r.Header.Values("X-Service-Name")
	if len(tokens) != 1 || len(services) != 1 || services[0] != "ms-go-help" || subtle.ConstantTimeCompare([]byte(tokens[0]), []byte(h.Token)) != 1 || r.URL.RawQuery != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Cookie")) != 0 || len(r.Header.Values("X-User-Role")) != 0 {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	out, err := h.Reader.ReadHelpAccess(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, "help_access_unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
