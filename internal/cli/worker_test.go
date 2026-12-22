package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/adegoodyer/save-my-mornings/internal/claude"
	"github.com/adegoodyer/save-my-mornings/internal/investigate"
)

// The server's own questions need both workers to have the endpoint for them, as smm server
// --role sets them up.
func TestBothWorkersTakeTheServersQuestions(t *testing.T) {
	for _, role := range []string{"investigator", "assessor"} {
		w := worker(role, claude.Code{}, investigate.NewWeb(t.TempDir(), 0))
		w.Token = "0123456789abcdef0123456789abcdef"
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/ask", bytes.NewBufferString(`{}`))
		req.Header.Set("Authorization", "Bearer "+w.Token)
		rec := httptest.NewRecorder()
		w.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest { // there, but refusing a question with nothing in it
			t.Errorf("%s: /internal/v1/ask answered %d", role, rec.Code)
		}
		m, _ := w.Model.(claude.Code)
		if role == "investigator" && (w.Investigator == nil || !m.Search) {
			t.Errorf("the investigator should build case files and search: %+v", w)
		}
		if role == "assessor" && (w.Assessor == nil || w.Model == nil || m.Search) {
			t.Errorf("the assessor should assess and have no tools: %+v", w)
		}
	}
}
