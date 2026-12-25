package routes

import (
	"fmt"
	"strings"
	"testing"

	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

// A record is stored for a pseudonymous or internal reference and for an
// organisation's code, and refused for a person's code in any of its written
// forms. The refusal does not repeat the code.
func TestRecordAccessSubjectForms(t *testing.T) {
	app := testApp(t)
	app.Start(t)
	defer app.Stop()
	tc := app.TestClient()

	// Made of repeated digits: nobody's code.
	first, last := strings.Repeat("1", 6), strings.Repeat("2", 5)

	cases := []struct {
		subject string
		status  int
	}{
		{first + last, fasthttp.StatusUnprocessableEntity},
		{first + "-" + last, fasthttp.StatusUnprocessableEntity},
		{"PNOLV-" + first + "-" + last, fasthttp.StatusUnprocessableEntity},
		{"PNOLV-" + first + last, fasthttp.StatusUnprocessableEntity},
		{"pnolv-" + first + last, fasthttp.StatusUnprocessableEntity},
		{"IDCLV-" + first + last, fasthttp.StatusUnprocessableEntity},
		{"PASLV-" + first, fasthttp.StatusUnprocessableEntity},
		{"PNOEE-" + first + last, fasthttp.StatusUnprocessableEntity},
		{"PASLV-LV" + first, fasthttp.StatusUnprocessableEntity},
		{"TINLV-" + first + last, fasthttp.StatusUnprocessableEntity},
		{"psn:" + strings.Repeat("a1", 32), fasthttp.StatusCreated},
		{"sub:01ARZ3NDEKTSV4RRFFQ69G5FAV", fasthttp.StatusCreated},
		{"svc:envelope", fasthttp.StatusCreated},
		{"NTRLV-" + first + last, fasthttp.StatusCreated},
		{"VATLV-" + first + last, fasthttp.StatusCreated},
		{"subj-1", fasthttp.StatusCreated},
		{"eidas-portal", fasthttp.StatusCreated},
		{"taxes-app-2", fasthttp.StatusCreated},
	}

	for i, c := range cases {
		ev := validEnvelope(fmt.Sprintf("evt-form-%d", i), c.subject)

		resp, err := tc.PostJSON("/v1/access-records", &ev, tc.WithHeader("X-Test-Scopes", scopeWrite))
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(resp.StatusCode(), c.status), qt.Commentf("subject %q", c.subject))

		if c.status == fasthttp.StatusUnprocessableEntity {
			body, err := resp.BodyUncompressed()
			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.IsFalse(strings.Contains(string(body), first)), qt.Commentf("answer: %s", body))
		}

		fasthttp.ReleaseResponse(resp)
	}
}
