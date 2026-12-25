package routes

import (
	"context"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	api "github.com/go-make-bytes/access-audit"
	"github.com/go-make-bytes/access-audit/routes/response"
	"github.com/go-make-bytes/access-audit/store"
)

func TestRecordForASealedMonthReadsAsLateNotAsChanged(t *testing.T) {
	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))

	server := azugo.NewTestApp(app.App)
	server.Start(t)

	defer server.Stop()

	tc := server.TestClient()
	then := time.Now().UTC().AddDate(0, -3, 0)
	period := store.Period(then)

	post := func(id string) {
		t.Helper()

		ev := validEnvelope(id, "subj-late")
		ev.OccurredAt = then

		resp, err := tc.PostJSON("/v1/access-records", &ev, tc.WithHeader("X-Test-Scopes", scopeWrite))
		qt.Assert(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusCreated))
		fasthttp.ReleaseResponse(resp)
	}

	verify := func(query map[string]any) response.Verify {
		t.Helper()

		resp, err := tc.Get("/v1/verify", tc.WithHeader("X-Test-Scopes", scopeAdmin), tc.WithQuery(query))
		qt.Assert(t, qt.IsNil(err))
		qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))

		var out response.Verify
		decodeBody(t, resp, &out)

		return out
	}

	post("sealed-1")

	ctx := context.Background()
	seals, count, err := app.Store().SealsForPeriod(ctx, period)
	qt.Assert(t, qt.IsNil(err))
	_, err = app.Store().SaveCheckpoint(ctx, &store.Checkpoint{
		Period: period, RowCount: int64(count), Seal: app.Sealer().Checkpoint(seals, count),
	})
	qt.Assert(t, qt.IsNil(err))

	post("late-1")

	out := verify(map[string]any{"period": period})
	qt.Check(t, qt.IsTrue(out.OK))
	qt.Check(t, qt.Equals(out.Checked, 2))
	qt.Check(t, qt.Equals(out.ArrivedAfterSeal, 1))

	// The late record's own seal still verifies.
	qt.Check(t, qt.IsTrue(verify(map[string]any{"subject": "subj-late"}).OK))

	// A row put into the store by hand with the mark of the genuine late one is
	// a changed row.
	all, _, err := app.Store().SealsForPeriod(ctx, period)
	qt.Assert(t, qt.IsNil(err))

	var marked string

	for _, s := range all {
		if app.Sealer().ArrivedLate(s, period) {
			marked = s
		}
	}

	qt.Assert(t, qt.Not(qt.Equals(marked, "")))

	ev := validEnvelope("by-hand", "someone-else")
	ev.OccurredAt = then
	_, err = app.Store().Append(ctx, &store.Record{Envelope: ev, Seal: marked})
	qt.Assert(t, qt.IsNil(err))

	out = verify(map[string]any{"period": period})
	qt.Check(t, qt.IsFalse(out.OK))
	qt.Check(t, qt.Equals(out.ArrivedAfterSeal, 1))
}
