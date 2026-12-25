package tasks

import (
	"context"
	"testing"
	"time"

	"github.com/go-quicktest/qt"

	"github.com/gmb-lib/go-platform-kit/broker"

	"github.com/go-make-bytes/access-audit/events"
	"github.com/go-make-bytes/access-audit/seal"
	"github.com/go-make-bytes/access-audit/store"
)

func TestAMonthIsSealedOnlyAfterTheDelay(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	sealer, err := seal.New([]byte("test-seal-key-not-a-secret-000000000000"))
	qt.Assert(t, qt.IsNil(err))

	_, err = st.Append(ctx, &store.Record{
		Envelope: broker.Envelope{EventID: "a", OccurredAt: time.Date(2030, 1, 31, 23, 0, 0, 0, time.UTC)},
		Seal:     "s",
	})
	qt.Assert(t, qt.IsNil(err))

	task := &retentionTask{cfg: RetentionConfig{
		Store: st, Sealer: sealer, Events: events.New(nil),
		Window: 365 * 24 * time.Hour, CheckpointDelay: 7 * 24 * time.Hour,
	}}

	sealed := func(now time.Time) bool {
		task.sweep(ctx, now)

		cp, err := st.LoadCheckpoint(ctx, "2030-01-01")
		qt.Assert(t, qt.IsNil(err))

		return cp != nil
	}

	qt.Check(t, qt.IsFalse(sealed(time.Date(2030, 2, 1, 0, 1, 0, 0, time.UTC))))
	qt.Check(t, qt.IsFalse(sealed(time.Date(2030, 2, 7, 23, 59, 0, 0, time.UTC))))
	qt.Check(t, qt.IsTrue(sealed(time.Date(2030, 2, 8, 0, 1, 0, 0, time.UTC))))
}
