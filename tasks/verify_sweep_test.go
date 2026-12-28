package tasks

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-quicktest/qt"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/go-make-bytes/access-audit/events"
	"github.com/go-make-bytes/access-audit/seal"
	"github.com/go-make-bytes/access-audit/store"
)

// verifyStore is the memory store with a verify-evidence store that can be
// absent, fail to answer the question, or fail to be swept.
type verifyStore struct {
	*store.Memory

	deployed bool
	askErr   error
	sweepErr error
	sweeps   int
}

func (s *verifyStore) VerifyAuditDeployed(context.Context) (bool, error) {
	return s.deployed, s.askErr
}

func (s *verifyStore) SweepVerifyExpired(ctx context.Context, days int) (*store.VerifySweepResult, error) {
	s.sweeps++
	if s.sweepErr != nil {
		return nil, s.sweepErr
	}

	return s.Memory.SweepVerifyExpired(ctx, days)
}

func sweeper(t *testing.T, st *verifyStore) (func(), *observer.ObservedLogs) {
	t.Helper()

	sealer, err := seal.New([]byte("test-seal-key-not-a-secret-000000000000"))
	qt.Assert(t, qt.IsNil(err))
	core, logs := observer.New(zapcore.InfoLevel)
	task := &retentionTask{cfg: RetentionConfig{
		Store: st, Sealer: sealer, Events: events.New(nil),
		Window: 365 * 24 * time.Hour, VerifyRetentionDays: 90,
		Logger: zap.New(core),
	}}

	return func() { task.sweep(context.Background(), time.Now().UTC()) }, logs
}

const absentLine = "verify-evidence store not deployed; its sweep is skipped"

func atLevel(logs *observer.ObservedLogs, level zapcore.Level) int {
	return logs.FilterLevelExact(level).Len()
}

func TestAnAbsentVerifyStoreIsSaidOnceAndNotSwept(t *testing.T) {
	st := &verifyStore{Memory: store.NewMemory()}
	sweep, logs := sweeper(t, st)

	sweep()
	sweep()
	sweep()

	qt.Check(t, qt.Equals(st.sweeps, 0))
	qt.Check(t, qt.Equals(logs.FilterMessage(absentLine).Len(), 1))
	qt.Check(t, qt.Equals(atLevel(logs, zapcore.WarnLevel), 0))
	qt.Check(t, qt.Equals(atLevel(logs, zapcore.ErrorLevel), 0))
}

func TestAPresentVerifyStoreIsSweptEachTime(t *testing.T) {
	st := &verifyStore{Memory: store.NewMemory(), deployed: true}
	sweep, logs := sweeper(t, st)

	sweep()
	sweep()
	sweep()

	qt.Check(t, qt.Equals(st.sweeps, 3))
	qt.Check(t, qt.Equals(logs.FilterMessage(absentLine).Len(), 0))
}

func TestAVerifyStoreAddedLaterIsSweptWithoutARestart(t *testing.T) {
	st := &verifyStore{Memory: store.NewMemory()}
	sweep, _ := sweeper(t, st)

	sweep()
	qt.Assert(t, qt.Equals(st.sweeps, 0))

	st.deployed = true
	sweep()

	qt.Check(t, qt.Equals(st.sweeps, 1))
}

func TestAVerifyStoreThatCannotBeAskedForIsStillSwept(t *testing.T) {
	st := &verifyStore{Memory: store.NewMemory(), askErr: errors.New("connection reset")}
	sweep, logs := sweeper(t, st)

	sweep()

	qt.Check(t, qt.Equals(st.sweeps, 1))
	qt.Check(t, qt.Equals(atLevel(logs, zapcore.WarnLevel), 1))
	qt.Check(t, qt.Equals(logs.FilterMessage(absentLine).Len(), 0))
}

func TestAFailedSweepOfAPresentVerifyStoreIsAnError(t *testing.T) {
	st := &verifyStore{Memory: store.NewMemory(), deployed: true, sweepErr: errors.New("permission denied")}
	sweep, logs := sweeper(t, st)

	sweep()
	sweep()

	qt.Check(t, qt.Equals(st.sweeps, 2))
	qt.Check(t, qt.Equals(atLevel(logs, zapcore.ErrorLevel), 2))
}
