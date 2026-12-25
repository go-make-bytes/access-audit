package seal

import (
	"testing"

	"github.com/go-quicktest/qt"
)

func TestLateMarkIsKeyedAndNamesItsPeriod(t *testing.T) {
	s, err := New(testKey)
	qt.Assert(t, qt.IsNil(err))
	other, err := New([]byte("a-different-key-aaaaaaaaaaaaaaaaaa"))
	qt.Assert(t, qt.IsNil(err))

	e := sampleEnvelope()
	row, err := s.Seal(e)
	qt.Assert(t, qt.IsNil(err))

	late := s.Late(row, "2030-01-01")

	qt.Check(t, qt.IsTrue(s.ArrivedLate(late, "2030-01-01")))
	qt.Check(t, qt.IsTrue(s.Verify(e, late)))
	qt.Check(t, qt.IsFalse(s.ArrivedLate(late, "2030-02-01")))
	qt.Check(t, qt.IsFalse(other.ArrivedLate(late, "2030-01-01")))
	qt.Check(t, qt.IsFalse(s.ArrivedLate(row, "2030-01-01")))
	qt.Check(t, qt.IsFalse(s.ArrivedLate("late:"+row+":0000", "2030-01-01")))
}
