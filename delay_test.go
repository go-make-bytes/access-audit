package accessaudit

import (
	"testing"
	"time"

	"github.com/go-quicktest/qt"
)

func TestCheckpointDelayDefaultsToSevenDays(t *testing.T) {
	qt.Check(t, qt.Equals(TestApp(t).Config().CheckpointDelay, 7*24*time.Hour))
}
