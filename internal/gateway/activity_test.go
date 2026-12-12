package gateway

import (
	"errors"
	"fmt"
	"testing"

	"guestgate/internal/routing"
)

func TestFailureKindSeparatesRuleBlocks(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{routing.ErrBlocked, "阻断"},
		{fmt.Errorf("dial: %w", routing.ErrBlocked), "阻断"},
		{errors.New("general SOCKS server failure"), "错误"},
	} {
		if got := failureKind(tc.err); got != tc.want {
			t.Errorf("failureKind(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}
