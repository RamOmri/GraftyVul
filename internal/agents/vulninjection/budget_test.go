package vulninjection

import "testing"

func TestClampBudgetLowersACeilingToWhatIsLeft(t *testing.T) {
	for name, tc := range map[string]struct {
		ceiling   float64
		remaining float64
		want      float64
	}{
		"remaining below the ceiling wins":    {ceiling: 10, remaining: 1.5, want: 1.5},
		"remaining above the ceiling is kept": {ceiling: 2, remaining: 50, want: 2},
		"remaining equal to the ceiling":      {ceiling: 5, remaining: 5, want: 5},
		"unset remaining leaves the ceiling":  {ceiling: 10, remaining: 0, want: 10},
		"a spent budget leaves the ceiling":   {ceiling: 10, remaining: -1, want: 10},
		"a nearly spent budget caps hard":     {ceiling: 10, remaining: 0.01, want: 0.01},
	} {
		if got := clampBudget(tc.ceiling, tc.remaining); got != tc.want {
			t.Errorf("%s: clampBudget(%v, %v) = %v, want %v",
				name, tc.ceiling, tc.remaining, got, tc.want)
		}
	}
}
