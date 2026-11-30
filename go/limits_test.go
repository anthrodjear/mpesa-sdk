package mpesa

// Tests for LimitFromConfig: the safe bridge from a plain int64 config value
// to the three-state ServiceLimits grammar (nil = inherit, 0/negative =
// unlimited, positive = the ceiling).

import "testing"

// LimitFromConfig maps a caller's plain int64 onto the three-state grammar:
// a value the caller never set (<= 0, i.e. the Go zero value of an int field)
// must INHERIT the Safaricom baseline, and only a deliberate positive value
// overrides it.
func TestLimitFromConfig(t *testing.T) {
	cases := []struct {
		name    string
		in      int64
		wantNil bool
		wantVal int64
	}{
		{"zero inherits the baseline", 0, true, 0},
		{"negative inherits the baseline", -1, true, 0},
		{"a large negative inherits the baseline", -250_000, true, 0},
		{"the minimum int64 inherits the baseline", -1 << 63, true, 0},
		{"positive is the ceiling", 700_000, false, 700_000},
		{"one KES is still a ceiling", 1, false, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := LimitFromConfig(tc.in)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("LimitFromConfig(%d) = %d, want nil (inherit the baseline)", tc.in, *got)
				}
				return
			}
			if got == nil {
				t.Fatalf("LimitFromConfig(%d) = nil, want a %d ceiling", tc.in, tc.wantVal)
			}
			if *got != tc.wantVal {
				t.Fatalf("LimitFromConfig(%d) = %d, want %d", tc.in, *got, tc.wantVal)
			}
		})
	}
}

// The returned pointer must own its own storage: a caller who keeps mutating
// the variable they passed in (or reuses it for the next field) must not move
// a ceiling the SDK already resolved. Limit(v) takes v by value, so this is
// the alias-free-by-construction property — pinned here so a future "return
// &v of the parameter" refactor cannot silently break it.
func TestLimitFromConfigDoesNotAliasCallerMemory(t *testing.T) {
	v := int64(700_000)
	got := LimitFromConfig(v)
	if got == nil || *got != 700_000 {
		t.Fatalf("LimitFromConfig(700000) = %v, want a 700000 ceiling", got)
	}
	// Mutate the caller's variable AFTER the call. Reading v again keeps
	// the mutation meaningful to linters; the point is that got's pointee
	// must not follow a later write to the caller's own copy.
	v = 1
	_ = v
	if *got != 700_000 {
		t.Fatalf("LimitFromConfig aliased the caller's variable: pointee moved to %d", *got)
	}
	// Two calls must not share storage either.
	a := LimitFromConfig(700_000)
	b := LimitFromConfig(700_000)
	if a == b {
		t.Fatal("two LimitFromConfig calls returned the same pointer")
	}
	*a = 1
	if *b != 700_000 {
		t.Fatalf("writing through one result moved the other: %d", *b)
	}
}

// The helper must not disturb the existing grammar around it: Limit(0) is
// still an EXPLICIT unlimited (non-nil pointer to 0), while
// LimitFromConfig(0) is the INHERIT nil. Conflating the two would disarm
// every ceiling a caller did not mention.
func TestLimitFromConfigPreservesThreeStateGrammar(t *testing.T) {
	zero := Limit(0)
	if zero == nil || *zero != 0 {
		t.Fatalf("Limit(0) = %v, want an explicit unlimited (non-nil, 0)", zero)
	}
	if inherit := LimitFromConfig(0); inherit != nil {
		t.Fatalf("LimitFromConfig(0) = %d, want nil (inherit)", *inherit)
	}
}

// End-to-end through the merge: a config value of 0 (or negative) leaves the
// field inheriting the baseline, and a positive value overrides it — the
// overlay's nil-means-inherit rule is exactly what LimitFromConfig feeds.
func TestLimitFromConfigThroughMerge(t *testing.T) {
	base := DefaultTransactionLimits().STK

	inherit := overlay(base, ServiceLimits{MaxPerTransaction: LimitFromConfig(0)})
	if inherit.MaxPerTransaction == nil || *inherit.MaxPerTransaction != 250_000 {
		t.Fatalf("LimitFromConfig(0) overrode instead of inheriting: %s",
			ceilingOf(inherit, inherit.MaxPerTransaction))
	}
	inheritNeg := overlay(base, ServiceLimits{MaxPerTransaction: LimitFromConfig(-5)})
	if inheritNeg.MaxPerTransaction == nil || *inheritNeg.MaxPerTransaction != 250_000 {
		t.Fatalf("LimitFromConfig(-5) overrode instead of inheriting: %s",
			ceilingOf(inheritNeg, inheritNeg.MaxPerTransaction))
	}
	raised := overlay(base, ServiceLimits{MaxPerTransaction: LimitFromConfig(700_000)})
	if raised.MaxPerTransaction == nil || *raised.MaxPerTransaction != 700_000 {
		t.Fatalf("LimitFromConfig(700000) did not override: %s",
			ceilingOf(raised, raised.MaxPerTransaction))
	}
	// The override must stay scoped to the field it was given: the sibling
	// ceiling still inherits the baseline.
	if raised.MaxPerDay == nil || *raised.MaxPerDay != 500_000 {
		t.Fatalf("an unrelated MaxPerDay was disturbed: %s",
			ceilingOf(raised, raised.MaxPerDay))
	}
}
