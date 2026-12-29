package preprocess

import (
	"strings"
	"testing"
)

func TestSubstituteIsBounded(t *testing.T) {
	newPass := func() *credPass {
		return &credPass{out: &Credential{}, vars: map[string]string{
			"a": strings.Repeat("x", maxVarBytes),
			"f": "name",
		}}
	}

	t.Run("one argument", func(t *testing.T) {
		p := newPass()
		got := p.substitute("$a" + strings.Repeat("$a", 1000))
		if want := p.vars["a"] + strings.Repeat("$a", 1000); got != want {
			t.Fatalf("got %d bytes, want %d", len(got), len(want))
		}
		if len(p.out.Unresolved) != 0 {
			t.Fatalf("unexpected report: %+v", p.out.Unresolved)
		}
	})

	t.Run("a long argument still has short values filled in", func(t *testing.T) {
		text := strings.Repeat("y", 2*maxVarBytes)
		if got := newPass().substitute(text + "$f"); got != text+"name" {
			t.Fatalf("got %d bytes, ending %q", len(got), got[len(got)-4:])
		}
	})

	t.Run("many arguments", func(t *testing.T) {
		p := newPass()
		total := 0
		for range 1000 {
			if got := p.substitute("$a"); got != "$a" {
				total += len(got)
			}
		}
		if total != maxSubstitutedBytes {
			t.Fatalf("substituted %d bytes, want %d", total, maxSubstitutedBytes)
		}
		if len(p.out.Unresolved) != 1 {
			t.Fatalf("want one report of the limit, got %+v", p.out.Unresolved)
		}
	})
}
