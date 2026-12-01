package scope

import "testing"

func TestMatchHostsAndCIDR(t *testing.T) {
	patterns := []string{"target.example.com", "203.0.113.7", "198.51.100.0/24"}
	cases := []struct {
		host string
		want bool
	}{
		{"target.example.com", true},
		{"a.target.example.com", true},
		{"203.0.113.7", true},
		{"198.51.100.42", true},
		{"evil.example.net", false},
		{"target.example.com.evil.net", false},
		{"203.0.113.8", false},
	}
	for _, c := range cases {
		if got := Match(c.host, patterns); got != c.want {
			t.Fatalf("%s: got %v want %v", c.host, got, c.want)
		}
	}
}

func TestRegisterAndSnapshot(t *testing.T) {
	Forget(1)
	Forget(2)
	Register(1, []string{"a.example.com"})
	Register(2, []string{"b.example.com"})
	snap := Snapshot()
	if !Match("a.example.com", snap) || !Match("b.example.com", snap) {
		t.Fatalf("union missing entries: %v", snap)
	}
	Forget(1)
	snap = Snapshot()
	if Match("a.example.com", snap) {
		t.Fatal("Forget did not drop the task")
	}
	if !Match("b.example.com", snap) {
		t.Fatal("other task's scope disappeared")
	}
	Forget(2)
	if got := Snapshot(); len(got) != 0 {
		t.Fatalf("expected an empty snapshot, got %v", got)
	}
}
