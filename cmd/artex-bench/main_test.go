package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTSecClientContract(t *testing.T) {
	var gotToken string
	seen := map[string]bool{}
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi/v1/challenges", func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("BENCHMARK_TOKEN")
		seen[r.Method+" "+r.URL.Path] = true
		json.NewEncoder(w).Encode([]map[string]any{
			{"unique_code": "T1", "name": "one", "container_status": "available", "container_addr": []string{"10.0.0.5:8080"}, "flag_count": 2, "correct_flag_count": 0, "is_completed": false},
			{"unique_code": "T2", "name": "two", "container_status": "stopped", "container_addr": []string{}, "flag_count": 1, "correct_flag_count": 1, "is_completed": true},
		})
	})
	mux.HandleFunc("/openapi/v1/challenges/start", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("unique_code") != "T1" {
			t.Errorf("start missing unique_code, got %q", r.URL.RawQuery)
		}
		seen["start"] = true
		json.NewEncoder(w).Encode(map[string]any{"unique_code": "T1", "container_addr": []string{"10.0.0.5:8080"}})
	})
	mux.HandleFunc("/openapi/v1/challenges/submit", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if body["unique_code"] != "T1" || body["flag"] != "flag{abc}" {
			t.Errorf("submit body = %v", body)
		}
		seen["submit"] = true
		json.NewEncoder(w).Encode(map[string]any{"correct": true, "total_flag_count": 2, "correct_flag_count": 1})
	})
	mux.HandleFunc("/openapi/v1/challenges/close", func(w http.ResponseWriter, r *http.Request) {
		seen["close"] = true
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := newTSecClient(srv.URL, "tok-123")
	ctx := context.Background()

	items, err := c.list(ctx)
	if err != nil || len(items) != 2 {
		t.Fatalf("list: %v %v", items, err)
	}
	if gotToken != "tok-123" {
		t.Fatalf("token header = %q", gotToken)
	}
	if items[1].IsCompleted != true {
		t.Fatalf("is_completed not parsed: %+v", items[1])
	}

	addrs, err := c.start(ctx, "T1")
	if err != nil || len(addrs) != 1 || addrs[0] != "10.0.0.5:8080" {
		t.Fatalf("start: %v %v", addrs, err)
	}

	total, correct, accepted, err := c.submit(ctx, "T1", "flag{abc}")
	if err != nil || total != 2 || correct != 1 || !accepted {
		t.Fatalf("submit: %d %d %t %v", total, correct, accepted, err)
	}

	if err := c.close(ctx, "T1"); err != nil {
		t.Fatalf("close: %v", err)
	}
	addrs, status, err := c.waitAvailable(ctx, "T1", time.Second)
	if err != nil || status != "available" || len(addrs) != 1 || addrs[0] != "10.0.0.5:8080" {
		t.Fatalf("wait available: %v %q %v", addrs, status, err)
	}
	for _, k := range []string{"start", "submit", "close"} {
		if !seen[k] {
			t.Fatalf("endpoint not exercised: %s", k)
		}
	}
}

func TestWaitAvailableWaitsForReady(t *testing.T) {
	calls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/openapi/v1/challenges", func(w http.ResponseWriter, r *http.Request) {
		calls++
		status := "pending"
		addrs := []string{}
		if calls > 1 {
			status = "available"
			addrs = []string{"10.0.0.8:8080"}
		}
		json.NewEncoder(w).Encode([]map[string]any{{
			"unique_code":      "T1",
			"container_status": status,
			"container_addr":   addrs,
		}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := newTSecClient(srv.URL, "tok-123")
	addrs, status, err := c.waitAvailable(context.Background(), "T1", 3*time.Second)
	if err != nil || status != "available" || len(addrs) != 1 || addrs[0] != "10.0.0.8:8080" {
		t.Fatalf("waitAvailable: addrs=%v status=%q err=%v", addrs, status, err)
	}
	if calls < 2 {
		t.Fatalf("did not wait for pending container: calls=%d", calls)
	}
}

func TestTSecClientReportsHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"detail":"task_not_found"}`, http.StatusNotFound)
	}))
	defer srv.Close()

	if _, err := newTSecClient(srv.URL, "bad").list(context.Background()); err == nil {
		t.Fatal("expected error on 404")
	}
}

func TestFlagRegexp(t *testing.T) {
	text := "说明: 拿到 flag{3f2a-9b} 与 FLAG{UP} 以及 tsec{x}，不是 flag 因为没有大括号 flagXX"
	got := flagRe.FindAllString(text, -1)
	if len(got) != 3 {
		t.Fatalf("got %v", got)
	}
}
