package offlinecheck

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	statuslist "github.com/gmb-eudi/go-statuslist"
)

const listURI = "https://status-list-go.test/interop/1"
const fixtureSHA = "45b6026e7d96173bacc2c893fd2df198c9b86f08bbab6367a2cb0aada0034c32"
const publicKeyDER = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAExqsCT1n/c9OIuwH756gh0kQJrSsB0lifSlwqWsWEF29ymWgTb2LlUNPbVLaONzo6ipW8ThqKXLaZiToVjxjg5Q=="

// The fetcher never opens a socket. Only the initial invocation has fixture
// bytes. The offline invocation cannot read them via the fetcher.
type fixtureFetcher struct {
	bytes []byte
	calls int
}

func (f *fixtureFetcher) Get(_ context.Context, uri string) ([]byte, error) {
	f.calls++
	if f.bytes == nil {
		return nil, errors.New("offline")
	}
	if uri != listURI {
		return nil, fmt.Errorf("unexpected URI %s", uri)
	}
	return f.bytes, nil
}

type cachedToken struct {
	Key     string
	Bytes   []byte
	Expires time.Time
}

// A one-entry disk cache supplied by the test through the library's Cache
// interface. The standard library encodes the exact signed bytes in JSON.
type fileCache struct {
	t    *testing.T
	path string
	now  time.Time
}

func (c fileCache) Get(key string) ([]byte, bool) {
	raw, err := os.ReadFile(c.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		c.t.Fatal(err)
	}
	var token cachedToken
	if err := json.Unmarshal(raw, &token); err != nil {
		c.t.Fatal(err)
	}
	if token.Key != key || !c.now.Before(token.Expires) {
		return nil, false
	}
	return token.Bytes, true
}

func (c fileCache) Set(key string, data []byte, ttl time.Duration) {
	raw, err := json.Marshal(cachedToken{Key: key, Bytes: data, Expires: c.now.Add(ttl)})
	if err != nil {
		c.t.Fatal(err)
	}
	if err := os.WriteFile(c.path, raw, 0600); err != nil {
		c.t.Fatal(err)
	}
}

func TestOfflineStatus(t *testing.T) {
	moduleDir, err := exec.Command("go", "list", "-mod=readonly", "-m", "-f", "{{.Dir}}", "github.com/gmb-eudi/go-statuslist").Output()
	if err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(strings.TrimSpace(string(moduleDir)), "testdata", "interop", "status-list-go.asl.jwt")
	for _, mode := range []string{"none", "disk"} {
		cachePath := filepath.Join(t.TempDir(), "cache.json")
		for _, stage := range []string{"initial", "offline"} {
			cmd := exec.Command(os.Args[0], "-test.run=^TestReaderProcess$", "-test.v")
			cmd.Env = append(os.Environ(), "TWILIGHT_MODE="+mode, "TWILIGHT_STAGE="+stage, "TWILIGHT_CACHE="+cachePath)
			if stage == "initial" {
				cmd.Env = append(cmd.Env, "TWILIGHT_FIXTURE="+fixture)
			}
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s %s: %v\n%s", mode, stage, err, output)
			}
			for _, line := range strings.Split(string(output), "\n") {
				if strings.HasPrefix(line, "result ") {
					t.Log(line)
				}
			}
		}
	}
}

func TestReaderProcess(t *testing.T) {
	stage := os.Getenv("TWILIGHT_STAGE")
	if stage == "" {
		t.Skip("child process only")
	}
	mode := os.Getenv("TWILIGHT_MODE")
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	fetcher := new(fixtureFetcher)
	indices := []int{3}
	if stage == "initial" {
		raw, err := os.ReadFile(os.Getenv("TWILIGHT_FIXTURE"))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != fixtureSHA {
			t.Fatalf("unexpected fixture: %v", err)
		}
		fetcher.bytes = raw
	} else {
		now = now.Add(time.Second)
		indices = []int{3, 0}
	}
	der, err := base64.StdEncoding.DecodeString(publicKeyDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	var cache statuslist.Cache
	if mode == "disk" {
		cache = fileCache{t, os.Getenv("TWILIGHT_CACHE"), now}
	}
	checker := statuslist.NewChecker(fetcher, cache, statuslist.WithClock(func() time.Time { return now }))
	for _, idx := range indices {
		calls := fetcher.calls
		status, provenance, err := checker.Check(context.Background(), statuslist.CheckInput{
			Ref:                statuslist.StatusRef{Kind: statuslist.RefTokenStatusList, URI: listURI, Index: idx},
			IssuerKeyResolver:  func(context.Context, string, []byte) (crypto.PublicKey, error) { return key, nil },
			CredentialValidity: 90 * 24 * time.Hour,
		})
		wanted := statuslist.StatusRevoked
		if idx == 0 {
			wanted = statuslist.StatusValid
		}
		wantOutcome := statuslist.OutcomeChecked
		if stage == "offline" {
			if mode == "none" {
				wanted = statuslist.StatusUnknown
				wantOutcome = statuslist.OutcomeUnavailable
			} else {
				wantOutcome = statuslist.OutcomeCached
			}
		}
		wantCache := wantOutcome == statuslist.OutcomeCached
		fetches := fetcher.calls - calls
		if status != wanted || provenance.Outcome != wantOutcome || provenance.FromCache != wantCache || (err != nil) != (wanted == statuslist.StatusUnknown) || (fetches == 0) != wantCache {
			t.Fatalf("unexpected result: status=%v provenance=%+v fetches=%d err=%v", status, provenance, fetches, err)
		}
		fmt.Printf("result mode=%s stage=%s index=%d status=%s outcome=%s cached=%t fetches=%d error=%t\n", mode, stage, idx, status, provenance.Outcome, provenance.FromCache, fetches, err != nil)
	}
}
