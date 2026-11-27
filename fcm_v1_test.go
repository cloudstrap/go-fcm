package fcm

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var (
	testKeyOnce sync.Once
	testKeyPEM  string
)

// testPrivateKey returns one RSA key in the PEM form of a service account file.
func testPrivateKey(t *testing.T) string {
	testKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		testKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	})
	return testKeyPEM
}

type v1Fake struct {
	tokenServer *httptest.Server
	fcmServer   *httptest.Server

	tokenHits int32

	mu      sync.Mutex
	bodies  []string
	bearers []string

	// respond decides the FCM answer for a request body. nil means success.
	respond func(body string) (int, string)
	// delay is how long the FCM server waits before it answers.
	delay time.Duration
}

func newV1Fake(t *testing.T) *v1Fake {
	f := &v1Fake{}

	f.tokenServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&f.tokenHits, 1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"access_token":"token-%d","token_type":"Bearer","expires_in":3600}`, n)
	}))

	f.fcmServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := ioutil.ReadAll(r.Body)
		f.mu.Lock()
		f.bodies = append(f.bodies, string(body))
		f.bearers = append(f.bearers, r.Header.Get("Authorization"))
		f.mu.Unlock()

		if f.delay > 0 {
			time.Sleep(f.delay)
		}

		w.Header().Set("Content-Type", "application/json")
		if f.respond != nil {
			code, answer := f.respond(string(body))
			w.WriteHeader(code)
			fmt.Fprint(w, answer)
			return
		}
		fmt.Fprint(w, `{"name":"projects/test-project/messages/1"}`)
	}))

	oldURL := fcmV1ServerUrl
	fcmV1ServerUrl = f.fcmServer.URL + "/v1/projects/%s/messages:send"

	t.Cleanup(func() {
		fcmV1ServerUrl = oldURL
		f.tokenServer.Close()
		f.fcmServer.Close()
	})

	return f
}

// credentials returns service account credentials whose token endpoint is the
// fake one. A different name gives a different set of credentials.
func (f *v1Fake) credentials(t *testing.T, name string) GcmCredentialsV2 {
	return GcmCredentialsV2{
		Type:         "service_account",
		ProjectID:    "test-project",
		PrivateKeyID: "key-" + name,
		PrivateKey:   testPrivateKey(t),
		ClientEmail:  name + "@test-project.iam.gserviceaccount.com",
		ClientID:     "1",
		TokenURI:     f.tokenServer.URL,
	}
}

// send does what the Android sender does for one device: a new client, the
// payload, the token, Send.
func sendV1(creds GcmCredentialsV2, deviceToken string) (*FcmResponseStatus, error) {
	c := NewFcmClient("", creds)
	c.SetMsgData(map[string]interface{}{"alert": "hi"})
	c.SetPriority(Priority_HIGH)
	c.Message.To = deviceToken
	return c.Send()
}

func TestV1TokenIsFetchedOncePerCredentials(t *testing.T) {
	f := newV1Fake(t)
	creds := f.credentials(t, "once")

	for i := 0; i < 50; i++ {
		status, err := sendV1(creds, fmt.Sprintf("device-%d", i))
		if err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
		if !status.Ok || status.Success != 1 {
			t.Fatalf("send %d: status %+v", i, status)
		}
	}

	if hits := atomic.LoadInt32(&f.tokenHits); hits != 1 {
		t.Fatalf("token endpoint called %d times for 50 sends, want 1", hits)
	}
	if len(f.bodies) != 50 {
		t.Fatalf("FCM got %d requests, want 50", len(f.bodies))
	}
	for i, bearer := range f.bearers {
		if bearer != "Bearer token-1" {
			t.Fatalf("request %d sent %q, want the cached token", i, bearer)
		}
	}
}

func TestV1TokenIsFetchedOnceUnderConcurrency(t *testing.T) {
	f := newV1Fake(t)
	creds := f.credentials(t, "concurrent")

	var wg sync.WaitGroup
	var failed int32
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := sendV1(creds, fmt.Sprintf("device-%d", i)); err != nil {
				atomic.AddInt32(&failed, 1)
			}
		}(i)
	}
	wg.Wait()

	if failed != 0 {
		t.Fatalf("%d of 100 concurrent sends failed", failed)
	}
	if hits := atomic.LoadInt32(&f.tokenHits); hits != 1 {
		t.Fatalf("token endpoint called %d times for 100 concurrent sends, want 1", hits)
	}
}

func TestV1DifferentCredentialsGetTheirOwnToken(t *testing.T) {
	f := newV1Fake(t)

	if _, err := sendV1(f.credentials(t, "app-a"), "device-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := sendV1(f.credentials(t, "app-b"), "device-2"); err != nil {
		t.Fatal(err)
	}
	if _, err := sendV1(f.credentials(t, "app-a"), "device-3"); err != nil {
		t.Fatal(err)
	}

	if hits := atomic.LoadInt32(&f.tokenHits); hits != 2 {
		t.Fatalf("token endpoint called %d times for two sets of credentials, want 2", hits)
	}
	if f.bearers[0] != f.bearers[2] || f.bearers[0] == f.bearers[1] {
		t.Fatalf("tokens were mixed between credentials: %v", f.bearers)
	}
}

// The request body is what the sender has always produced for this message.
func TestV1RequestBody(t *testing.T) {
	f := newV1Fake(t)

	if _, err := sendV1(f.credentials(t, "body"), "device-1"); err != nil {
		t.Fatal(err)
	}

	want := `{"message":{"android":{"priority":"high"},"data":{"alert":"hi","data":"{\"alert\":\"hi\"}"},"token":"device-1"}}`
	if f.bodies[0] != want {
		t.Fatalf("request body\n got: %s\nwant: %s", f.bodies[0], want)
	}
}

func TestV1ErrorCodeIsReported(t *testing.T) {
	f := newV1Fake(t)
	f.respond = func(body string) (int, string) {
		return http.StatusNotFound, `{"error":{"code":404,"message":"Requested entity was not found.","status":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}}`
	}

	status, err := sendV1(f.credentials(t, "unregistered"), "device-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Results) != 1 || status.Results[0]["error"] != "UNREGISTERED" {
		t.Fatalf("results = %v, want one UNREGISTERED error", status.Results)
	}
}

func TestV1RequestTimesOut(t *testing.T) {
	f := newV1Fake(t)
	f.delay = 500 * time.Millisecond

	oldTimeout := httpClient.Timeout
	httpClient.Timeout = 100 * time.Millisecond
	defer func() { httpClient.Timeout = oldTimeout }()

	start := time.Now()
	_, err := sendV1(f.credentials(t, "timeout"), "device-1")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("a request slower than the timeout returned no error")
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("the request took %s, the timeout did not cut it", elapsed)
	}
}

func TestRequestTimeoutIsSet(t *testing.T) {
	if httpClient.Timeout != RequestTimeout || RequestTimeout <= 0 {
		t.Fatalf("http client timeout = %s, want %s", httpClient.Timeout, RequestTimeout)
	}
}
