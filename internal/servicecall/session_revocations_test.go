package servicecall

import (
	"net/http"
	"testing"
)

func TestSessionRevocationNamespaceIsReservedBeforeAdapter(t *testing.T) {
	f := testFixture(t)
	server, err := NewServer(f.config)
	must(t, err)
	address, client := runServer(t, server, f.clientTLS)
	for _, path := range []string{"/outgate/session-revocations", "/outgate/session-revocations/other", "/outgate/%73ession-revocations"} {
		response := send(t, client, signedRequest(t, address, path, callerID, 0, f.call), http.StatusNotFound)
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("reserved namespace failure is cacheable")
		}
	}
	if f.replay.count() != 0 || f.calls.Load() != 0 {
		t.Fatal("reserved ingestion namespace reached business admission/dispatch")
	}
}
