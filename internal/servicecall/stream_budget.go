package servicecall

import (
	"errors"
	"net/http"
	"strings"
)

var errStreamFull = errors.New("outgate: SSE capacity exhausted")

// Count SSE even with malformed parameters or duplicate Content-Type fields;
// an ambiguous response must not bypass admission. Accept is only a client hint.
func isEventStream(headers http.Header) bool {
	for _, value := range headers.Values("Content-Type") {
		media, _, _ := strings.Cut(value, ";")
		if strings.EqualFold(strings.TrimSpace(media), "text/event-stream") {
			return true
		}
	}
	return false
}
