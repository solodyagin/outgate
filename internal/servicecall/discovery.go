package servicecall

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	v1 "github.com/solodyagin/outgate-sdk/protocol/v1"
	"github.com/solodyagin/outgate/internal/controlstate"
	"github.com/solodyagin/outgate/internal/registry"
)

const discoveryPrefix = "/outgate/discovery/services/"

func (h *handler) serveDiscovery(w http.ResponseWriter, r *http.Request, peer Peer, grantID string) {
	target, ok := strings.CutPrefix(r.URL.Path, discoveryPrefix)
	if !ok || !validID(target, 64) || r.URL.RawPath != "" {
		rejectRead(w, r, http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		rejectRead(w, r, http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Expect") != "" {
		rejectRead(w, r, http.StatusBadRequest)
		return
	}
	identity, err := statePeer(peer)
	if err != nil || grantID == "" {
		rejectRead(w, r, http.StatusForbidden)
		return
	}
	if err := h.config.discovery.take(peer.ServiceID, time.Now()); err != nil {
		status := http.StatusForbidden
		if errors.Is(err, ErrRateLimited) {
			status = http.StatusTooManyRequests
		}
		rejectRead(w, r, status)
		return
	}
	ctx, cancel := context.WithDeadline(r.Context(), earliest(time.Now().Add(5*time.Second), peer.Certificate.NotAfter))
	defer cancel()
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	if controller.SetReadDeadline(deadline) != nil {
		rejectRead(w, r, http.StatusServiceUnavailable)
		return
	}
	defer controller.SetReadDeadline(time.Time{})
	if controller.SetWriteDeadline(deadline) != nil {
		rejectRead(w, r, http.StatusServiceUnavailable)
		return
	}
	defer controller.SetWriteDeadline(time.Time{})
	// HTTP/2 can provide a reader even when the GET has no body.
	if r.Body != nil && r.Body != http.NoBody {
		var probe [1]byte
		if n, err := io.ReadFull(r.Body, probe[:]); n != 0 || err != io.EOF {
			rejectRead(w, r, http.StatusBadRequest)
			return
		}
	}
	store := h.config.discovery.config.Store
	grantExpiry, revision, err := store.AuthorizeDiscovery(ctx, identity, grantID, target)
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, controlstate.ErrDenied) {
			status = http.StatusForbidden
		}
		rejectRead(w, r, status)
		return
	}
	mounts, routeRevision, err := h.config.Routes.Discovery(target)
	if err != nil {
		status := http.StatusServiceUnavailable
		if errors.Is(err, registry.ErrUnknownService) {
			status = http.StatusNotFound
		}
		rejectRead(w, r, status)
		return
	}
	response := v1.DiscoveryResponse{ServiceID: target, RouteRevision: v1.U64(routeRevision), Mounts: make(map[string]v1.DiscoveryMount, len(mounts))}
	pathBytes := 0
	for id, mount := range mounts {
		pathBytes += len(mount.Prefix)
		response.Mounts[id] = v1.DiscoveryMount{Path: mount.Prefix, PathMode: mount.PathMode}
	}
	if pathBytes > v1.MaxDiscoveryBytes || response.Validate() != nil {
		rejectRead(w, r, http.StatusServiceUnavailable)
		return
	}
	body, err := json.Marshal(response)
	if err != nil || len(body) > v1.MaxDiscoveryBytes {
		rejectRead(w, r, http.StatusServiceUnavailable)
		return
	}
	// Discard the prepared response if control state changed while building it.
	current, err := store.Revision(ctx)
	until := earliest(deadline, grantExpiry)
	if err != nil || current != revision || ctx.Err() != nil || !time.Now().Before(until) || controller.SetWriteDeadline(until) != nil {
		rejectRead(w, r, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if _, err := w.Write(body); err == nil {
		_ = controller.Flush()
	}
}
