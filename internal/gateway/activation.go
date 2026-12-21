package gateway

import "context"

// ActivateProvisioned executes an explicit installation plan after real ready
// coverage is available. Remote administration needs independent RBAC.
func (r *Runtime) ActivateProvisioned(ctx context.Context, service, path string) error {
	if err := r.Ready(ctx); err != nil {
		return err
	}
	if r.activateProvisioned == nil {
		return ErrClosed
	}
	return r.activateProvisioned(ctx, service, path)
}
