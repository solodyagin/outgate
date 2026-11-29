package deployment

import (
	"encoding/json"

	"github.com/solodyagin/outgate/internal/config"
	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/resourcebudget"
)

// BindRequestResources maps the required target concurrency ceiling and the
// transport plan's explicit MaxRequests reservation into one signed-call pool.
// Apply after QUICTransportPlan.Bind. It does not reinterpret streams (SSE/WS)
// or streams_per_session (verified user sid) as ordinary HTTP request limits.
func BindRequestResources(doc *config.Document, base gateway.Config) (gateway.Config, error) {
	if doc == nil || doc.Mode() != "production" || base.Service.Requests != nil {
		return gateway.Config{}, ErrProfile
	}
	values := doc.Values()
	if len(values) == 0 {
		return gateway.Config{}, ErrProfile
	}
	var in struct {
		Security struct {
			Resources struct {
				PerTarget int `json:"concurrency_per_target"`
			} `json:"resource_limits"`
		}
	}
	data, err := json.Marshal(values)
	if err != nil {
		return gateway.Config{}, ErrProfile
	}
	defer clear(data)
	if json.Unmarshal(data, &in) != nil {
		return gateway.Config{}, ErrProfile
	}
	pool, err := resourcebudget.NewRequests(resourcebudget.RequestLimits{Total: base.MaxRequests, PerTarget: in.Security.Resources.PerTarget})
	if err != nil {
		return gateway.Config{}, ErrProfile
	}
	base.Service.Requests = pool
	return base, nil
}
