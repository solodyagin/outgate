package deployment

import (
	"encoding/json"

	"github.com/solodyagin/outgate/internal/config"
	"github.com/solodyagin/outgate/internal/gateway"
	"github.com/solodyagin/outgate/internal/resourcebudget"
)

// BindStreamResources binds configured open SSE/WS and verified user-session
// ceilings to the signed listener's SSE boundary. It does not enable WebSocket
// transport or renewable authorization; share the resulting pool with future
// stream participants rather than creating independent global ceilings.
func BindStreamResources(doc *config.Document, base gateway.Config) (gateway.Config, error) {
	if doc == nil || doc.Mode() != "production" || base.Service.Streams != nil {
		return gateway.Config{}, ErrProfile
	}
	values := doc.Values()
	if len(values) == 0 {
		return gateway.Config{}, ErrProfile
	}
	var in struct {
		Security struct {
			Resources struct {
				Total      int `json:"streams"`
				PerSession int `json:"streams_per_session"`
			} `json:"resource_limits"`
		}
	}
	in.Security.Resources.Total = 1000
	in.Security.Resources.PerSession = 10
	data, err := json.Marshal(values)
	if err != nil {
		return gateway.Config{}, ErrProfile
	}
	defer clear(data)
	if json.Unmarshal(data, &in) != nil {
		return gateway.Config{}, ErrProfile
	}
	pool, err := resourcebudget.NewStreams(resourcebudget.StreamLimits{Total: in.Security.Resources.Total, PerSession: in.Security.Resources.PerSession})
	if err != nil {
		return gateway.Config{}, ErrProfile
	}
	base.Service.Streams = pool
	return base, nil
}
