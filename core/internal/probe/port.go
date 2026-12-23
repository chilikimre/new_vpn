package probe

import (
	"context"

	"new-vpn/core/internal/model"
)

// ProbePort замеряет узел через уже открытый локальный порт.
func ProbePort(ctx context.Context, n model.Node, port int, o TunnelOptions) model.ProbeResult {
	return probeThroughPort(ctx, n, port, normalizeTunnelOptions(o))
}
