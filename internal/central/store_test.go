package central

import "github.com/pidginhost/csm/internal/store"

// The daemon keeps the client's state in the state database.
var _ Store = (*store.DB)(nil)
