package webmfa_test

import (
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/webmfa"
)

var _ webmfa.Store = (*store.DB)(nil)
