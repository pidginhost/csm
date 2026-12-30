package admissionowner

import (
	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/checkpolicy"
)

// Registry registers every producer of the producer table against the
// check registry's admission policy and seals it. The producer handles are
// the owner's: only it mints evidence.
func Registry() (*admission.Registry, map[admission.ProducerID]*admission.Producer, error) {
	reg, err := admission.NewRegistry(checkpolicy.AdmissionPolicy)
	if err != nil {
		return nil, nil, err
	}
	producers := map[admission.ProducerID]*admission.Producer{}
	for _, p := range checkpolicy.ProducerTable() {
		handle, err := reg.Register(p.Spec)
		if err != nil {
			return nil, nil, err
		}
		producers[handle.ID()] = handle
	}
	for _, spec := range checkpolicy.DerivedEntries() {
		if _, regErr := reg.Register(spec); regErr != nil {
			return nil, nil, regErr
		}
	}
	reg.Seal()
	return reg, producers, nil
}
