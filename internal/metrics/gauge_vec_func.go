package metrics

// GaugeVecFunc builds one consistent snapshot of related gauge values per scrape.
type GaugeVecFunc func() *GaugeVec

func (f GaugeVecFunc) writeTo(w *bufferedWriter) { f().writeTo(w) }
