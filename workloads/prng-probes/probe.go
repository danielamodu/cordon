// Go post-fork PRNG collision probe (AC2)
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"net/http"
	"os"
	"runtime"
)

func main() {
	rng := mrand.New(mrand.NewSource(42))
	_ = rng.Uint64() // warm userspace math/rand state

	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		out := map[string]any{
			"runtime":       "go",
			"version":       runtime.Version(),
			"pid":           os.Getpid(),
			"math_rand_u64": fmt.Sprintf("%016x", rng.Uint64()),
			"crypto_rand":   hex.EncodeToString(b),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	fmt.Println("go prng-probe listening on :8084")
	_ = http.ListenAndServe("0.0.0.0:8084", nil)
}
