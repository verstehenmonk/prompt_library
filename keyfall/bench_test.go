package keyfall

import (
	"bytes"
	"fmt"
	"io"
	"testing"
	"time"
)

// The benchmarks give the figures quoted in docs/VERIFICATION.md. Run them
// with: go test -run '^$' -bench . -benchtime 2s

func BenchmarkGenerate(b *testing.B) {
	for _, s := range allSuites {
		for _, depth := range []int{8, 12} {
			b.Run(fmt.Sprintf("%s/depth=%d", alias(s), depth), func(b *testing.B) {
				p := Params{Suite: s, Depth: depth, EpochDuration: time.Hour, Start: time.Unix(testStart, 0)}
				for b.Loop() {
					if _, _, err := Generate(p); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(b.Elapsed().Microseconds())/float64(b.N)/float64(uint64(1)<<depth), "µs/epoch")
			})
		}
	}
}

func BenchmarkParseCard(b *testing.B) {
	for _, s := range allSuites {
		b.Run(alias(s), func(b *testing.B) {
			_, bundle := fixture(b, s, 12, "bench")
			raw := mustCard(b, bundle, 1234).Bytes()
			for b.Loop() {
				if _, err := ParseCard(raw); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSeal(b *testing.B) {
	benchSeal(b, false)
}

func BenchmarkSealSigned(b *testing.B) {
	benchSeal(b, true)
}

func benchSeal(b *testing.B, signed bool) {
	for _, s := range allSuites {
		for _, size := range []int{1 << 10, 1 << 20, 16 << 20} {
			b.Run(fmt.Sprintf("%s/%s", alias(s), sizeName(size)), func(b *testing.B) {
				st, bundle := fixture(b, s, 12, "bench")
				card := mustCard(b, bundle, 1234)
				var opts *SealOptions
				if signed {
					opts = &SealOptions{Signer: st}
				}
				pt := pattern(size)
				b.SetBytes(int64(size))
				for b.Loop() {
					if err := Seal(io.Discard, bytes.NewReader(pt), card, opts); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func BenchmarkOpen(b *testing.B) {
	benchOpen(b, false)
}

func BenchmarkOpenSigned(b *testing.B) {
	benchOpen(b, true)
}

func benchOpen(b *testing.B, signed bool) {
	for _, s := range allSuites {
		for _, size := range []int{1 << 10, 1 << 20, 16 << 20} {
			b.Run(fmt.Sprintf("%s/%s", alias(s), sizeName(size)), func(b *testing.B) {
				st, bundle := fixture(b, s, 12, "bench")
				var signer *State
				if signed {
					signer = st
				}
				env := mustSeal(b, mustCard(b, bundle, 1234), signer, pattern(size))
				b.SetBytes(int64(size))
				for b.Loop() {
					if _, err := st.Open(io.Discard, bytes.NewReader(env), nil); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// BenchmarkShredBefore measures one daily advance: parse the state, shred one
// more epoch, and serialize it again.
func BenchmarkShredBefore(b *testing.B) {
	for _, s := range allSuites {
		b.Run(alias(s), func(b *testing.B) {
			st, _ := fixture(b, s, 12, "bench")
			if _, err := st.ShredBefore(1000); err != nil {
				b.Fatal(err)
			}
			raw := st.Marshal()
			for b.Loop() {
				cur, err := ParseState(raw)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := cur.ShredBefore(1001); err != nil {
					b.Fatal(err)
				}
				cur.Marshal()
			}
		})
	}
}

func alias(s Suite) string {
	if s == SuiteCNSA2 {
		return "cnsa2"
	}
	return "hybrid"
}

func sizeName(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%dMiB", n>>20)
	default:
		return fmt.Sprintf("%dKiB", n>>10)
	}
}
