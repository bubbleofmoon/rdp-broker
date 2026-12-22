package policy_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/bubbleofmoon/rdp-broker/mobile/policy"
)

func BenchmarkIndex(b *testing.B) {
	for _, size := range []int{100, 5000, 50000} {
		var data strings.Builder
		for i := 0; i < size; i++ {
			fmt.Fprintf(&data, "DOMAIN-SUFFIX,site%05d.example,PROXY\n", i)
		}
		raw := []byte(data.String() + "FINAL,DIRECT")
		x, err := policy.Parse(raw)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(fmt.Sprintf("%d/rebuild-and-first", size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				y, e := policy.Parse(raw)
				if e != nil {
					b.Fatal(e)
				}
				if m, e := y.Lookup("img.site00077.example"); e != nil || m.Line != 78 {
					b.Fatal("first lookup")
				}
			}
		})
		for _, tc := range []struct {
			name, key string
			via       policy.Action
		}{{"hit", "img.site00077.example", policy.VPN}, {"miss", "img.site99999.example", policy.Direct}} {
			b.Run(fmt.Sprintf("%d/%s", size, tc.name), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if out, e := x.Lookup(tc.key); e != nil || out.Action != tc.via {
						b.Fatal("incorrect result")
					}
				}
			})
		}
	}
}
