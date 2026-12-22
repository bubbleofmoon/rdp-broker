//go:build ignore

// One input per process so peak RSS includes the overlap of two indexes.
package main

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bubbleofmoon/rdp-broker/mobile/policy"
)

func timedLookup(x *policy.List, key string) time.Duration {
	t := time.Now()
	for range 50000 {
		if _, err := x.Lookup(key); err != nil {
			panic(err)
		}
	}
	return time.Since(t) / 50000
}

func mustParse(input []byte) *policy.List {
	x, e := policy.Parse(input)
	if e != nil {
		panic(e)
	}
	return x
}

func main() {
	if len(os.Args) != 2 {
		panic("provide list size or local public sample file")
	}
	size, e := strconv.Atoi(os.Args[1])
	if e != nil {
		b, err := os.ReadFile(os.Args[1])
		if err != nil {
			panic("read sample")
		}
		x := mustParse(b)
		report := x.Report
		_, err = x.Plan()
		fmt.Printf("public sample: domains=%d networks=%d unsupported=%d collisions=%d duplicates=%d exceptions=%d previewOnly=%t\n", report.Domains, report.Networks, report.Unsupported, report.Conflicts, report.Duplicates, report.Exceptions, err != nil)
		return
	}
	if size < 100 || size > 50000 {
		panic("expected 100 to 50000 rules")
	}
	var b strings.Builder
	for i := 0; i < size; i++ {
		fmt.Fprintf(&b, "DOMAIN-SUFFIX,site%05d.example,PROXY\n", i)
	}
	data := []byte(b.String() + "FINAL,DIRECT")
	runtime.GC()
	start := time.Now()
	x := mustParse(data)
	key := "img.site00077.example"
	if m, e := x.Lookup(key); e != nil || m.Action != policy.VPN {
		panic("unexpected first query")
	}
	cold := time.Since(start)
	hit := timedLookup(x, key)
	miss := timedLookup(x, "img.site99999.example")
	done := make(chan struct{})
	ready := make(chan struct{})
	loaded := make(chan *policy.List)
	begin := time.Now()
	go func() { <-ready; y := mustParse(data); close(done); loaded <- y }()
	times := make([]int64, 0, 4000)
	close(ready)
	for {
		select {
		case <-done:
			goto finished
		default:
		}
		t := time.Now()
		if m, err := x.Lookup(key); err != nil || m.Action != policy.VPN {
			panic("stale lookup")
		}
		if len(times) < 200000 {
			times = append(times, time.Since(t).Nanoseconds())
		}
	}
finished:
	y := <-loaded
	rebuild := time.Since(begin)
	var memory syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &memory); err != nil {
		panic(err)
	}
	runtime.KeepAlive(x)
	runtime.KeepAlive(y)
	slices.Sort(times)
	var tail int64
	if len(times) > 0 {
		tail = times[(len(times)-1)*99/100]
	}
	fmt.Printf("%d\t%s\t%s\t%s\t%s\t%d ns\t%d KiB\t%d\n", size, cold, hit, miss, rebuild, tail, memory.Maxrss, len(times))
}
