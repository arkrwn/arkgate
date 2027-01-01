// Command bench holds the local pieces of the bounded benchmark: a constant
// upstream, an open loop load generator and an idle connection holder.
// Everything talks to loopback addresses only.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

// upstream answers every request with the same small body and counts the
// request IDs it has seen, so that a run can prove what was not forwarded.
func upstream(args []string) {
	flags := flag.NewFlagSet("upstream", flag.ExitOnError)
	addr := flags.String("addr", "127.0.0.1:0", "listen address")
	flags.Parse(args)
	var mu sync.Mutex
	seen := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("/__seen", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		json.NewEncoder(w).Encode(seen)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if kind := r.Header.Get("X-Bench-Kind"); kind != "" {
			mu.Lock()
			seen[kind]++
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	})
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		fail(err)
	}
	fmt.Println(listener.Addr().String())
	fail(http.Serve(listener, mux))
}

type shape struct {
	kind   string
	weight int
	method string
	path   string
	body   []byte
	// The target size of a JSON body, for building one with new values.
	size int
	// A request that the rule set under test is expected to block.
	attack bool
}

// payload builds a JSON body of about size bytes. Field names are always
// the same. The values depend on seed, so a new seed gives values that the
// target has not seen.
func payload(size int, seed int) []byte {
	var b bytes.Buffer
	b.WriteString(`{"items":[`)
	for i := 0; b.Len() < size-40; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		n := seed + i
		fmt.Fprintf(&b, `{"id":%d,"name":"item number %d","note":"plain text value"}`, n, n)
	}
	b.WriteString(`]}`)
	return b.Bytes()
}

// The mix is an assumption until production proportions are known.
func shapes(attacks bool) []shape {
	list := []shape{
		{kind: "get", weight: 70, method: "GET", path: "/api/items?page=2&sort=name"},
		{kind: "post-1k", weight: 20, method: "POST", path: "/api/items", body: payload(1<<10, 0), size: 1 << 10},
		{kind: "post-16k", weight: 8, method: "POST", path: "/api/items", body: payload(16<<10, 0), size: 16 << 10},
		{kind: "post-60k", weight: 2, method: "POST", path: "/api/items", body: payload(60<<10, 0), size: 60 << 10},
	}
	if attacks {
		// Taken from the public CRS regression fixtures.
		list = append(list,
			shape{kind: "attack-xss", weight: 3, method: "GET", path: "/api/items?q=%3Cscript%3Ealert(1)%3C/script%3E", attack: true},
			shape{kind: "attack-sqli", weight: 2, method: "GET", path: "/api/items?id=1%27%20OR%20%271%27=%271", attack: true},
		)
	}
	return list
}

// only keeps the shapes of the kinds in a comma separated list. An empty
// list keeps all of them. A name that is no kind of the mix is an error, so
// that a typing mistake does not measure another load.
func only(list []shape, kinds string) ([]shape, error) {
	if kinds == "" {
		return list, nil
	}
	var kept []shape
	for _, kind := range strings.Split(kinds, ",") {
		found := false
		for _, s := range list {
			if s.kind == kind {
				kept = append(kept, s)
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("no kind %q in the mix", kind)
		}
	}
	return kept, nil
}

type sample struct {
	kind    string
	latency time.Duration
	// When the request had been written to a connection, counted from the
	// scheduled time. Zero when it never was: it waited in this process.
	sent      time.Duration
	status    int
	second    int
	reused    bool
	firstByte time.Duration
	proto     string
}

func percentile(sorted []time.Duration, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	at := int(float64(len(sorted)-1) * p)
	return float64(sorted[at].Microseconds()) / 1000
}

func newTransport(conns int, scheme string, http2 bool, insecure bool) (*http.Transport, error) {
	transport := &http.Transport{MaxIdleConnsPerHost: 4096, MaxConnsPerHost: conns, DisableCompression: true}
	switch scheme {
	case "http":
		if http2 {
			return nil, fmt.Errorf("HTTP/2 requires https")
		}
	case "https":
		// Verification is disabled only for the synthetic certificate created by bench.py.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: insecure, NextProtos: []string{"http/1.1"}}
		if http2 {
			transport.ForceAttemptHTTP2 = true
			transport.TLSClientConfig.NextProtos = []string{"h2", "http/1.1"}
		} else {
			transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
	default:
		return nil, fmt.Errorf("unsupported URL scheme %q", scheme)
	}
	return transport, nil
}

// load sends requests at a constant arrival rate, whatever the target does.
// Latency is measured from the scheduled send time.
func load(args []string) {
	flags := flag.NewFlagSet("load", flag.ExitOnError)
	targets := flags.String("targets", "", "comma separated host:port list, used in turn")
	rate := flags.Int("rate", 100, "requests per second")
	seconds := flags.Int("seconds", 10, "duration")
	attacks := flags.Bool("attacks", false, "include requests that a rule set should block")
	novel := flags.Bool("novel", false, "give every request values that were not sent before")
	first := flags.Int("first", 0, "requests sent by earlier runs, so that --novel does not repeat their values")
	wanted := flags.String("kinds", "", "comma separated kinds of the mix to send, all when empty")
	timeout := flags.Duration("timeout", 2*time.Second, "per request timeout")
	limit := flags.Int64("max-in-flight", 1000, "requests in flight above which new ones are not sent")
	conns := flags.Int("connections", 0, "connections per target at most, 0 for no limit")
	queue := flags.Bool("queue", true, "let requests wait for a free connection; false counts them as not sent")
	scheme := flags.String("scheme", "http", "URL scheme, http or https")
	http2 := flags.Bool("http2", false, "negotiate HTTP/2 over TLS")
	insecure := flags.Bool("insecure", false, "skip verification of the synthetic benchmark certificate")
	flags.Parse(args)
	hosts := strings.Split(*targets, ",")
	mix, err := only(shapes(*attacks), *wanted)
	if err != nil {
		fail(err)
	}
	var wheel []int
	for i, s := range mix {
		for n := 0; n < s.weight; n++ {
			wheel = append(wheel, i)
		}
	}
	transport, err := newTransport(*conns, *scheme, *http2, *insecure)
	if err != nil {
		fail(err)
	}
	client := &http.Client{Transport: transport, Timeout: *timeout}
	total := *rate * *seconds
	samples := make([]sample, total)
	var inFlight, peak, shed int64
	// Why requests got no answer, so that a failure of this process or of
	// the network stack is not read as a failure of the target.
	var failures sync.Map
	var wg sync.WaitGroup
	start := time.Now()
	interval := time.Second / time.Duration(*rate)
	for i := 0; i < total; i++ {
		due := start.Add(time.Duration(i) * interval)
		if wait := time.Until(due); wait > 0 {
			time.Sleep(wait)
		}
		s := mix[wheel[(i*7919)%len(wheel)]]
		// A target that has stopped answering must not make this process grow
		// without bound. A request that is not sent counts as not answered.
		// Without a queue the same holds when every connection is in use:
		// waiting here would age the request before the target can see it.
		full := !*queue && *conns > 0 && atomic.LoadInt64(&inFlight) >= int64(*conns*len(hosts))
		if full || atomic.LoadInt64(&inFlight) >= *limit {
			samples[i] = sample{s.kind, 0, 0, 0, int(time.Since(start).Seconds()), false, 0, ""}
			atomic.AddInt64(&shed, 1)
			continue
		}
		wg.Add(1)
		now := atomic.AddInt64(&inFlight, 1)
		go func(i int, s shape) {
			defer wg.Done()
			for {
				old := atomic.LoadInt64(&peak)
				if now <= old || atomic.CompareAndSwapInt64(&peak, old, now) {
					break
				}
			}
			defer atomic.AddInt64(&inFlight, -1)
			url := *scheme + "://" + hosts[i%len(hosts)] + s.path
			body := s.body
			if *novel && !s.attack {
				// A million apart, so the values of two requests never overlap.
				seed := (*first + i + 1) * 1000000
				if s.size > 0 {
					body = payload(s.size, seed)
				} else {
					url += fmt.Sprintf("&ref=r%d", seed)
				}
			}
			req, err := http.NewRequest(s.method, url, bytes.NewReader(body))
			if err != nil {
				fail(err)
			}
			req.Header.Set("X-Bench-Kind", s.kind)
			req.Header.Set("User-Agent", "arkgate-bench")
			req.Header.Set("Accept", "application/json")
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			// Written by a goroutine of the transport, which can outlive the call.
			var sent, firstByte atomic.Int64
			var reused atomic.Bool
			trace := &httptrace.ClientTrace{
				GotConn:              func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
				GotFirstResponseByte: func() { firstByte.Store(int64(time.Since(due))) },
				WroteRequest: func(info httptrace.WroteRequestInfo) {
					if info.Err == nil {
						sent.Store(int64(time.Since(due)))
					}
				}}
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
			status := 0
			proto := ""
			if resp, err := client.Do(req); err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				status = resp.StatusCode
				proto = resp.Proto
			} else {
				count, _ := failures.LoadOrStore(reason(err), new(int64))
				atomic.AddInt64(count.(*int64), 1)
			}
			samples[i] = sample{s.kind, time.Since(due), time.Duration(sent.Load()), status, int(time.Since(start).Seconds()), reused.Load(), time.Duration(firstByte.Load()), proto}
		}(i, s)
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()

	failed := map[string]int64{}
	failures.Range(func(key, value any) bool {
		failed[key.(string)] = atomic.LoadInt64(value.(*int64))
		return true
	})
	statuses := map[string]int{}
	kinds := map[string]map[string]int{}
	var ok []time.Duration
	perSecond := map[int][]time.Duration{}
	for _, s := range samples {
		statuses[fmt.Sprint(s.status)]++
		if kinds[s.kind] == nil {
			kinds[s.kind] = map[string]int{}
		}
		kinds[s.kind][fmt.Sprint(s.status)]++
		if s.status != 0 {
			ok = append(ok, s.latency)
			perSecond[s.second] = append(perSecond[s.second], s.latency)
		}
	}
	sort.Slice(ok, func(a, b int) bool { return ok[a] < ok[b] })
	// How long each kind of answer took, so that a fast refusal shows as one.
	byStatus := map[int][]time.Duration{}
	beforeWrite := map[int][]time.Duration{}
	afterWrite := map[int][]time.Duration{}
	for _, s := range samples {
		if s.status != 0 {
			byStatus[s.status] = append(byStatus[s.status], s.latency)
			if s.sent > 0 && s.sent <= s.latency {
				beforeWrite[s.status] = append(beforeWrite[s.status], s.sent)
				afterWrite[s.status] = append(afterWrite[s.status], s.latency-s.sent)
			}
		}
	}
	var reuse []time.Duration
	for _, x := range samples {
		if x.status == 503 && x.reused && x.sent > 0 && x.firstByte > x.sent {
			reuse = append(reuse, x.firstByte-x.sent)
		}
	}
	sort.Slice(reuse, func(i, j int) bool { return reuse[i] < reuse[j] })
	answers := map[string]map[string]any{}
	for status, list := range byStatus {
		for _, values := range [][]time.Duration{list, beforeWrite[status], afterWrite[status]} {
			sort.Slice(values, func(a, b int) bool { return values[a] < values[b] })
		}
		answers[fmt.Sprint(status)] = map[string]any{
			"count": len(list), "p50_ms": percentile(list, 0.50), "p99_ms": percentile(list, 0.99),
			"timed": len(beforeWrite[status]), "wait_p99_ms": percentile(beforeWrite[status], 0.99),
			"after_write_p99_ms": percentile(afterWrite[status], 0.99),
		}
	}
	// The wait for a connection happens in this process. Without it the
	// numbers say how long the target took once it had the request.
	var waits, served []time.Duration
	unsent, unanswered := 0, 0
	for _, s := range samples {
		switch {
		case s.sent == 0 && s.status == 0:
			unsent++
		case s.status == 0:
			unanswered++
		default:
			waits = append(waits, s.sent)
			served = append(served, s.latency-s.sent)
		}
	}
	for _, list := range [][]time.Duration{waits, served} {
		sort.Slice(list, func(a, b int) bool { return list[a] < list[b] })
	}
	var series []map[string]any
	for second := 0; second <= int(elapsed); second++ {
		list := perSecond[second]
		sort.Slice(list, func(a, b int) bool { return list[a] < list[b] })
		series = append(series, map[string]any{"second": second, "done": len(list), "p99_ms": percentile(list, 0.99)})
	}
	// How long each kind of request took, so that the cost of a large body
	// does not hide in the percentiles of the whole mix.
	kindLatency := map[string][]time.Duration{}
	kindSent := map[string]int{}
	for _, s := range samples {
		kindSent[s.kind]++
		if s.status != 0 {
			kindLatency[s.kind] = append(kindLatency[s.kind], s.latency)
		}
	}
	byKind := map[string]map[string]any{}
	for kind, sent := range kindSent {
		list := kindLatency[kind]
		sort.Slice(list, func(a, b int) bool { return list[a] < list[b] })
		byKind[kind] = map[string]any{
			"sent": sent, "answered": len(list), "p50_ms": percentile(list, 0.50), "p99_ms": percentile(list, 0.99),
		}
	}
	protocols := map[string]int{}
	for _, sample := range samples {
		if sample.status != 0 {
			protocols[sample.proto]++
		}
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{
		"protocols":        protocols,
		"by_kind":          byKind,
		"reused_503_count": len(reuse), "reused_503_after_write_to_first_byte_p99_ms": percentile(reuse, .99),
		"rate": *rate, "seconds": *seconds, "sent": total, "elapsed_s": elapsed,
		"answered": len(ok), "no_answer": total - len(ok),
		"achieved_rps": float64(len(ok)) / elapsed, "peak_in_flight": peak, "not_sent": shed,
		"p50_ms": percentile(ok, 0.50), "p95_ms": percentile(ok, 0.95), "p99_ms": percentile(ok, 0.99),
		"never_written": unsent, "written_no_answer": unanswered,
		"wait_p50_ms": percentile(waits, 0.50), "wait_p99_ms": percentile(waits, 0.99),
		"after_write_p50_ms": percentile(served, 0.50), "after_write_p99_ms": percentile(served, 0.99),
		"max_ms": percentile(ok, 1), "failures": failed, "statuses": statuses, "answers": answers, "kinds": kinds, "series": series,
	})
}

// idle opens connections, sends nothing and holds them until it is stopped.
func idle(args []string) {
	flags := flag.NewFlagSet("idle", flag.ExitOnError)
	target := flags.String("target", "", "host:port")
	count := flags.Int("count", 100, "connections to open")
	hold := flags.Duration("hold", 10*time.Second, "how long to hold them")
	flags.Parse(args)
	var conns []net.Conn
	for i := 0; i < *count; i++ {
		conn, err := net.DialTimeout("tcp", *target, 2*time.Second)
		if err != nil {
			break
		}
		conns = append(conns, conn)
	}
	fmt.Println(len(conns))
	time.Sleep(*hold)
	for _, conn := range conns {
		conn.Close()
	}
}

func main() {
	if len(os.Args) < 2 {
		fail(fmt.Errorf("usage: bench upstream|load|idle [flags]"))
	}
	switch os.Args[1] {
	case "upstream":
		upstream(os.Args[2:])
	case "load":
		load(os.Args[2:])
	case "idle":
		idle(os.Args[2:])
	default:
		fail(fmt.Errorf("unknown command %q", os.Args[1]))
	}
}

// reason names why a request got no answer.
func reason(err error) string {
	text := err.Error()
	for _, known := range []string{
		"can't assign requested address", "cannot assign requested address",
		"connection refused", "connection reset", "broken pipe", "too many open files",
		"Client.Timeout exceeded while awaiting headers", "Client.Timeout", "EOF",
	} {
		if strings.Contains(text, known) {
			return known
		}
	}
	return "other"
}
