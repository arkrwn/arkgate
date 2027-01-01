// Command proxy is a reverse proxy with Coraza in front of one local
// upstream. The bounded benchmark uses it as the reference for the same
// rule tiers. It listens on and forwards to loopback addresses only.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"

	"github.com/corazawaf/coraza/v3"
	txhttp "github.com/corazawaf/coraza/v3/http"
)

const base = `
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 131072
SecResponseBodyAccess Off
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
`

const crs = `
Include crs-setup.conf.example
Include rules/*.conf
`

// The custom rule of tier T2, the same condition as in the Arkgate policy.
const custom = `
SecRule REQUEST_HEADERS:X-Bench-Deny "@streq yes" "id:100001,phase:1,deny,status:403,t:none,nolog"
`

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func main() {
	addr := flag.String("addr", "127.0.0.1:0", "listen address")
	upstream := flag.String("upstream", "", "host:port of the upstream")
	tier := flag.String("tier", "t0", "t0 (no rules), t1 (CRS) or t2 (CRS and a custom rule)")
	rules := flag.String("rules", "", "directory of the pinned rule set")
	flag.Parse()
	target, err := url.Parse("http://" + *upstream)
	if err != nil {
		fail(err)
	}
	transport := &http.Transport{MaxIdleConnsPerHost: 4096}
	forward := httputil.NewSingleHostReverseProxy(target)
	forward.Transport = transport
	var handler http.Handler = forward
	directives := base
	switch *tier {
	case "t0":
		directives = ""
	case "t1":
		directives += crs
	case "t2":
		directives += crs + custom
	default:
		fail(fmt.Errorf("unknown tier %q", *tier))
	}
	if directives != "" {
		config := coraza.NewWAFConfig().WithRootFS(os.DirFS(*rules)).WithDirectives(directives)
		waf, err := coraza.NewWAF(config)
		if err != nil {
			fail(err)
		}
		handler = txhttp.WrapHandler(waf, forward)
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		fail(err)
	}
	fmt.Println(listener.Addr().String())
	fail(http.Serve(listener, handler))
}
