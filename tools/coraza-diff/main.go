// Command coraza-diff evaluates fixture messages with Coraza and the pinned
// CRS rules, offline. It reads one JSON message per line on standard input and
// prints the IDs of the rules that matched. It opens no network connection.
//
// A request is [method, target, protocol, headers, body]. A response is
// [status, headers, body]. This is the input format of the crs-eval adapter.
//
// An optional second argument sets the detection paranoia level, 1 to 4.
// Without it the rules run at the level of the stock setup, which is 1.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// The engine settings follow the recommended Coraza configuration and the
// setup of the official CRS regression suite. Detection only mode lets every
// rule run, so one request reports all of its matches.
const directives = `
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html text/xml application/json
SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
Include crs-setup.conf.example
SecAction "id:900511,phase:1,pass,nolog,setvar:tx.crs_xml_attr_inspect=1"
%s
Include rules/*.conf
`

// Sets the detection level before the rules read it. The blocking level
// stays at the default, and nothing blocks in detection only mode.
const level = `SecAction "id:900512,phase:1,pass,nolog,setvar:tx.detection_paranoia_level=%d"`

// The headers a fixture request carries by default. A request without
// them matches the rules for a missing header at levels above 1.
var plain = []header{
	{"Host", "localhost"},
	{"User-Agent", "OWASP CRS test agent"},
	{"Accept", "text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5"},
}

type header [2]string

func fail(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func request(tx types.Transaction, method, target, protocol string, headers []header, body *string) error {
	tx.ProcessConnection("192.0.2.1", 40000, "192.0.2.2", 80)
	tx.ProcessURI(target, method, protocol)
	for _, h := range headers {
		tx.AddRequestHeader(h[0], h[1])
		if len(h[0]) == 4 && (h[0] == "Host" || h[0] == "host" || h[0] == "HOST") {
			tx.SetServerName(h[1])
		}
	}
	tx.ProcessRequestHeaders()
	if body != nil {
		if _, _, err := tx.WriteRequestBody([]byte(*body)); err != nil {
			return err
		}
	}
	_, err := tx.ProcessRequestBody()
	return err
}

func response(tx types.Transaction, status int, headers []header, body *string) error {
	if err := request(tx, "GET", "/", "HTTP/1.1", plain, nil); err != nil {
		return err
	}
	typed := false
	for _, h := range headers {
		tx.AddResponseHeader(h[0], h[1])
		typed = typed || h[0] == "Content-Type" || h[0] == "content-type"
	}
	// A server that is given no type labels a text body like this.
	if !typed {
		tx.AddResponseHeader("Content-Type", "text/plain; charset=utf-8")
	}
	tx.ProcessResponseHeaders(status, "HTTP/1.1")
	if body != nil && tx.IsResponseBodyAccessible() && tx.IsResponseBodyProcessable() {
		if _, _, err := tx.WriteResponseBody([]byte(*body)); err != nil {
			return err
		}
	}
	_, err := tx.ProcessResponseBody()
	return err
}

func main() {
	if len(os.Args) != 2 && len(os.Args) != 3 {
		fail(fmt.Errorf("usage: coraza-diff <directory of the pinned rule set> [paranoia level]"))
	}
	extra := ""
	if len(os.Args) == 3 {
		wanted, err := strconv.Atoi(os.Args[2])
		if err != nil || wanted < 1 || wanted > 4 {
			fail(fmt.Errorf("paranoia level must be 1 to 4, got %q", os.Args[2]))
		}
		if wanted > 1 {
			extra = fmt.Sprintf(level, wanted)
		}
	}
	rules := fmt.Sprintf(directives, extra)
	config := coraza.NewWAFConfig().WithRootFS(os.DirFS(os.Args[1])).WithDirectives(rules)
	waf, err := coraza.NewWAF(config)
	if err != nil {
		fail(err)
	}
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(make([]byte, 0, 1<<20), 1<<26)
	output := bufio.NewWriter(os.Stdout)
	defer output.Flush()
	for input.Scan() {
		var parts []json.RawMessage
		if err := json.Unmarshal(input.Bytes(), &parts); err != nil {
			fail(err)
		}
		tx := waf.NewTransaction()
		var problem error
		switch len(parts) {
		case 5:
			var method, target, protocol string
			var headers []header
			var body *string
			for i, into := range []any{&method, &target, &protocol, &headers, &body} {
				if err := json.Unmarshal(parts[i], into); err != nil {
					fail(err)
				}
			}
			problem = request(tx, method, target, protocol, headers, body)
		case 3:
			var status int
			var headers []header
			var body *string
			for i, into := range []any{&status, &headers, &body} {
				if err := json.Unmarshal(parts[i], into); err != nil {
					fail(err)
				}
			}
			problem = response(tx, status, headers, body)
		default:
			fail(fmt.Errorf("unexpected message with %d parts", len(parts)))
		}
		tx.ProcessLogging()
		ids := []int{}
		for _, matched := range tx.MatchedRules() {
			ids = append(ids, matched.Rule().ID())
		}
		result := map[string]any{"matched": ids, "error": nil}
		if problem != nil {
			result["error"] = problem.Error()
		}
		line, err := json.Marshal(result)
		if err != nil {
			fail(err)
		}
		output.Write(line)
		output.WriteByte('\n')
		if err := tx.Close(); err != nil {
			fail(err)
		}
	}
	if err := input.Err(); err != nil {
		fail(err)
	}
}
