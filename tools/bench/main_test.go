package main

import (
	"reflect"
	"testing"
)

func TestTransportSelectsHTTPVersion(t *testing.T) {
	plain, err := newTransport(12, "http", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if plain.MaxConnsPerHost != 12 || plain.ForceAttemptHTTP2 || plain.TLSClientConfig != nil {
		t.Fatalf("unexpected plain transport: %+v", plain)
	}

	h1, err := newTransport(0, "https", false, true)
	if err != nil {
		t.Fatal(err)
	}
	if h1.ForceAttemptHTTP2 || h1.TLSNextProto == nil {
		t.Fatalf("HTTP/1.1 is not pinned: %+v", h1)
	}
	if !h1.TLSClientConfig.InsecureSkipVerify || !reflect.DeepEqual(h1.TLSClientConfig.NextProtos, []string{"http/1.1"}) {
		t.Fatalf("unexpected HTTP/1.1 TLS settings: %+v", h1.TLSClientConfig)
	}

	h2, err := newTransport(0, "https", true, false)
	if err != nil {
		t.Fatal(err)
	}
	if !h2.ForceAttemptHTTP2 || !reflect.DeepEqual(h2.TLSClientConfig.NextProtos, []string{"h2", "http/1.1"}) {
		t.Fatalf("unexpected HTTP/2 TLS settings: %+v", h2)
	}
	if h2.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("certificate verification changed without the test flag")
	}
}

func TestTransportRejectsInvalidProtocolSelection(t *testing.T) {
	for _, test := range []struct {
		scheme string
		http2  bool
	}{
		{"http", true},
		{"ftp", false},
	} {
		if _, err := newTransport(0, test.scheme, test.http2, false); err == nil {
			t.Fatalf("accepted scheme %q with http2=%v", test.scheme, test.http2)
		}
	}
}

func TestOnlyKeepsTheNamedKindsOfTheMix(t *testing.T) {
	mix := shapes(true)
	all, err := only(mix, "")
	if err != nil || len(all) != len(mix) {
		t.Fatalf("an empty list has to keep the mix: %v, %d of %d", err, len(all), len(mix))
	}
	kept, err := only(mix, "get,attack-xss")
	if err != nil {
		t.Fatal(err)
	}
	if len(kept) != 2 || kept[0].kind != "get" || kept[1].kind != "attack-xss" || !kept[1].attack {
		t.Fatalf("unexpected shapes: %+v", kept)
	}
	// A kind that the mix does not have, here because attacks are off, is
	// an error and never an empty or another load.
	for _, wrong := range []string{"gett", "get,", "attack-xss"} {
		if _, err := only(shapes(false), wrong); err == nil {
			t.Fatalf("accepted %q", wrong)
		}
	}
}
