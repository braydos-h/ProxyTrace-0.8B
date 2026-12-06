// Command utls_client makes a direct HTTPS request with a browser-like uTLS
// ClientHello. It is used to create benign negatives that share the proxy
// client's TLS fingerprint, so a classifier cannot separate classes by
// "uTLS vs OpenSSL" alone.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

func fingerprint(name string) (utls.ClientHelloID, error) {
	switch name {
	case "chrome":
		return utls.HelloChrome_Auto, nil
	case "firefox":
		return utls.HelloFirefox_Auto, nil
	case "safari":
		return utls.HelloSafari_Auto, nil
	case "ios":
		return utls.HelloIOS_Auto, nil
	case "android":
		return utls.HelloAndroid_11_OkHttp, nil
	case "edge":
		return utls.HelloEdge_Auto, nil
	case "randomized":
		return utls.HelloRandomizedALPN, nil
	case "golang":
		return utls.HelloGolang, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("unknown fingerprint %q", name)
	}
}

func dialUTLS(ctx context.Context, network, addr string, fp utls.ClientHelloID, alpn []string) (net.Conn, error) {
	raw, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		raw.Close()
		return nil, err
	}
	cfg := &utls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
		NextProtos: alpn,
	}
	conn := utls.UClient(raw, cfg, fp)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

func main() {
	url := flag.String("url", "https://www.cloudflare.com/cdn-cgi/trace", "URL to fetch")
	fpName := flag.String("fp", "chrome", "uTLS fingerprint")
	timeout := flag.Duration("timeout", 25*time.Second, "overall timeout")
	http1 := flag.Bool("http1", false, "force HTTP/1.1 instead of HTTP/2")
	flag.Parse()

	fp, err := fingerprint(*fpName)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	var client *http.Client
	if *http1 {
		tr := &http.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialUTLS(ctx, network, addr, fp, []string{"http/1.1"})
			},
			DisableKeepAlives: true,
			MaxIdleConns:      1,
		}
		client = &http.Client{Transport: tr, Timeout: *timeout}
	} else {
		tr := &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				return dialUTLS(ctx, network, addr, fp, []string{"h2", "http/1.1"})
			},
		}
		client = &http.Client{Transport: tr, Timeout: *timeout}
	}

	start := time.Now()
	resp, err := client.Get(*url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "request failed: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("code=%d proto=%s bytes=%d elapsed_ms=%d fp=%s\n",
		resp.StatusCode, resp.Proto, n, time.Since(start).Milliseconds(), *fpName)
}
