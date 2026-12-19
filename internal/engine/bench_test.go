package engine

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/skyhook-io/redact/internal/cases"
)

// BenchmarkText measures what matters to a caller: short strings, as in a
// Kubernetes object, log lines and whole logs, with and without secrets, and
// the texts that are the hardest to read.
func BenchmarkText(b *testing.B) {
	rng := rand.New(rand.NewPCG(1, 2))
	var lines []string
	for range 512 {
		lines = append(lines, genLogLine(rng))
	}
	logs := strings.Join(lines, "\n") + "\n"
	token, err := cases.Expand("msg=\"fetched repo\" ref=ghp_{{github 36}} elapsed=42ms", "bench")
	if err != nil {
		b.Fatal(err)
	}
	for _, bm := range []struct {
		name  string
		texts []string
	}{
		{"short", []string{"Running", "kube-system", "apps/v1", "registry.k8s.io/pause:3.9", "10.244.0.15", "secretName", "2026-04-12T14:23:01Z", "max_tokens"}},
		{"line", lines},
		{"64KB", []string{strings.Repeat(logs, 2)[:64<<10]}},
		{"password", []string{`level=warn component=db msg="connect failed" host=pg-primary.internal password=correct-horse-92 retry=3`}},
		{"token", []string{token}},
		{"json-1MB", []string{genJSON1M(rng)}},
		{"hostile-pass", []string{strings.Repeat("pass", 16<<10)}},
		{"hostile-key=", []string{strings.Repeat("key=", 16<<10)}},
		{"hostile-eyJ", []string{strings.Repeat("eyJ", 21<<10)}},
		{"hostile-url", []string{strings.Repeat("://a", 16<<10)}},
	} {
		b.Run(bm.name, func(b *testing.B) {
			size := 0
			for _, s := range bm.texts {
				size += len(s)
			}
			b.SetBytes(int64(size / len(bm.texts)))
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				Text(bm.texts[i%len(bm.texts)])
			}
		})
	}
}

func genLogLine(rng *rand.Rand) string {
	namespaces := []string{"default", "payments", "checkout", "kube-system", "ingress", "observability", "search", "catalog"}
	services := []string{"api-gateway", "order-worker", "ledger-sync", "cache-proxy", "event-router", "scheduler", "metrics-agent"}
	nodes := []string{"ip-10-0-42-18", "ip-10-0-19-73", "ip-10-0-88-104", "gke-prod-pool-a1b2", "eks-core-node-09"}
	methods := []string{"GET", "POST", "PUT", "DELETE"}
	statuses := []int{200, 200, 200, 201, 204, 304, 400, 404, 502}
	ns := namespaces[rng.IntN(len(namespaces))]
	svc := services[rng.IntN(len(services))]
	node := nodes[rng.IntN(len(nodes))]
	ms := rng.IntN(999)
	sec := rng.IntN(60)
	min := rng.IntN(60)
	gen := rng.IntN(50) + 1
	podID := fmt.Sprintf("%04x-%04x", rng.IntN(0xffff), rng.IntN(0xffff))

	// Realistic mix: klog, logfmt, JSON, access log, stack trace.
	// Includes occasional harmless occurrences of common words (secretName,
	// cache_key, max_tokens, passed, http://) that real logs contain.
	switch rng.IntN(10) {
	case 0, 1: // klog
		switch rng.IntN(4) {
		case 0:
			return fmt.Sprintf("I0412 14:%02d:%02d.%06d       1 controller.go:%d] Reconciling deployment %s/%s generation=%d ready=3/3 secretName=%s-tls",
				min, sec, ms*1000+rng.IntN(999), 100+rng.IntN(400), ns, svc, gen, svc)
		case 1:
			return fmt.Sprintf("W0412 14:%02d:%02d.%06d       1 reflector.go:%d] Watch of *v1.ConfigMap closed with: too old resource version: %d (%d)",
				min, sec, ms*1000+rng.IntN(999), 200+rng.IntN(300), 100000+rng.IntN(900000), 100000+rng.IntN(900000))
		default:
			return fmt.Sprintf("I0412 14:%02d:%02d.%06d       1 pod_workers.go:%d] SyncPod completed for %s/%s-%s on %s elapsed=%dms",
				min, sec, ms*1000+rng.IntN(999), 50+rng.IntN(500), ns, svc, podID, node, 1+rng.IntN(180))
		}
	case 2, 3, 4: // logfmt
		switch rng.IntN(5) {
		case 0:
			return fmt.Sprintf("ts=2026-04-12T14:%02d:%02d.%03dZ level=info svc=%s msg=\"cache lookup\" cache_key=v2:%s:%d hit=true max_tokens=%d dur=%dms",
				min, sec, ms, svc, ns, rng.IntN(9999), 512+rng.IntN(4096), 1+rng.IntN(40))
		case 1:
			return fmt.Sprintf("ts=2026-04-12T14:%02d:%02d.%03dZ level=info svc=%s msg=\"probe passed\" target=http://10.0.%d.%d:8080/healthz status=200",
				min, sec, ms, svc, rng.IntN(255), 1+rng.IntN(254))
		default:
			return fmt.Sprintf("ts=2026-04-12T14:%02d:%02d.%03dZ level=info svc=%s msg=\"request handled\" method=%s path=/v1/%s/items/%d status=%d dur=%dms",
				min, sec, ms, svc, methods[rng.IntN(len(methods))], ns, rng.IntN(99999), statuses[rng.IntN(len(statuses))], 1+rng.IntN(250))
		}
	case 5, 6: // JSON
		switch rng.IntN(4) {
		case 0:
			return fmt.Sprintf(`{"ts":"2026-04-12T14:%02d:%02d.%03dZ","level":"info","svc":"%s","msg":"verified signature","publicKey":"ed25519","auth_mode":"oidc","ns":"%s"}`,
				min, sec, ms, svc, ns)
		default:
			return fmt.Sprintf(`{"ts":"2026-04-12T14:%02d:%02d.%03dZ","level":"info","svc":"%s","msg":"bound pod","ns":"%s","pod":"%s-%s","node":"%s"}`,
				min, sec, ms, svc, ns, svc, podID, node)
		}
	case 7, 8: // access log
		return fmt.Sprintf(`10.244.%d.%d - - [12/Apr/2026:14:%02d:%02d +0000] "%s /api/v2/%s/%s/status HTTP/1.1" %d %d "https://console.internal/%s" "kube-probe/1.31"`,
			rng.IntN(255), 1+rng.IntN(254), min, sec, methods[rng.IntN(len(methods))], ns, svc, statuses[rng.IntN(len(statuses))], 128+rng.IntN(8192), ns)
	default: // stack trace
		switch rng.IntN(3) {
		case 0:
			return fmt.Sprintf("\t/go/src/acme/%s/internal/handler/proxy.go:%d +0x%x (goroutine %d, node=%s, ns=%s)",
				svc, 40+rng.IntN(600), 0x100+rng.IntN(0xfff), 100+rng.IntN(9000), node, ns)
		case 1:
			return fmt.Sprintf("net/http.(*conn).serve(0xc000%06x, {0x1a8f2c0, 0xc000%06x}) // %s/%s request_id=req-%s",
				rng.IntN(0xffffff), rng.IntN(0xffffff), ns, svc, podID)
		default:
			return fmt.Sprintf("github.com/acme/%s/pkg/client.(*Client).Do(0xc000%06x, {0x1b2c040, 0xc000%06x}, 0x%x)",
				svc, rng.IntN(0xffffff), rng.IntN(0xffffff), rng.IntN(0xffff))
		}
	}
}

func genJSON1M(rng *rand.Rand) string {
	var b strings.Builder
	b.Grow((1 << 20) + 1024)
	b.WriteString(`{"kind":"PodList","apiVersion":"v1","items":[`)
	namespaces := []string{"default", "payments", "checkout", "kube-system", "search"}
	for i := 0; b.Len() < 1<<20; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		ns := namespaces[rng.IntN(len(namespaces))]
		fmt.Fprintf(&b, `{"metadata":{"name":"worker-%05d","namespace":"%s","resourceVersion":"%d","labels":{"app":"worker","tier":"backend"}},"spec":{"serviceAccountName":"worker-sa","imagePullSecrets":[{"name":"regcred"}],"containers":[{"name":"app","image":"registry.internal/app:v1.%d.0","env":[{"name":"LOG_LEVEL","value":"info"},{"name":"CACHE_KEY_PREFIX","value":"v2:%s"},{"name":"MAX_TOKENS","value":"4096"},{"name":"ENDPOINT","value":"http://10.0.%d.%d:8080/api"}]}]},"status":{"phase":"Running","podIP":"10.244.%d.%d"}}`,
			i, ns, 1000000+rng.IntN(9000000), rng.IntN(50), ns, rng.IntN(255), 1+rng.IntN(254), rng.IntN(255), 1+rng.IntN(254))
	}
	b.WriteString(`]}`)
	return b.String()
}
