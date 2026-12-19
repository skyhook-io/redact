package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"log"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/skyhook-io/redact/compare"
)

const (
	benchLineCount   = 2000
	benchSecretEvery = 200
	benchChunkTarget = 64 * 1024
	worstCaseLimit   = 5 * time.Second
	speedRounds      = 3
)

// SpeedResult holds line-by-line and 64 KB chunk timings and allocations for one tool.
type SpeedResult struct {
	Tool         string  `json:"tool"`
	Lines        int     `json:"lines"`
	LineBytes    int     `json:"lineBytes"`
	NsPerLine    float64 `json:"nsPerLine"`
	LineMBPerSec float64 `json:"lineMBPerSec"`
	AllocsLine   float64 `json:"allocsPerLine"`
	BytesLine    float64 `json:"bytesPerLine"`

	ChunkBytes    int     `json:"chunkBytes"`
	ChunkNs       float64 `json:"chunkNs"`
	ChunkMBPerSec float64 `json:"chunkMBPerSec"`
	AllocsChunk   float64 `json:"allocsPerChunk"`
	BytesChunk    float64 `json:"bytesPerChunk"`

	Errors int `json:"errors"`
}

// best combines two rounds of the same tool.
func (r SpeedResult) best(o SpeedResult) SpeedResult {
	if r.Tool == "" {
		return o
	}
	if o.NsPerLine < r.NsPerLine {
		r.NsPerLine, r.LineMBPerSec = o.NsPerLine, o.LineMBPerSec
		r.AllocsLine, r.BytesLine = o.AllocsLine, o.BytesLine
	}
	if o.ChunkNs < r.ChunkNs {
		r.ChunkNs, r.ChunkMBPerSec = o.ChunkNs, o.ChunkMBPerSec
		r.AllocsChunk, r.BytesChunk = o.AllocsChunk, o.BytesChunk
	}
	r.Errors += o.Errors
	return r
}

// WorstCaseResult holds the timing or timeout for one adversarial input.
type WorstCaseResult struct {
	Name       string  `json:"name"`
	Bytes      int     `json:"bytes"`
	DurationMs float64 `json:"durationMs"`
	TimedOut   bool    `json:"timedOut"`
	Err        string  `json:"error,omitempty"`
}

// WorstCaseInput describes one adversarial benchmark input.
type WorstCaseInput struct {
	Name string
	Text string
}

// generateLogSample produces a deterministic set of ~2,000 realistic log lines
// mixing klog, logfmt, JSON, HTTP access logs, and Go stack traces, with 1 in
// 200 lines containing a made-up secret constructed from parts.
func generateLogSample() []string {
	r := rand.New(rand.NewPCG(0x5eed1234, 0x9e3779b9))
	lines := make([]string, 0, benchLineCount)

	services := []string{"api-gateway", "orders", "billing", "scheduler", "kubelet", "ingress"}
	paths := []string{"/v1/orders", "/v1/healthz", "/v2/deployments", "/metrics", "/v1/pods/default/api-7d9f"}
	namespaces := []string{"default", "prod", "staging", "kube-system", "observability"}
	methods := []string{"GET", "POST", "PUT", "DELETE"}
	statuses := []int{200, 200, 200, 201, 204, 400, 404, 500}

	for i := 0; i < benchLineCount; i++ {
		sec := i % 60
		min := (i / 60) % 60
		svc := services[r.IntN(len(services))]
		ns := namespaces[r.IntN(len(namespaces))]
		path := paths[r.IntN(len(paths))]

		if i%benchSecretEvery == 100 {
			lines = append(lines, generateSecretLine(r, i/benchSecretEvery, svc, ns, min, sec))
			continue
		}

		switch i % 5 {
		case 0: // klog
			lines = append(lines, fmt.Sprintf(
				"I1219 00:%02d:%02d.%06d   %5d controller.go:%d] synced deployment %s/%s resourceVersion=%d generation=%d",
				min, sec, r.IntN(999999), 1000+r.IntN(9000), 40+r.IntN(400), ns, svc, 10000000+r.IntN(90000000), 1+r.IntN(20),
			))
		case 1: // logfmt
			lines = append(lines, fmt.Sprintf(
				"ts=2026-12-19T00:%02d:%02dZ level=info service=%s namespace=%s msg=\"request handled\" status=%d duration_ms=%d trace_id=%s",
				min, sec, svc, ns, statuses[r.IntN(len(statuses))], 1+r.IntN(250), randHex(r, 32),
			))
		case 2: // JSON
			lines = append(lines, fmt.Sprintf(
				`{"ts":"2026-12-19T00:%02d:%02dZ","level":"info","service":%q,"namespace":%q,"path":%q,"status":%d,"image":"ghcr.io/acme/%s@sha256:%s","secretName":"%s-tls"}`,
				min, sec, svc, ns, path, statuses[r.IntN(len(statuses))], svc, randHex(r, 64), svc,
			))
		case 3: // HTTP access log
			lines = append(lines, fmt.Sprintf(
				`10.24.%d.%d - - [19/Dec/2026:00:%02d:%02d +0000] "%s %s HTTP/1.1" %d %d "-" "kube-probe/1.32"`,
				1+r.IntN(250), 1+r.IntN(250), min, sec, methods[r.IntN(len(methods))], path, statuses[r.IntN(len(statuses))], 64+r.IntN(8192),
			))
		case 4: // stack trace line
			if i%10 == 4 {
				lines = append(lines, fmt.Sprintf("goroutine %d [running]:", 10+r.IntN(500)))
			} else {
				lines = append(lines, fmt.Sprintf("\t/app/internal/%s/handler.go:%d +0x%x", svc, 20+r.IntN(300), 0x40+r.IntN(0x400)))
			}
		}
	}
	return lines
}

// generateSecretLine builds synthetic credentials from parts at runtime so no
// token-shaped literal is ever written in source code.
func generateSecretLine(r *rand.Rand, idx int, svc, ns string, min, sec int) string {
	switch idx % 5 {
	case 0: // AWS access key ID shape
		key := "AK" + "IA" + randChars(r, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)
		return fmt.Sprintf("ts=2026-12-19T00:%02d:%02dZ level=warn service=%s msg=\"s3 call failed\" aws_key=%s", min, sec, svc, key)
	case 1: // GitHub PAT with valid CRC-32 base62 checksum
		body := randMixedAlnum(r, 30)
		tok := "gh" + "p_" + body + crcBase62(body)
		return fmt.Sprintf(`{"ts":"2026-12-19T00:%02d:%02dZ","service":%q,"msg":"clone failed","token":%q}`, min, sec, svc, tok)
	case 2: // URL password
		pw := randMixedAlnum(r, 18)
		return fmt.Sprintf("I1219 00:%02d:%02d.123456   2041 db.go:92] dialing postgres://app:%s@db.%s.svc:5432/main", min, sec, pw, ns)
	case 3: // Authorization Bearer JWT
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
		pay := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":"%d","svc":%q}`, 100000+idx, svc)))
		sig := randChars(r, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_", 43)
		return fmt.Sprintf("ts=2026-12-19T00:%02d:%02dZ level=debug service=%s Authorization: Bearer %s.%s.%s", min, sec, svc, hdr, pay, sig)
	default: // password assignment
		pw := randMixedAlnum(r, 20)
		return fmt.Sprintf("ts=2026-12-19T00:%02d:%02dZ level=error service=%s password=%s retry=3", min, sec, svc, pw)
	}
}

func make64KBChunks(lines []string) []string {
	var chunks []string
	var b strings.Builder
	b.Grow(benchChunkTarget + 256)
	for _, line := range lines {
		if b.Len() > 0 && b.Len()+1+len(line) > benchChunkTarget {
			chunks = append(chunks, b.String())
			b.Reset()
			b.Grow(benchChunkTarget + 256)
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
	}
	if b.Len() > 0 {
		chunks = append(chunks, b.String())
	}
	return chunks
}

func makeWorstCases() []WorstCaseInput {
	// 1. 64 KB of "pass" repeated.
	pass64 := strings.Repeat("pass", 16*1024)

	// 2. 64 KB of eyJ-like near-miss text (header + payload without a third segment).
	eyjUnit := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0 "
	eyj64 := strings.Repeat(eyjUnit, (64*1024)/len(eyjUnit)+1)[:64*1024]

	// 3. 64 KB in which a name starts every four bytes, and one with a password
	// every 32 bytes: the most work for tools that go by the name.
	key64 := strings.Repeat("key=", 16*1024)
	password64 := strings.Repeat("user=app password=hunter2-prod; ", 2*1024)

	// 4. A list of pods as 1 MB of JSON on one line.
	var jb strings.Builder
	jb.Grow(1024*1024 + 512)
	jb.WriteString(`{"kind":"PodList","apiVersion":"v1","items":[`)
	for i := 0; jb.Len() < 1024*1024-512; i++ {
		if i > 0 {
			jb.WriteByte(',')
		}
		fmt.Fprintf(&jb, `{"metadata":{"name":"worker-%05d","namespace":"shop","labels":{"app":"worker"}},"spec":{"imagePullSecrets":[{"name":"regcred"}],"containers":[{"name":"app","image":"registry.internal/app:v1.2.0","env":[{"name":"LOG_LEVEL","value":"info"},{"name":"CACHE_KEY_PREFIX","value":"v2"},{"name":"MAX_TOKENS","value":"4096"},{"name":"ENDPOINT","value":"http://10.0.1.2:8080/api"}]}]},"status":{"phase":"Running"}}`, i)
	}
	jb.WriteString(`]}`)

	return []WorstCaseInput{
		{Name: "64KB-pass", Text: pass64},
		{Name: "64KB-eyJ", Text: eyj64},
		{Name: "64KB-key=", Text: key64},
		{Name: "64KB-password=", Text: password64},
		{Name: "1MB-json", Text: jb.String()},
	}
}

func makeWorstCase(name string) (WorstCaseInput, bool) {
	for _, wc := range makeWorstCases() {
		if wc.Name == name {
			return wc, true
		}
	}
	return WorstCaseInput{}, false
}

// runSpeedBench measures one tool alone (single-threaded) on line-by-line and
// successive 64 KB chunk inputs, including allocations per call / per 64 KB.
func runSpeedBench(tool compare.Tool, lines, chunks []string) SpeedResult {
	totalLineBytes := 0
	for _, l := range lines {
		totalLineBytes += len(l)
	}
	totalChunkBytes := 0
	for _, c := range chunks {
		totalChunkBytes += len(c)
	}
	res := SpeedResult{
		Tool:       tool.Name,
		Lines:      len(lines),
		LineBytes:  totalLineBytes,
		ChunkBytes: totalChunkBytes,
	}

	// Everything once before timing: some tools compile patterns when needed.
	for _, l := range lines {
		_, _ = tool.Text(l)
	}

	// Line-by-line timing: run full passes until >= 200 ms.
	runtime.GC()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)
	elapsedTime := tool.Stopwatch()
	passes := 0
	for {
		failed := 0
		for _, l := range lines {
			if _, err := tool.Text(l); err != nil {
				failed++
			}
		}
		res.Errors += failed
		passes++
		if failed == len(lines) {
			log.Fatalf("%s fails on every line of the speed test", tool.Name)
		}
		elapsed := elapsedTime()
		if elapsed >= 200*time.Millisecond {
			runtime.ReadMemStats(&mAfter)
			totalCalls := float64(passes * len(lines))
			res.NsPerLine = float64(elapsed.Nanoseconds()) / totalCalls
			totalMB := float64(passes*totalLineBytes) / (1024 * 1024)
			if elapsed.Seconds() > 0 {
				res.LineMBPerSec = totalMB / elapsed.Seconds()
			}
			if mAfter.Mallocs >= mBefore.Mallocs {
				res.AllocsLine = float64(mAfter.Mallocs-mBefore.Mallocs) / totalCalls
			}
			if mAfter.TotalAlloc >= mBefore.TotalAlloc {
				res.BytesLine = float64(mAfter.TotalAlloc-mBefore.TotalAlloc) / totalCalls
			}
			break
		}
	}

	if len(chunks) == 0 || totalChunkBytes == 0 {
		return res
	}

	// 64 KB chunk timing: walk successive pieces of the full sample until >= 200 ms
	// and normalize time and allocations to 64 KB.
	_, _ = tool.Text(chunks[0])
	runtime.GC()
	runtime.ReadMemStats(&mBefore)
	elapsedTime = tool.Stopwatch()
	chunkPasses := 0
	for {
		failed := 0
		for _, c := range chunks {
			if _, err := tool.Text(c); err != nil {
				failed++
			}
		}
		res.Errors += failed
		chunkPasses++
		if failed == len(chunks) {
			log.Fatalf("%s fails on every piece of the speed test", tool.Name)
		}
		elapsed := elapsedTime()
		if elapsed >= 200*time.Millisecond {
			runtime.ReadMemStats(&mAfter)
			totalBytes := float64(chunkPasses * totalChunkBytes)
			units64KB := totalBytes / float64(benchChunkTarget)
			res.ChunkNs = float64(elapsed.Nanoseconds()) / units64KB
			totalMB := totalBytes / (1024 * 1024)
			if elapsed.Seconds() > 0 {
				res.ChunkMBPerSec = totalMB / elapsed.Seconds()
			}
			if mAfter.Mallocs >= mBefore.Mallocs {
				res.AllocsChunk = float64(mAfter.Mallocs-mBefore.Mallocs) / units64KB
			}
			if mAfter.TotalAlloc >= mBefore.TotalAlloc {
				res.BytesChunk = float64(mAfter.TotalAlloc-mBefore.TotalAlloc) / units64KB
			}
			break
		}
	}

	if tool.Busy != nil {
		// What was counted is the traffic with the other process.
		res.AllocsLine, res.BytesLine, res.AllocsChunk, res.BytesChunk = -1, -1, -1, -1
	}
	return res
}

// runWorstCase executes tool.Text on one adversarial input in a child process
// and kills the child at worstCaseLimit so a timed-out tool never disturbs
// subsequent measurements.
func runWorstCase(exe string, tool compare.Tool, wc WorstCaseInput, setupArgs []string) WorstCaseResult {
	args := append([]string{"-internal-worst-tool", tool.Name, "-internal-worst-case", wc.Name}, setupArgs...)
	limit := worstCaseLimit
	if tool.Kill != nil {
		limit += 2 * time.Second // the child first has to stop the tool's own process
	}
	return runWorstCaseSubprocess(exe, args, wc, limit)
}

// runWorstCaseChild runs inside the child process: it initializes the tool
// first, signals readiness so startup is not timed, measures tool.Text itself,
// and writes the JSON result to the protocol stream.
func runWorstCaseChild(toolName, caseName string, opts compare.Options) error {
	proto := os.Stdout
	os.Stdout = os.Stderr

	wc, ok := makeWorstCase(caseName)
	if !ok {
		return fmt.Errorf("unknown worst case %q", caseName)
	}
	tool, err := compare.SetupOne(toolName, opts)
	if err != nil {
		return err
	}
	// Some tools compile their rules when a text first needs them.
	if _, err := callTextSafe(tool, wc.Text[:min(len(wc.Text), 1024)]); err != nil {
		return err
	}
	runtime.GC()

	if _, err := proto.WriteString("READY\n"); err != nil {
		return err
	}

	var killed atomic.Bool
	if tool.Kill != nil {
		timer := time.AfterFunc(worstCaseLimit, func() {
			killed.Store(true)
			tool.Kill()
		})
		defer timer.Stop()
	}

	start := time.Now()
	elapsed := tool.Stopwatch()
	_, callErr := callTextSafe(tool, wc.Text)
	dur := elapsed()
	// The best of five, or of as many as fit into a second.
	for i := 1; i < 5 && callErr == nil && time.Since(start) < time.Second; i++ {
		elapsed = tool.Stopwatch()
		_, callErr = callTextSafe(tool, wc.Text)
		dur = min(dur, elapsed())
	}
	if killed.Load() {
		dur, callErr = worstCaseLimit, nil
	}

	res := WorstCaseResult{
		Name:       wc.Name,
		Bytes:      len(wc.Text),
		DurationMs: float64(dur.Microseconds()) / 1000.0,
		TimedOut:   killed.Load(),
	}
	if callErr != nil {
		res.Err = callErr.Error()
	}
	return json.NewEncoder(proto).Encode(res)
}

func runWorstCaseSubprocess(exe string, args []string, wc WorstCaseInput, limit time.Duration) WorstCaseResult {
	cmd := exec.Command(exe, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return WorstCaseResult{Name: wc.Name, Bytes: len(wc.Text), Err: fmt.Sprintf("stdout pipe: %v", err)}
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return WorstCaseResult{Name: wc.Name, Bytes: len(wc.Text), Err: fmt.Sprintf("start child: %v", err)}
	}

	reader := bufio.NewReader(stdout)
	readyCh := make(chan error, 1)
	go func() {
		line, rerr := reader.ReadString('\n')
		if rerr != nil {
			readyCh <- rerr
			return
		}
		if strings.TrimSpace(line) != "READY" {
			readyCh <- fmt.Errorf("unexpected ready line %q", strings.TrimSpace(line))
			return
		}
		readyCh <- nil
	}()

	startupLimit := max(10*time.Second, limit*2)
	startupTimer := time.NewTimer(startupLimit)
	select {
	case rerr := <-readyCh:
		startupTimer.Stop()
		if rerr != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = rerr.Error()
			}
			return WorstCaseResult{Name: wc.Name, Bytes: len(wc.Text), Err: fmt.Sprintf("child startup: %s", msg)}
		}
	case <-startupTimer.C:
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return WorstCaseResult{Name: wc.Name, Bytes: len(wc.Text), Err: "child startup timed out"}
	}

	type resultMsg struct {
		line string
		err  error
	}
	resCh := make(chan resultMsg, 1)
	go func() {
		line, rerr := reader.ReadString('\n')
		resCh <- resultMsg{line: line, err: rerr}
	}()

	timer := time.NewTimer(limit)
	defer timer.Stop()

	limitMs := float64(limit.Microseconds()) / 1000.0

	select {
	case msg := <-resCh:
		werr := cmd.Wait()
		if msg.err != nil {
			detail := strings.TrimSpace(stderr.String())
			if detail == "" {
				detail = msg.err.Error()
			}
			return WorstCaseResult{Name: wc.Name, Bytes: len(wc.Text), Err: fmt.Sprintf("read child result: %s", detail)}
		}
		if werr != nil {
			detail := strings.TrimSpace(stderr.String())
			if detail == "" {
				detail = werr.Error()
			}
			return WorstCaseResult{Name: wc.Name, Bytes: len(wc.Text), Err: fmt.Sprintf("child exited: %s", detail)}
		}
		var res WorstCaseResult
		if err := json.Unmarshal([]byte(msg.line), &res); err != nil {
			return WorstCaseResult{Name: wc.Name, Bytes: len(wc.Text), Err: fmt.Sprintf("decode child result: %v", err)}
		}
		if res.DurationMs >= limitMs {
			res.TimedOut = true
			res.DurationMs = limitMs
		}
		return res
	case <-timer.C:
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return WorstCaseResult{
			Name:       wc.Name,
			Bytes:      len(wc.Text),
			DurationMs: limitMs,
			TimedOut:   true,
		}
	}
}

const alnumChars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func randHex(r *rand.Rand, n int) string {
	return randChars(r, "0123456789abcdef", n)
}

func randChars(r *rand.Rand, set string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = set[r.IntN(len(set))]
	}
	return string(b)
}

func randMixedAlnum(r *rand.Rand, n int) string {
	for {
		s := randChars(r, alnumChars, n)
		if strings.ContainsAny(s, "0123456789") && strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyz") && strings.ContainsAny(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
			return s
		}
	}
}

func crcBase62(v string) string {
	c := crc32.ChecksumIEEE([]byte(v))
	var b [6]byte
	for i := len(b) - 1; i >= 0; i-- {
		b[i] = alnumChars[c%62]
		c /= 62
	}
	return string(b[:])
}
