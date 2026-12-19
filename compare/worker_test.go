package compare

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

const helperEnv = "COMPARE_WORKER_HELPER"

// TestWorkerHelperProcess is the other process in the tests below.
func TestWorkerHelperProcess(t *testing.T) {
	switch os.Getenv(helperEnv) {
	case "":
		return
	case "broken":
		fmt.Fprintln(os.Stderr, "a trace\nno module named yaml")
		os.Exit(1)
	}
	time.Sleep(50 * time.Millisecond) // start-up, which does not count
	fmt.Println(`{"ready":true,"version":"1.2.3"}`)
	for in := bufio.NewScanner(os.Stdin); in.Scan(); {
		var text string
		_ = json.Unmarshal(in.Bytes(), &text)
		switch text {
		case "fail":
			fmt.Println(`{"err":"ValueError","ns":1}`)
		case "stop":
			os.Exit(0)
		default:
			out, _ := json.Marshal(map[string]any{"out": strings.ReplaceAll(text, "hunter2", "[REDACTED]"), "ns": 1000})
			fmt.Println(string(out))
		}
	}
	os.Exit(0)
}

func startHelper(t *testing.T, mode string) (*worker, error) {
	t.Helper()
	t.Setenv(helperEnv, mode)
	w, err := startWorker(os.Args[0], "-test.run=^TestWorkerHelperProcess$")
	if err == nil {
		t.Cleanup(w.kill)
	}
	return w, err
}

func TestWorker(t *testing.T) {
	w, err := startHelper(t, "answer")
	if err != nil {
		t.Fatal(err)
	}
	if w.version != "1.2.3" {
		t.Errorf("version = %q", w.version)
	}
	elapsed := Tool{Busy: w.busyTime}.Stopwatch()
	in := "a <b> & \"c\"\n\tpassword=hunter2 \u2028 é"
	for range 3 {
		out, err := w.text(in)
		if want := strings.Replace(in, "hunter2", "[REDACTED]", 1); err != nil || out != want {
			t.Fatalf("text = %q, %v, want %q", out, err, want)
		}
	}
	if got := elapsed(); got != 3*time.Microsecond {
		t.Errorf("elapsed = %v, want the 3µs that the process measured", got)
	}
	if _, err := w.text("fail"); err == nil || err.Error() != "ValueError" {
		t.Errorf("err = %v, want the one that the process reports", err)
	}
	if _, err := w.text("not UTF-8: \xff"); err == nil {
		t.Error("a text that JSON cannot carry must be an error")
	}
	if _, err := w.text("stop"); err == nil {
		t.Error("no error from a process that stopped")
	}
}

func TestWorkerThatDoesNotStart(t *testing.T) {
	if _, err := startHelper(t, "broken"); err == nil || !strings.Contains(err.Error(), "no module named yaml") {
		t.Errorf("err = %v, want the last line of stderr", err)
	}
}

func TestDetectSecretsNeedsCheckout(t *testing.T) {
	_, err := SetupOne("detect-secrets", Options{})
	if skip := (*SkipError)(nil); !errors.As(err, &skip) || !strings.Contains(skip.Reason, "-src detect-secrets=") {
		t.Errorf("err = %v, want a SkipError that names the flag", err)
	}
	if _, err := SetupOne("detect-secrets", Options{Sources: map[string]string{"detect-secrets": t.TempDir()}}); err == nil || errors.As(err, new(*SkipError)) {
		t.Errorf("err = %v, want a failure for a directory without detect-secrets", err)
	}
}

func TestDetectSecretsFromEnv(t *testing.T) {
	dir := os.Getenv("DETECT_SECRETS_DIR")
	if dir == "" {
		t.Skip("DETECT_SECRETS_DIR is empty; set it to a detect-secrets checkout (and DETECT_SECRETS_PYTHON if python3 has no PyYAML) to run this test")
	}
	tool, err := SetupOne("detect-secrets", Options{
		Sources: map[string]string{"detect-secrets": dir},
		Python:  os.Getenv("DETECT_SECRETS_PYTHON"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tool.Kill)
	key := "AK" + "IA" + "QYLPMN5HHHFPZAM2"
	tests := map[string]string{
		"two lines\nno secret":                            "two lines\nno secret",
		"key " + key + " and\r\nagain " + key + "!\n":     "key [REDACTED] and\r\nagain [REDACTED]!\n",
		`{"password": "Tr0ub4dor-horse"}`:                 `{"password": "[REDACTED]"}`,
		"password = \"x\" \xff " + key + " not UTF-8":     "password = \"x\" \xff " + key + " not UTF-8",
		"postgres://app:Tr0ub4dor-horse@db.internal/main": "postgres://app:[REDACTED]@db.internal/main",
	}
	for in, want := range tests {
		if out, err := tool.Text(in); err != nil || out != want {
			t.Errorf("Text(%q) = %q, %v, want %q", in, out, err, want)
		}
	}
	if tool.Version == "" || tool.Busy() <= 0 {
		t.Errorf("version %q, busy %v", tool.Version, tool.Busy())
	}
}

func TestPIIShieldIsRepeatable(t *testing.T) {
	var outputs [2]string
	for i := range outputs {
		tool, err := SetupOne("pii-shield", Options{})
		if err != nil {
			t.Fatal(err)
		}
		outputs[i], _ = tool.Text("password=Tr0ub4dor-horse")
	}
	if outputs[0] != outputs[1] || !strings.HasPrefix(outputs[0], "password=[HIDDEN:") {
		t.Errorf("two runs give %q", outputs)
	}
}
