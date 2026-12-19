package redact_test

import (
	"encoding/json"
	"fmt"

	"github.com/skyhook-io/redact"
)

func ExampleText() {
	fmt.Println(redact.Text("connecting to host=db.internal password=hunter2-prod"))
	// Output:
	// connecting to host=db.internal password=[REDACTED]
}

func ExampleObject() {
	doc := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]any{"name": "db-creds"},
		"data":       map[string]any{"password": "aHVudGVyMg=="},
	}
	clean, err := redact.Object(doc)
	if err != nil {
		panic(err)
	}
	out, err := json.Marshal(clean)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(out))
	// Output:
	// {"apiVersion":"v1","data":{"password":"[REDACTED]"},"kind":"Secret","metadata":{"name":"db-creds"}}
}
