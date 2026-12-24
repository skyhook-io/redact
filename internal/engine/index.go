package engine

import "slices"

// index finds which detectors to run where.
//
// An anchor is looked up by three of its bytes, hashed into a table. Nearly all
// of a text hits empty places of that table, so most of the work is computing
// hashes, which next does for several positions at once. How many detectors
// there are hardly matters.
type index struct {
	detectors   []detector
	customStart int                 // first user rule, or zero for the default index
	fields      map[string]struct{} // explicit field names, folded to lowercase
	// present has a 1 at each hash that an anchor has. table, which is smaller,
	// maps the low bits of the hash to a group of entries, or to 0.
	present      [hashMask + 1]byte
	table        [tableMask + 1]uint16
	groups       [][]entry
	fieldLengths [maxNameLen + 1]bool // skip folding and hashing unrelated object keys
}

// entry says that three bytes of text may be those at offset in anchor.
type entry struct {
	anchor   string
	offset   int
	fold     bool
	detector int
}

const (
	minAnchor = 3
	hashMask  = 1<<17 - 1
	tableMask = 1<<15 - 1
)

// hash hashes the low three bytes of v. Shifting the result by 8, 16, … bits
// gives the hashes of the bytes that follow.
func hash(v uint64) uint64 { return v ^ v>>3 ^ v>>7 }

func newIndex(ds []detector) *index {
	if len(ds) > maxDetectors {
		panic("redact: too many detectors: raise maxDetectors")
	}
	x := &index{detectors: ds, groups: make([][]entry, 1)}
	for i, d := range ds {
		if slices.ContainsFunc(d.anchors, func(a string) bool { return len(a) < minAnchor }) {
			panic("redact: an anchor of " + d.id + " is too short")
		}
		for j, offset := range offsets(d) {
			e := entry{d.anchors[j], offset, d.fold, i}
			for _, w := range spellings(e.anchor[offset:offset+minAnchor], d.fold) {
				s := slot(w)
				x.present[s] = 1
				group := &x.table[s&tableMask]
				if *group == 0 {
					*group = uint16(len(x.groups))
					x.groups = append(x.groups, nil)
				}
				if g := &x.groups[*group]; !slices.Contains(*g, e) {
					*g = append(*g, e)
				}
			}
		}
	}
	return x
}

// ordinary is what most text looks like. The anchors are looked up by bytes
// that are rare in it.
const ordinary = `2026-04-12T14:23:01.482Z INFO controller/manager.go:123 Starting workers {"level":"info","time":"2025-10-30T08:56:17.934Z",
"msg":"Successfully reconciled deployment","namespace":"kube-system","name":"cluster-autoscaler-7d9f8b6c54-x2k4p","controller":"replicaset","error":null}
level=warn ts=1712931781.293 caller=server.go:88 component=http msg="request completed" method=GET path=/api/v1/namespaces/default/pods?limit=500 status=200 duration=15.3ms
I0412 09:15:42.109283       1 reflector.go:351] Watch close - *v1.ConfigMap total 8 items received, resourceVersion: 98437, failed to list, connection refused, retrying in 5s
10.244.0.17 - - [12/Apr/2026:14:23:01 +0000] "POST /healthz HTTP/1.1" 404 612 "https://www.example.com/index.html" "Mozilla/5.0 (Linux; x64) kube-probe/1.31"
apiVersion: apps/v1
kind: Deployment
metadata:
  labels: {app.kubernetes.io/name: backend, environment: production, tier: frontend, version: "3.2.0"}
spec:
  containers: [{image: registry.k8s.io/ingress-nginx/controller:v1.9.6, ports: [{containerPort: 8080, protocol: TCP}], resources: {requests: {cpu: 100m, memory: 256Mi}}}]
Traceback (most recent call last): File "/usr/local/lib/python3.12/site-packages/django/core/handlers/base.py", line 197, in get_response
	at com.example.service.UserController.process(UserController.java:42) ~[app.jar:?] goroutine 1 [running]: main.main() /go/src/github.com/example/cmd/main.go:27 +0x1d
#12 [build 4/7] RUN npm install && go build -o /usr/bin/server . | exit code: 1, see https://docs.docker.com/ for more information about this unexpected token
DEBUG: SELECT id, user_id, created_at FROM orders WHERE state = 'active' AND updated_at > now() ORDER BY id DESC; -- rows=0 client=127.0.0.1:53412 uuid=3f2504e0-4f89-41d3-9a0c-0305e82c3301
about account action add address after all already annotation any apply argument array async attempt available average balance batch because before
between binding body boolean bound branch bucket buffer bytes cache call cancel cannot certificate change channel check class cleanup close code
column command commit compute condition config console content context copy core count crash custom daemon dashboard data date deadline debug default
delete depend deprecated describe detail device digest directory disable disk domain done download driver duplicate dynamic edge element email empty
enable encode endpoint engine ensure entry event exceeded except execute exist expected export external failure fallback false feature fetch field
filter finish flag flush folder force format found frame function gateway general generate global grace graph group handle hash header health heartbeat
histogram history hook host icon idle ignore implement include information init input insert instance interface internal interval invalid invoke item
job json key kernel kubelet language large last latency layer leader lease length library lifecycle limit link load local lock login loop machine
manage map match maximum member merge message method middleware migrate minimum missing mode model module monitor mount multiple mutation network never
new next node not null number object offset online open operation option organization origin output overlay owner package page parse partition patch
payload peer pending period permission persistent phase pipeline platform plugin policy pool port prefix present primary priority private process
profile progress project promise property provision proxy public publish pull push queue quota range rate raw ready reason receive record recover
redirect reference refresh region register release reload remote remove replica report repository require reset resolve restart result retention return
revision role rollout root route rule runtime sample save scale schedule schema scope script search second section select semantic send serial session
shared should shutdown signal signature silent single size skip sleep snapshot socket source stack stage standard static statistics still stop storage
stream string strategy style submit subnet subscription success summary support suspend switch sync system table tag target task template temporary
tenant terminate test text thread threshold through throttle timeout timestamp toolchain topic total trace track traffic transaction transfer trigger
true try tunnel type unable undefined unit unknown unmarshal until update upgrade upload upstream usage user valid value variable vendor verbose
verify version view virtual volume wait warning watch webhook webpack weight when width window with without worker workload workspace write yaml zone
`

// ordinarySlots counts how often ordinary text leads to each place in the
// table, and ordinaryBytes how often it has each byte.
var ordinarySlots, ordinaryBytes = func() (*[hashMask + 1]uint16, *[256]uint16) {
	var slots [hashMask + 1]uint16
	var bytes [256]uint16
	for i := 0; i+minAnchor <= len(ordinary); i++ {
		slots[slot(ordinary[i:])]++
		bytes[ordinary[i]]++
	}
	return &slots, &bytes
}()

// offsets returns, for each anchor, where in it the three bytes are that are
// least common in ordinary text.
//
// Anchors are found in the order of these bytes. A detector needs its own in
// the order in which they start, so if they can overlap in the text, the place
// is the same in all of them.
func offsets(d detector) []int {
	together := slices.ContainsFunc(d.anchors, func(a string) bool {
		return slices.ContainsFunc(d.anchors, func(b string) bool { return overlap(a, b) })
	})
	var out []int
	for i, a := range d.anchors {
		group := []string{a}
		if together {
			if i > 0 {
				out = append(out, out[0])
				continue
			}
			group = d.anchors
		}
		best, offset := 0, 0
		for j := 0; j+minAnchor <= len(slices.MinFunc(group, func(a, b string) int { return len(a) - len(b) })); j++ {
			common := 0
			for _, a := range group {
				for _, w := range spellings(a[j:j+minAnchor], d.fold) {
					common += 1000 * int(ordinarySlots[slot(w)])
				}
				for _, c := range []byte(a[j : j+minAnchor]) {
					common += int(ordinaryBytes[c])
				}
			}
			if j == 0 || common < best {
				best, offset = common, j
			}
		}
		out = append(out, offset)
	}
	return out
}

// overlap reports whether b can start inside a in a text.
func overlap(a, b string) bool {
	for i := range len(a) {
		if a == b && i == 0 {
			continue
		}
		if n := min(len(a)-i, len(b)); a[i:i+n] == b[:n] {
			return true
		}
	}
	return false
}

// slot returns the place in the table of the first three bytes of s.
func slot(s string) uint64 {
	return hash(uint64(s[0])|uint64(s[1])<<8|uint64(s[2])<<16) & hashMask
}

// spellings returns s in every mix of upper and lower case, if fold is set.
func spellings(s string, fold bool) []string {
	all := []string{""}
	for i, c := range []byte(s) {
		var next []string
		for _, p := range all {
			next = append(next, p+s[i:i+1])
			if fold && isLower(c) {
				next = append(next, p+string(c-'a'+'A'))
			}
		}
		all = next
	}
	return all
}

// next returns the first position from i on that may be in an anchor, or limit.
func (x *index) next(text string, i, limit int) int {
	text = text[:limit]
	for ; i+8 <= len(text); i += 6 {
		s := text[i : i+8]
		h := hash(uint64(s[0]) | uint64(s[1])<<8 | uint64(s[2])<<16 | uint64(s[3])<<24 |
			uint64(s[4])<<32 | uint64(s[5])<<40 | uint64(s[6])<<48 | uint64(s[7])<<56)
		a, b, c := x.present[h&hashMask], x.present[h>>8&hashMask], x.present[h>>16&hashMask]
		d, e, f := x.present[h>>24&hashMask], x.present[h>>32&hashMask], x.present[h>>40&hashMask]
		if a|b|c|d|e|f == 0 {
			continue
		}
		switch {
		case a != 0:
			return i
		case b != 0:
			return i + 1
		case c != 0:
			return i + 2
		case d != 0:
			return i + 3
		case e != 0:
			return i + 4
		}
		return i + 5
	}
	for ; i+minAnchor <= len(text); i++ {
		if x.present[slot(text[i:])] != 0 {
			return i
		}
	}
	return limit
}

// at returns what the three bytes at i may be part of.
func (x *index) at(text string, i int) []entry {
	return x.groups[x.table[slot(text[i:])&tableMask]]
}

// find returns the position of the anchor in text[start:limit] if its three
// bytes are at i, or -1.
func (e *entry) find(text string, start, i, limit int) int {
	at := i - e.offset
	if at < start || limit-at < len(e.anchor) {
		return -1
	}
	if w := text[at : at+len(e.anchor)]; w != e.anchor && !(e.fold && eqFold(w, e.anchor)) {
		return -1
	}
	return at
}
