package traffic

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type Query struct {
	Flows, Asc, ShowHidden       bool
	Sort, Search, Hidden, Target string
	Offset                       int
}
type Row struct {
	Target, Guest, Peer, Protocol string
	Up, Down, Count               uint64
	First, Last                   int64
	Hidden                        bool
}
type Page struct {
	Rows                       []Row
	Total, Offset, HiddenFlows int
	OmittedBytes               uint64
	NamesFull                  bool
}

func protocol(p byte) string {
	switch p {
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 1:
		return "ICMP"
	case 58:
		return "ICMPv6"
	case 132:
		return "SCTP"
	default:
		return "IP " + strconv.Itoa(int(p))
	}
}

type entry struct {
	k    tuple
	c    counters
	name string
}

func (m *Meter) Page(q Query) Page {
	var page Page
	if m == nil {
		return page
	}
	// Copy only fixed-size entries and string references while holding the packet lock.
	m.mu.Lock()
	entries := make([]entry, 0, len(m.flows))
	for k, c := range m.flows {
		name := c.proxyHost
		if name == "" || name == "*" {
			name = m.names[k.peer.Addr()]
		}
		entries = append(entries, entry{k, c, name})
	}
	page.OmittedBytes, page.NamesFull = m.omitted, m.namesFull
	m.mu.Unlock()
	groups := make(map[string]int)
	hidden := map[string]bool{}
	for _, s := range strings.Fields(q.Hidden) {
		s = strings.ToLower(strings.TrimSuffix(s, "."))
		if ip, err := netip.ParseAddr(s); err == nil {
			s = ip.String()
		}
		hidden[s] = true
	}
	search := strings.ToLower(strings.TrimSpace(q.Search))
	rows := []Row{}
	for _, e := range entries {
		k, c := e.k, e.c
		name := e.name
		if name == "" {
			name = k.peer.Addr().String()
		}
		muted := hidden[name] || (e.name != "" && hidden[k.peer.Addr().String()])
		if !muted && e.name != "" && len(hidden) > 0 {
			for _, suffix, _ := strings.Cut(e.name, "."); suffix != ""; {
				if hidden["*."+suffix] {
					muted = true
					break
				}
				_, suffix, _ = strings.Cut(suffix, ".")
			}
		}
		if muted {
			page.HiddenFlows++
			if !q.ShowHidden {
				continue
			}
		}
		if q.Target != "" && q.Target != name {
			continue
		}
		if search != "" && !strings.Contains(name, search) && !strings.Contains(k.peer.String(), search) && !strings.Contains(k.guest.String(), search) && !strings.Contains(strings.ToLower(protocol(k.proto)), search) {
			continue
		}
		if !q.Flows {
			if i, ok := groups[name]; ok {
				r := &rows[i]
				r.Up += c.up
				r.Down += c.down
				r.Count++
				r.First = min(r.First, c.first)
				r.Last = max(r.Last, c.last)
				r.Hidden = r.Hidden && muted
				continue
			}
			groups[name] = len(rows)
		}
		r := Row{Target: name, Count: 1, Up: c.up, Down: c.down, First: c.first, Last: c.last, Hidden: muted}
		if q.Flows {
			r.Guest = k.guest.String()
			r.Peer = k.peer.String()
			r.Protocol = protocol(k.proto)
		}
		rows = append(rows, r)
	}
	slices.SortFunc(rows, func(a, b Row) int {
		var v int
		switch q.Sort {
		case "up":
			v = cmp.Compare(a.Up, b.Up)
		case "down":
			v = cmp.Compare(a.Down, b.Down)
		case "first":
			v = cmp.Compare(a.First, b.First)
		case "last":
			v = cmp.Compare(a.Last, b.Last)
		case "count":
			v = cmp.Compare(a.Count, b.Count)
		default:
			v = cmp.Compare(a.Up+a.Down, b.Up+b.Down)
		}
		if !q.Asc {
			v = -v
		}
		return cmp.Or(v, strings.Compare(a.Target, b.Target), strings.Compare(a.Peer, b.Peer), strings.Compare(a.Guest, b.Guest), strings.Compare(a.Protocol, b.Protocol))
	})
	const size = 40
	page.Total = len(rows)
	page.Offset = min(max(q.Offset, 0)/size, max(0, len(rows)-1)/size) * size
	page.Rows = slices.Clone(rows[page.Offset:min(len(rows), page.Offset+size)])
	return page
}
