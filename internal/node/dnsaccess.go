package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsAccessIran       = "iran"
	dnsAccessIranPublic = "iran_public"
	dnsAccessRefresh    = 24 * time.Hour
	dnsAccessRetry      = 10 * time.Minute
	ripeStat            = "https://stat.ripe.net/data/"
)

var dnsResolverASNs = []int{19281, 42, 212772, 24013, 398962, 36692, 34939, 205157, 23393, 13238, 12008, 57926, 198794, 39351}

type prefixSet struct {
	prefixes map[netip.Prefix]bool
	lengths  map[int]bool
}

func newPrefixSet(values []string) *prefixSet {
	set := &prefixSet{prefixes: map[netip.Prefix]bool{}, lengths: map[int]bool{}}
	for _, value := range values {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || prefix.Bits() == 0 {
			continue
		}
		set.prefixes[prefix.Masked()] = true
		set.lengths[prefix.Bits()] = true
	}
	return set
}

func (s *prefixSet) contains(ip net.IP) bool {
	address, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	address = address.Unmap()
	for length := range s.lengths {
		if prefix, err := address.Prefix(length); err == nil && s.prefixes[prefix] {
			return true
		}
	}
	return false
}

type dnsAccessList struct {
	set atomic.Pointer[prefixSet]
}

var (
	dnsAccessMu    sync.Mutex
	dnsAccessLists = map[string]*dnsAccessList{}
)

func dnsAccessFilter(dir, mode string) func(net.IP) bool {
	if mode == "" {
		return nil
	}
	dnsAccessMu.Lock()
	defer dnsAccessMu.Unlock()
	path := filepath.Join(dir, mode+".txt")
	list := dnsAccessLists[path]
	if list == nil {
		list = &dnsAccessList{}
		if body, err := os.ReadFile(path); err == nil {
			list.set.Store(newPrefixSet(strings.Fields(string(body))))
		}
		dnsAccessLists[path] = list
		go list.maintain(path, mode)
	}
	return func(ip net.IP) bool {
		set := list.set.Load()
		return set == nil || set.contains(ip)
	}
}

func (l *dnsAccessList) maintain(path, mode string) {
	for {
		if info, err := os.Stat(path); err == nil {
			if age := time.Since(info.ModTime()); age < dnsAccessRefresh {
				time.Sleep(dnsAccessRefresh - age)
			}
		}
		values, err := fetchDNSAccessList(mode)
		if err == nil {
			set := newPrefixSet(values)
			if len(set.prefixes) == 0 {
				err = errors.New("the list is empty")
			} else if err = os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
				l.set.Store(set)
				err = writeFileAtomic(path, []byte(strings.Join(values, "\n")+"\n"), 0o600)
			}
		}
		if err != nil {
			log.Printf("DNS tunnel access list %s: %v", mode, err)
			time.Sleep(dnsAccessRetry)
		}
	}
}

func fetchDNSAccessList(mode string) ([]string, error) {
	var country struct {
		Data struct {
			Resources struct {
				IPv4 []string `json:"ipv4"`
				IPv6 []string `json:"ipv6"`
			} `json:"resources"`
		} `json:"data"`
	}
	if err := fetchJSON(ripeStat+"country-resource-list/data.json?resource=IR&v4_format=prefix", &country); err != nil {
		return nil, err
	}
	values := append(country.Data.Resources.IPv4, country.Data.Resources.IPv6...)
	if len(values) == 0 {
		return nil, errors.New("no Iran ranges received")
	}
	if mode != dnsAccessIranPublic {
		return values, nil
	}
	var google struct {
		Prefixes []struct {
			IPv4 string `json:"ipv4Prefix"`
			IPv6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := fetchJSON("https://www.gstatic.com/ipranges/publicdns.json", &google); err != nil {
		return nil, err
	}
	for _, prefix := range google.Prefixes {
		values = append(values, prefix.IPv4+prefix.IPv6)
	}
	for _, url := range []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"} {
		body, err := fetchAccessBody(url)
		if err != nil {
			return nil, err
		}
		values = append(values, strings.Fields(string(body))...)
	}
	for _, asn := range dnsResolverASNs {
		var announced struct {
			Data struct {
				Prefixes []struct {
					Prefix string `json:"prefix"`
				} `json:"prefixes"`
			} `json:"data"`
		}
		if err := fetchJSON(fmt.Sprintf("%sannounced-prefixes/data.json?resource=AS%d", ripeStat, asn), &announced); err != nil {
			return nil, err
		}
		for _, prefix := range announced.Data.Prefixes {
			values = append(values, prefix.Prefix)
		}
	}
	return values, nil
}

func fetchJSON(url string, target any) error {
	body, err := fetchAccessBody(url)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, target)
}

func fetchAccessBody(url string) ([]byte, error) {
	client := &http.Client{Timeout: time.Minute}
	response, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned %s", url, response.Status)
	}
	return io.ReadAll(io.LimitReader(response.Body, 20<<20))
}
