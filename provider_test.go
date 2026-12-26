package oraclecloud

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
	"github.com/oracle/oci-go-sdk/v65/common"
	ocidns "github.com/oracle/oci-go-sdk/v65/dns"
)

func TestGetRecordsConvertsOCIRecords(t *testing.T) {
	provider := &Provider{
		client: &fakeDNSClient{
			zones: map[string]string{
				"example.com": "example.com",
			},
			records: map[string][]ocidns.Record{
				"example.com": {
					testOCIRecord("example.com", "A", "192.0.2.10", 300),
					testOCIRecord("www.example.com", "CNAME", "example.com.", 600),
				},
			},
		},
	}

	records, err := provider.GetRecords(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("GetRecords() error = %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("GetRecords() len = %d, want 2", len(records))
	}

	root, ok := records[0].(libdns.Address)
	if !ok {
		t.Fatalf("records[0] type = %T, want libdns.Address", records[0])
	}
	if root.Name != "@" || root.IP.String() != "192.0.2.10" || root.TTL != 300*time.Second {
		t.Fatalf("unexpected root record: %+v", root)
	}

	cname, ok := records[1].(libdns.CNAME)
	if !ok {
		t.Fatalf("records[1] type = %T, want libdns.CNAME", records[1])
	}
	if cname.Name != "www" || cname.Target != "example.com." {
		t.Fatalf("unexpected cname record: %+v", cname)
	}
}

func TestAppendRecordsReturnsOneRecordPerInput(t *testing.T) {
	client := newFakeDNSClient(testOCIRecord("example.com", "A", "192.0.2.1", 300))
	provider := &Provider{client: client}

	added, err := provider.AppendRecords(context.Background(), "example.com", []libdns.Record{
		libdns.Address{Name: "@", TTL: 300 * time.Second, IP: mustAddr(t, "192.0.2.2")},
		libdns.Address{Name: "@", TTL: 300 * time.Second, IP: mustAddr(t, "192.0.2.1")}, // already exists
	})
	if err != nil {
		t.Fatalf("AppendRecords() error = %v", err)
	}
	if len(added) != 2 {
		t.Fatalf("AppendRecords() len = %d, want 2", len(added))
	}
	for i, want := range []string{"192.0.2.2", "192.0.2.1"} {
		if got := added[i].(libdns.Address).IP.String(); got != want {
			t.Errorf("added[%d] IP = %s, want %s", i, got, want)
		}
	}
	if got := len(client.records["example.com"]); got != 2 {
		t.Fatalf("client record count = %d, want 2", got)
	}
}

// Validating example.com and *.example.com together adds two TXT records with
// the same name. CertMagic requires exactly one record from each call.
func TestAppendRecordsConcurrentCallsReturnOnlyTheirOwnRecord(t *testing.T) {
	values := []string{"token-apex", "token-wildcard"}
	client := newFakeDNSClient()
	var patched sync.WaitGroup
	patched.Add(len(values))
	client.afterPatch = func() {
		patched.Done()
		patched.Wait() // both records are in the zone before either call goes on
	}
	provider := &Provider{client: client}

	var calls sync.WaitGroup
	for _, value := range values {
		calls.Go(func() {
			added, err := provider.AppendRecords(context.Background(), "example.com.", []libdns.Record{
				libdns.RR{Name: "_acme-challenge", Type: "TXT", Data: value},
			})
			if err != nil {
				t.Errorf("AppendRecords(%s) error = %v", value, err)
				return
			}
			if len(added) != 1 || added[0].RR().Data != value {
				t.Errorf("AppendRecords(%s) = %v, want only its own record", value, added)
			}
		})
	}
	calls.Wait()
}

func TestAppendRecordsMatchesNormalisedData(t *testing.T) {
	client := newFakeDNSClient()
	client.normalise = func(record *ocidns.Record) {
		switch value(record.Rtype) {
		case "AAAA":
			record.Rdata = common.String("2001:db8::1")
		case "CNAME":
			record.Rdata = common.String("target.example.net.")
		}
		record.Ttl = common.Int(30)
	}
	provider := &Provider{client: client}

	added, err := provider.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Name: "v6", Type: "AAAA", Data: "2001:0db8:0:0:0:0:0:1"},
		libdns.CNAME{Name: "alias", Target: "Target.example.net"},
	})
	if err != nil {
		t.Fatalf("AppendRecords() error = %v", err)
	}
	if len(added) != 2 {
		t.Fatalf("AppendRecords() len = %d, want 2", len(added))
	}
	for i, record := range added {
		if got := record.RR().TTL; got != 30*time.Second {
			t.Errorf("added[%d] TTL = %s, want the stored TTL of 30s", i, got)
		}
	}
}

func TestAppendRecordsSucceedsWhenReadBackFails(t *testing.T) {
	client := newFakeDNSClient()
	client.getRecordsErr = errors.New("read failed")
	provider := &Provider{client: client}

	added, err := provider.AppendRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.RR{Name: "_acme-challenge", Type: "TXT", Data: "token"},
	})
	if err != nil {
		t.Fatalf("AppendRecords() error = %v, but the record was written", err)
	}
	if len(added) != 1 {
		t.Fatalf("AppendRecords() len = %d, want 1", len(added))
	}
	if txt, ok := added[0].(libdns.TXT); !ok || txt.Text != "token" {
		t.Fatalf("AppendRecords() = %#v, want the requested TXT record", added[0])
	}
}

func TestAppendAndDeleteReadOnlyTheNamesTheyNeed(t *testing.T) {
	client := newFakeDNSClient(testOCIRecord("other.example.com", "TXT", `"unrelated"`, 300))
	provider := &Provider{client: client}
	record := []libdns.Record{libdns.TXT{Name: "_acme-challenge", Text: "token"}}

	if _, err := provider.AppendRecords(context.Background(), "example.com.", record); err != nil {
		t.Fatalf("AppendRecords() error = %v", err)
	}
	if _, err := provider.DeleteRecords(context.Background(), "example.com.", record); err != nil {
		t.Fatalf("DeleteRecords() error = %v", err)
	}
	if len(client.reads) != 2 {
		t.Fatalf("read count = %d, want 2", len(client.reads))
	}
	for _, read := range client.reads {
		if value(read.Domain) != "_acme-challenge.example.com" || value(read.Rtype) != "TXT" {
			t.Errorf("read domain %q, type %q", value(read.Domain), value(read.Rtype))
		}
	}
}

func TestSetRecordsReplacesRRSet(t *testing.T) {
	client := &fakeDNSClient{
		zones: map[string]string{
			"example.com": "example.com",
		},
		records: map[string][]ocidns.Record{
			"example.com": {
				testOCIRecord("example.com", "A", "192.0.2.1", 300),
				testOCIRecord("example.com", "A", "192.0.2.2", 300),
				testOCIRecord("example.com", "TXT", "\"keep me\"", 300),
			},
		},
	}

	provider := &Provider{client: client}
	updated, err := provider.SetRecords(context.Background(), "example.com", []libdns.Record{
		libdns.Address{Name: "@", TTL: 120 * time.Second, IP: mustAddr(t, "198.51.100.10")},
	})
	if err != nil {
		t.Fatalf("SetRecords() error = %v", err)
	}
	if len(updated) != 1 {
		t.Fatalf("SetRecords() len = %d, want 1", len(updated))
	}

	if got := len(client.records["example.com"]); got != 2 {
		t.Fatalf("client record count = %d, want 2", got)
	}
}

func TestDeleteRecordsSupportsWildcardDeleteSemantics(t *testing.T) {
	client := &fakeDNSClient{
		zones: map[string]string{
			"example.com": "example.com",
		},
		records: map[string][]ocidns.Record{
			"example.com": {
				testOCIRecord("example.com", "TXT", "\"one\"", 300),
				testOCIRecord("example.com", "TXT", "\"two\"", 600),
				testOCIRecord("example.com", "A", "192.0.2.1", 300),
			},
		},
	}

	provider := &Provider{client: client}
	deleted, err := provider.DeleteRecords(context.Background(), "example.com", []libdns.Record{
		libdns.RR{Name: "@", Type: "TXT"},
	})
	if err != nil {
		t.Fatalf("DeleteRecords() error = %v", err)
	}
	if len(deleted) != 2 {
		t.Fatalf("DeleteRecords() len = %d, want 2", len(deleted))
	}
	if got := len(client.records["example.com"]); got != 1 {
		t.Fatalf("client record count = %d, want 1", got)
	}
}

func TestDeleteRecordsRemovesStoredRecords(t *testing.T) {
	tests := []struct {
		name     string
		criteria []libdns.Record
		want     []string
		left     int
	}{
		{"one value", []libdns.Record{libdns.TXT{Name: "x", Text: "one two"}}, []string{"one two"}, 2},
		{"different TTL", []libdns.Record{libdns.TXT{Name: "x", TTL: time.Hour, Text: "one two"}}, nil, 3},
		{"any type", []libdns.Record{libdns.RR{Name: "x"}}, []string{"one two", "three", "192.0.2.1"}, 0},
		{"overlapping criteria", []libdns.Record{libdns.RR{Name: "x", Type: "TXT"}, libdns.TXT{Name: "X", Text: "three"}}, []string{"one two", "three"}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newFakeDNSClient(
				testOCIRecord("x.example.com", "TXT", `"one " "two"`, 300), // stored as two strings
				testOCIRecord("x.example.com", "TXT", `"three"`, 300),
				testOCIRecord("x.example.com", "A", "192.0.2.1", 300),
			)
			provider := &Provider{client: client}
			deleted, err := provider.DeleteRecords(context.Background(), "example.com.", tt.criteria)
			if err != nil {
				t.Fatalf("DeleteRecords() error = %v", err)
			}
			var got []string
			for _, record := range deleted {
				got = append(got, record.RR().Data)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("DeleteRecords() = %q, want %q", got, tt.want)
			}
			if left := len(client.records["example.com"]); left != tt.left {
				t.Errorf("records left = %d, want %d", left, tt.left)
			}
		})
	}
}

// OCI keeps one TTL per name and type, so another client can change the TTL of
// a record. A criterion without a TTL must still match it.
func TestDeleteRecordsWithoutTTLMatchesChangedTTL(t *testing.T) {
	client := newFakeDNSClient(testOCIRecord("_acme-challenge.example.com", "TXT", `"token"`, 60))
	provider := &Provider{client: client}

	deleted, err := provider.DeleteRecords(context.Background(), "example.com.", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token"},
	})
	if err != nil {
		t.Fatalf("DeleteRecords() error = %v", err)
	}
	if len(deleted) != 1 || len(client.records["example.com"]) != 0 {
		t.Fatalf("deleted %d, left %d; want 1 and 0", len(deleted), len(client.records["example.com"]))
	}
}

func TestListZones(t *testing.T) {
	provider := &Provider{
		CompartmentID: "ocid1.compartment.oc1..example",
		client: &fakeDNSClient{
			listedZones: []ocidns.ZoneSummary{
				{Name: common.String("example.com")},
				{Name: common.String("example.net.")},
			},
		},
	}

	zones, err := provider.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones() error = %v", err)
	}
	if len(zones) != 2 {
		t.Fatalf("ListZones() len = %d, want 2", len(zones))
	}
	if zones[0].Name != "example.com." || zones[1].Name != "example.net." {
		t.Fatalf("unexpected zones: %+v", zones)
	}
}

func TestRecordToDetailsQuotesTXTData(t *testing.T) {
	details, err := recordToDetails(libdns.TXT{
		Name: "@",
		TTL:  30 * time.Second,
		Text: "libdns oracle cloud",
	}, "example.com.")
	if err != nil {
		t.Fatalf("recordToDetails() error = %v", err)
	}
	if got := value(details.Rdata); got != `"libdns oracle cloud"` {
		t.Fatalf("recordToDetails() Rdata = %q, want %q", got, `"libdns oracle cloud"`)
	}
}

func TestRecordToDetailsQuotesRawTXTRData(t *testing.T) {
	details, err := recordToDetails(libdns.RR{
		Name: "@",
		TTL:  30 * time.Second,
		Type: "TXT",
		Data: "libdns oracle cloud",
	}, "example.com.")
	if err != nil {
		t.Fatalf("recordToDetails() error = %v", err)
	}
	if got := value(details.Rdata); got != `"libdns oracle cloud"` {
		t.Fatalf("recordToDetails() Rdata = %q, want %q", got, `"libdns oracle cloud"`)
	}
}

func TestToLibdnsRecordParsesTXTRData(t *testing.T) {
	record, err := toLibdnsRecord(testOCIRecord("smoke.example.com", "TXT", `"libdns-oraclecloud" " smoke"`, 30), "example.com.")
	if err != nil {
		t.Fatalf("toLibdnsRecord() error = %v", err)
	}

	txt, ok := record.(libdns.TXT)
	if !ok {
		t.Fatalf("record type = %T, want libdns.TXT", record)
	}
	if txt.Name != "smoke" {
		t.Fatalf("TXT name = %q, want %q", txt.Name, "smoke")
	}
	if txt.Text != "libdns-oraclecloud smoke" {
		t.Fatalf("TXT text = %q, want %q", txt.Text, "libdns-oraclecloud smoke")
	}
}

func TestRecordToDetailsTreatsTXTDataAsPlainText(t *testing.T) {
	long := strings.Repeat("a", 300)
	tests := []struct {
		name, text, want string
	}{
		{"quotes", `"quoted"`, `"\"quoted\""`},
		{"control byte", "del: \x7f", `"del: \127"`},
		{"longer than one string", long, `"` + long[:255] + `" "` + long[255:] + `"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			details, err := recordToDetails(libdns.TXT{Name: "@", TTL: time.Minute, Text: tt.text}, "example.com.")
			if err != nil {
				t.Fatalf("recordToDetails() error = %v", err)
			}
			if got := value(details.Rdata); got != tt.want {
				t.Fatalf("recordToDetails() Rdata = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestGetRecordsKeepsRawDataOfMalformedTXT(t *testing.T) {
	provider := &Provider{client: newFakeDNSClient(
		testOCIRecord("bad.example.com", "TXT", `"unterminated`, 300),
		testOCIRecord("dmarc.example.com", "TXT", `"v=DMARC1\; p=none"`, 300),
	)}

	records, err := provider.GetRecords(context.Background(), "example.com.")
	if err != nil {
		t.Fatalf("GetRecords() error = %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("GetRecords() len = %d, want 2", len(records))
	}
	if got := records[0].RR().Data; got != `"unterminated` {
		t.Errorf("malformed TXT data = %q, want the raw RDATA", got)
	}
	if got := records[1].RR().Data; got != "v=DMARC1; p=none" {
		t.Errorf("TXT data = %q, want %q", got, "v=DMARC1; p=none")
	}
}

func TestToLibdnsRecordKeepsDataItCannotParse(t *testing.T) {
	record, err := toLibdnsRecord(testOCIRecord("host.example.com", "SRV", "10 5 443 target.example.net.", 300), "example.com.")
	if err != nil {
		t.Fatalf("toLibdnsRecord() error = %v", err)
	}
	got := record.RR()
	if got.Name != "host" || got.TTL != 300*time.Second || got.Type != "SRV" || got.Data != "10 5 443 target.example.net." {
		t.Fatalf("toLibdnsRecord() = %+v, want the original name, TTL, type and data", got)
	}
}

func TestEnvironmentConfigurationProviderUsesOracleCLIVariables(t *testing.T) {
	t.Setenv(envCLITenancy, "ocid1.tenancy.oc1..example")
	t.Setenv(envCLIUser, "ocid1.user.oc1..example")
	t.Setenv(envCLIFingerprint, "12:34:56:78")
	t.Setenv(envCLIRegion, "us-phoenix-1")

	keyFile, err := os.CreateTemp(t.TempDir(), "oci-key-*.pem")
	if err != nil {
		t.Fatalf("CreateTemp() error = %v", err)
	}
	if _, err := keyFile.WriteString(testPrivateKeyPEM); err != nil {
		t.Fatalf("WriteString() error = %v", err)
	}
	if err := keyFile.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	t.Setenv(envCLIKeyFile, keyFile.Name())

	provider := &Provider{Auth: "environment"}
	configProvider, err := provider.environmentConfigurationProvider()
	if err != nil {
		t.Fatalf("environmentConfigurationProvider() error = %v", err)
	}

	if got, err := configProvider.TenancyOCID(); err != nil || got != "ocid1.tenancy.oc1..example" {
		t.Fatalf("TenancyOCID() = %q, %v", got, err)
	}
	if got, err := configProvider.UserOCID(); err != nil || got != "ocid1.user.oc1..example" {
		t.Fatalf("UserOCID() = %q, %v", got, err)
	}
	if got, err := configProvider.KeyFingerprint(); err != nil || got != "12:34:56:78" {
		t.Fatalf("KeyFingerprint() = %q, %v", got, err)
	}
	if got, err := configProvider.Region(); err != nil || got != "us-phoenix-1" {
		t.Fatalf("Region() = %q, %v", got, err)
	}
}

func TestAutoAuthUsesConfigFileWithRegionOverride(t *testing.T) {
	provider := &Provider{ConfigFile: writeTestConfig(t, t.TempDir()), Region: "eu-frankfurt-1"}

	client, err := provider.getClient()
	if err != nil {
		t.Fatalf("getClient() error = %v", err)
	}
	host := client.(sdkDNSClient).client.Host
	if !strings.Contains(host, "eu-frankfurt-1") {
		t.Fatalf("client host = %q, want the region override", host)
	}
}

func TestGetClientRetriesAfterFailure(t *testing.T) {
	dir := t.TempDir()
	provider := &Provider{Auth: "config_file", ConfigFile: filepath.Join(dir, "config")}

	if _, err := provider.getClient(); err == nil {
		t.Fatal("getClient() succeeded without a config file")
	}
	writeTestConfig(t, dir)
	if _, err := provider.getClient(); err != nil {
		t.Fatalf("getClient() error = %v after the config file was created", err)
	}
}

// writeTestConfig writes an OCI config file with a new key to dir.
func writeTestConfig(t *testing.T, dir string) string {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey() error = %v", err)
	}
	keyPath := filepath.Join(dir, "key.pem")
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	config := "[DEFAULT]\nuser=ocid1.user.oc1..example\ntenancy=ocid1.tenancy.oc1..example\n" +
		"fingerprint=12:34:56:78\nregion=us-phoenix-1\nkey_file=" + keyPath + "\n"
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	return path
}

type fakeDNSClient struct {
	mu          sync.Mutex
	zones       map[string]string
	records     map[string][]ocidns.Record
	listedZones []ocidns.ZoneSummary
	reads       []ocidns.GetZoneRecordsRequest

	normalise     func(*ocidns.Record) // changes each record as it is stored
	afterPatch    func()               // runs after each patch is applied
	getRecordsErr error
}

// newFakeDNSClient returns a client for example.com that holds the given records.
func newFakeDNSClient(records ...ocidns.Record) *fakeDNSClient {
	return &fakeDNSClient{
		zones:   map[string]string{"example.com": "example.com"},
		records: map[string][]ocidns.Record{"example.com": records},
	}
}

func (f *fakeDNSClient) GetZone(_ context.Context, req ocidns.GetZoneRequest) (ocidns.GetZoneResponse, error) {
	nameOrID := *req.ZoneNameOrId
	zoneName, ok := f.zones[nameOrID]
	if !ok {
		zoneName = nameOrID
	}
	return ocidns.GetZoneResponse{
		Zone: ocidns.Zone{Name: common.String(zoneName)},
	}, nil
}

func (f *fakeDNSClient) GetZoneRecords(_ context.Context, req ocidns.GetZoneRecordsRequest) (ocidns.GetZoneRecordsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.reads = append(f.reads, req)
	if f.getRecordsErr != nil {
		return ocidns.GetZoneRecordsResponse{}, f.getRecordsErr
	}
	var items []ocidns.Record
	for _, record := range f.records[*req.ZoneNameOrId] {
		if (req.Domain == nil || strings.EqualFold(value(record.Domain), *req.Domain)) &&
			(req.Rtype == nil || strings.EqualFold(value(record.Rtype), *req.Rtype)) {
			items = append(items, record)
		}
	}
	return ocidns.GetZoneRecordsResponse{
		RecordCollection: ocidns.RecordCollection{Items: cloneOCIRecords(items)},
	}, nil
}

func (f *fakeDNSClient) PatchZoneRecords(_ context.Context, req ocidns.PatchZoneRecordsRequest) (ocidns.PatchZoneRecordsResponse, error) {
	records := f.applyPatch(req)
	if f.afterPatch != nil {
		f.afterPatch()
	}
	return ocidns.PatchZoneRecordsResponse{
		RecordCollection: ocidns.RecordCollection{Items: records},
	}, nil
}

func (f *fakeDNSClient) applyPatch(req ocidns.PatchZoneRecordsRequest) []ocidns.Record {
	f.mu.Lock()
	defer f.mu.Unlock()

	zone := *req.ZoneNameOrId
	records := cloneOCIRecords(f.records[zone])

	for _, op := range req.Items {
		switch op.Operation {
		case ocidns.RecordOperationOperationAdd:
			candidate := ocidns.Record{
				Domain: op.Domain,
				Rdata:  op.Rdata,
				Rtype:  op.Rtype,
				Ttl:    op.Ttl,
			}
			if f.normalise != nil {
				f.normalise(&candidate)
			}
			if !containsOCIRecord(records, candidate) {
				records = append(records, candidate)
			}
		case ocidns.RecordOperationOperationRemove:
			var filtered []ocidns.Record
			for _, record := range records {
				if !matchesOCIRecordOperation(record, op) {
					filtered = append(filtered, record)
				}
			}
			records = filtered
		}
	}

	f.records[zone] = records
	return cloneOCIRecords(records)
}

func (f *fakeDNSClient) UpdateRRSet(_ context.Context, req ocidns.UpdateRRSetRequest) (ocidns.UpdateRRSetResponse, error) {
	zone := *req.ZoneNameOrId
	var filtered []ocidns.Record
	for _, record := range f.records[zone] {
		if sameString(record.Domain, req.Domain) && sameString(record.Rtype, req.Rtype) {
			continue
		}
		filtered = append(filtered, record)
	}

	for _, item := range req.Items {
		filtered = append(filtered, ocidns.Record{
			Domain: item.Domain,
			Rdata:  item.Rdata,
			Rtype:  item.Rtype,
			Ttl:    item.Ttl,
		})
	}

	f.records[zone] = filtered
	return ocidns.UpdateRRSetResponse{
		RecordCollection: ocidns.RecordCollection{Items: cloneOCIRecords(filtered[len(filtered)-len(req.Items):])},
	}, nil
}

func (f *fakeDNSClient) ListZones(_ context.Context, _ ocidns.ListZonesRequest) (ocidns.ListZonesResponse, error) {
	return ocidns.ListZonesResponse{Items: f.listedZones}, nil
}

func cloneOCIRecords(records []ocidns.Record) []ocidns.Record {
	cloned := make([]ocidns.Record, 0, len(records))
	for _, record := range records {
		cloned = append(cloned, testOCIRecord(value(record.Domain), value(record.Rtype), value(record.Rdata), intValue(record.Ttl)))
	}
	return cloned
}

func containsOCIRecord(records []ocidns.Record, target ocidns.Record) bool {
	for _, record := range records {
		if sameString(record.Domain, target.Domain) &&
			sameString(record.Rtype, target.Rtype) &&
			sameString(record.Rdata, target.Rdata) &&
			intValue(record.Ttl) == intValue(target.Ttl) {
			return true
		}
	}
	return false
}

func matchesOCIRecordOperation(record ocidns.Record, op ocidns.RecordOperation) bool {
	if !sameString(record.Domain, op.Domain) {
		return false
	}
	if op.Rtype != nil && !sameString(record.Rtype, op.Rtype) {
		return false
	}
	if op.Rdata != nil && !sameString(record.Rdata, op.Rdata) {
		return false
	}
	if op.Ttl != nil && intValue(record.Ttl) != intValue(op.Ttl) {
		return false
	}
	return true
}

func testOCIRecord(domain, rtype, rdata string, ttl int) ocidns.Record {
	return ocidns.Record{
		Domain: common.String(domain),
		Rtype:  common.String(rtype),
		Rdata:  common.String(rdata),
		Ttl:    common.Int(ttl),
	}
}

func sameString(left, right *string) bool {
	return value(left) == value(right)
}

func value(ptr *string) string {
	if ptr == nil {
		return ""
	}
	return *ptr
}

func intValue(ptr *int) int {
	if ptr == nil {
		return 0
	}
	return *ptr
}

const testPrivateKeyPEM = `-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAx4j+5W8i2J6pcv6sQIZ4YxQfS6LzO0nmyK+dZ4k2nVqZKo84
NLc5m9X9T5vWrl+ZlO/4AI1QkXl2WD1lkr8xSQ8K+WTixMz8CcpB3M17j0t1mHpy
6s7E4t4FQaArl6Vt00ns7PZ7enYEgMq1lMcq89BI2v5k4VmbKFp5xYVbP0cO1gCt
G6m+N2Qm3Y+bmNV6fpQFk5tFM0/s+QiPmpLqH4FuR5RqGZYxQywM66ieoBqM1w7c
fn4iW2lTj5jS8kT9AwYFZW1W+ubz95V7RA5iW0m4N61efV0QebjEXF+WmKzCawhp
otObKHa+7ixN5gQv8v2mukYjoX9iIwN90pce/QIDAQABAoIBADm9qXcnM3uSsh2+
6JfA2eN0RaK0LAzqk6T8t2a1gTnT3P1He4pNnNwA22pkcQp7Dpqj7z2JiC+o9oGx
ly6svYJOVkHR1x9hPw6qL7YFNoTK8hYboY9/zsJ+uNoeKxmI/r5k0d7lM9YtOWqI
F2p2mDUMH6sd30h2C2fQBmL88v3iZ4zV6aJSMEf34Gq9l7J2pVmpL6BE5Rh4L6q8
P0tUEQmCjg5YjFMi2dM8WeXQUBWmTSlF3Dc38C1bwlJ6BYm0KCw8lAQn0O69o8SL
P6yx38aDg0Q3sYIG4Vx2BpW3SgX4O4ayk7Wq8Ww9V3fYQw1Q4a2UBtm7z3ZlrjlG
dz3fMGECgYEA8Mrl0eMOG0Y1a7z7m2rx4XlsZqW4a7HkT3On8mK2yDI+IAXm9y8n
0bz2fE+JEE+ahbAdnD6mX3TY8J9OFrjFrw0kOj7fM6Y3w8Bh7JOii0v9cewT0WZz
L4AZ2A4sAgRu46A34l1hIe8w/1oCAlPckjNzM0NdpxgqA8isYy1hlM0CgYEA0piQ
9a7pFT8K2+8e1TJjGvXz5+ltF6Dn1vvGrf7v+AB9TFn/fx8KoRPr1A7v4fmjTEmP
kM8Mz0h5jDgFQ9v7IP0r3Pv2i6k1xF7c4s4X8Sdrh3fe85Hsn9PTVY3S4mNXM7h4
kkK+7iBpt1vu3iBDvVYQ4HMLr3pt0e0ct4BGv/ECgYEApTxj0Ik3YIvd2I1B5j7e
7nzNhE8P+6H/zNMLU3A4L5otXGbkZt8QAPJxhWg5t8Ce3HGVBNk1FE5Vn9I9Y8bc
0t4DClxCHuRNDM6Q6A1l1ZfF2ckvKSK7w0u3GJskZ/KSBw4GmJr6FJ6ruQ3jTch1
uZ64v7dE/2I5qk0ryVQW9sUCgYA7KaKKqlKhGqjP6feD3M35/OMH1g8LyP1FUAv7
zsH/0nF0QzT4QiWzk2I+4Z4T8JqYOdY6X1qFnDFg99EdpK2gWsArwSeVj9lF1pWl
sn9K0+RzR9n6ylTn5J4Xl2tJrJw6hWgPrsjMnYVTTFp1hSSUDPG5xP9dBiO2STMd
VJ3PwQKBgBRb4Yh3iR2oOrk9c1q4c6kX3xKhTQq3CRJqjSxKs8SL4e4wHuM4OWKr
O3tzzbjYV7eJ1u2Z6BZ7dBn1M4l9MZl8AfM5Rm5s8shGwSyvZbIjO+Pk4ecf/8gk
dnIHT7xjMFLhNu/cF9MqT7SCcaGX+XlTpDkOSsLyeN+StT4eoHh3
-----END RSA PRIVATE KEY-----
`
