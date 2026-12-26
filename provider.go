// Package oraclecloud implements a libdns provider for Oracle Cloud
// Infrastructure DNS.
package oraclecloud

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
	"github.com/libdns/oraclecloud/internal/txtrdata"
	"github.com/oracle/oci-go-sdk/v65/common"
	ociauth "github.com/oracle/oci-go-sdk/v65/common/auth"
	ocidns "github.com/oracle/oci-go-sdk/v65/dns"
)

const (
	envCLIProfile     = "OCI_CLI_PROFILE"
	envCLIUser        = "OCI_CLI_USER"
	envCLIRegion      = "OCI_CLI_REGION"
	envCLIFingerprint = "OCI_CLI_FINGERPRINT"
	envCLIKeyFile     = "OCI_CLI_KEY_FILE"
	envCLIKeyContent  = "OCI_CLI_KEY_CONTENT"
	envCLITenancy     = "OCI_CLI_TENANCY"
	envCLIPassphrase  = "OCI_CLI_PASSPHRASE"
	envCLIConfigFile  = "OCI_CLI_CONFIG_FILE"
)

// Provider facilitates DNS record manipulation with Oracle Cloud Infrastructure.
//
// Authentication is intentionally kept simple:
//   - explicit API key fields on the provider
//   - OCI config file/profile
//   - OCI_* environment variables
//
// The provider is safe for concurrent use.
type Provider struct {
	// Auth selects how the provider obtains OCI credentials: auto, api_key,
	// config_file, environment, or instance_principal.
	Auth string `json:"auth,omitempty"`

	// ConfigFile is the path to the OCI config file, usually ~/.oci/config.
	ConfigFile string `json:"config_file,omitempty"`
	// ConfigProfile is the profile name within ConfigFile to use.
	ConfigProfile string `json:"config_profile,omitempty"`

	// PrivateKey is the PEM-encoded API signing key content.
	PrivateKey string `json:"private_key,omitempty"`
	// PrivateKeyPath is the path to the PEM-encoded API signing key file.
	PrivateKeyPath string `json:"private_key_path,omitempty"`
	// PrivateKeyPassphrase is the passphrase for the API signing key, if any.
	PrivateKeyPassphrase string `json:"private_key_passphrase,omitempty"`
	// TenancyOCID is the OCID of the tenancy that owns the credentials.
	TenancyOCID string `json:"tenancy_ocid,omitempty"`
	// UserOCID is the OCID of the OCI user for API key authentication.
	UserOCID string `json:"user_ocid,omitempty"`
	// Fingerprint is the fingerprint of the registered OCI API signing key.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Region is the OCI region used for DNS API requests.
	Region string `json:"region,omitempty"`

	// Scope selects the DNS zone scope: GLOBAL or PRIVATE.
	Scope string `json:"scope,omitempty"`
	// ViewID identifies the private DNS view when operating on private zones by name.
	ViewID string `json:"view_id,omitempty"`
	// CompartmentID identifies the compartment to search when listing zones.
	CompartmentID string `json:"compartment_id,omitempty"`

	mu     sync.Mutex `json:"-"`
	client dnsAPI     `json:"-"`
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	client, err := p.getClient()
	if err != nil {
		return nil, err
	}

	ref, err := p.resolveZone(ctx, client, zone)
	if err != nil {
		return nil, err
	}

	records, err := p.getZoneRecords(ctx, client, ref.reference, "", "")
	if err != nil {
		return nil, err
	}

	return p.toLibdnsRecords(records, ref.name)
}

// AppendRecords adds records to the zone. It returns one record for each input
// record, in the same order.
//
// OCI treats adding a record that already exists as a success, so such a record
// is returned as well. It is safe to call at the same time as other calls that
// add records with the same name and type.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil
	}

	client, err := p.getClient()
	if err != nil {
		return nil, err
	}

	ref, err := p.resolveZone(ctx, client, zone)
	if err != nil {
		return nil, err
	}

	ops := make([]ocidns.RecordOperation, 0, len(records))
	for _, record := range records {
		op, err := recordToOperation(record, ref.name, ocidns.RecordOperationOperationAdd)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}

	req := ocidns.PatchZoneRecordsRequest{
		ZoneNameOrId: common.String(ref.reference),
		PatchZoneRecordsDetails: ocidns.PatchZoneRecordsDetails{
			Items: ops,
		},
	}
	if err := p.applyPatchOptions(&req); err != nil {
		return nil, err
	}

	if _, err := client.PatchZoneRecords(ctx, req); err != nil {
		return nil, err
	}

	return p.storedRecords(ctx, client, ref, records), nil
}

// storedRecords returns one record for each requested record, in the same
// order, as OCI stored it. It matches on the value, because other clients may
// be adding records with the same name and type at the same time.
//
// The write has already succeeded when this is called. If a record can't be
// read back, the requested record is returned in its place, so the caller can
// still delete it later.
func (p *Provider) storedRecords(ctx context.Context, client dnsAPI, ref zoneRef, requested []libdns.Record) []libdns.Record {
	lookup := p.newRecordLookup(client, ref)
	stored := make([]libdns.Record, 0, len(requested))
	for _, record := range requested {
		rr := record.RR()
		result := typedRecord(rr)

		existing, err := lookup.get(ctx, rr)
		if err == nil {
			for _, candidate := range existing {
				if sameData(candidate.converted.RR(), rr) {
					result = candidate.converted
					break
				}
			}
		}
		stored = append(stored, result)
	}
	return stored
}

// SetRecords sets the records in the zone, either by updating existing records or creating new ones.
// It returns the updated records.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil
	}

	client, err := p.getClient()
	if err != nil {
		return nil, err
	}

	ref, err := p.resolveZone(ctx, client, zone)
	if err != nil {
		return nil, err
	}

	grouped, err := groupRecordsByRRSet(records)
	if err != nil {
		return nil, err
	}

	keys := make([]string, 0, len(grouped))
	for key := range grouped {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	var updated []libdns.Record
	for _, key := range keys {
		group := grouped[key]
		items := make([]ocidns.RecordDetails, 0, len(group))
		for _, record := range group {
			item, err := recordToDetails(record, ref.name)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}

		req := ocidns.UpdateRRSetRequest{
			ZoneNameOrId: common.String(ref.reference),
			Domain:       items[0].Domain,
			Rtype:        items[0].Rtype,
			UpdateRrSetDetails: ocidns.UpdateRrSetDetails{
				Items: items,
			},
		}
		if err := p.applyUpdateOptions(&req); err != nil {
			return nil, err
		}

		resp, err := client.UpdateRRSet(ctx, req)
		if err != nil {
			return nil, err
		}

		converted, err := p.toLibdnsRecords(resp.Items, ref.name)
		if err != nil {
			return nil, err
		}
		updated = append(updated, converted...)
	}

	return updated, nil
}

// DeleteRecords deletes the specified records from the zone. It returns the records that were deleted.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	if len(records) == 0 {
		return nil, nil
	}

	client, err := p.getClient()
	if err != nil {
		return nil, err
	}

	ref, err := p.resolveZone(ctx, client, zone)
	if err != nil {
		return nil, err
	}

	matched, err := p.findRecords(ctx, client, ref, records)
	if err != nil {
		return nil, err
	}
	if len(matched) == 0 {
		return nil, nil
	}

	deleted := make([]libdns.Record, 0, len(matched))
	ops := make([]ocidns.RecordOperation, 0, len(matched))
	for _, match := range matched {
		deleted = append(deleted, match.converted)
		ops = append(ops, ocidns.RecordOperation{
			Domain:    match.original.Domain,
			Rtype:     match.original.Rtype,
			Rdata:     match.original.Rdata,
			Ttl:       match.original.Ttl,
			Operation: ocidns.RecordOperationOperationRemove,
		})
	}

	req := ocidns.PatchZoneRecordsRequest{
		ZoneNameOrId: common.String(ref.reference),
		PatchZoneRecordsDetails: ocidns.PatchZoneRecordsDetails{
			Items: ops,
		},
	}
	if err := p.applyPatchOptions(&req); err != nil {
		return nil, err
	}

	if _, err := client.PatchZoneRecords(ctx, req); err != nil {
		return nil, err
	}

	return deleted, nil
}

// ListZones lists the zones available in the configured compartment.
func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	if strings.TrimSpace(p.CompartmentID) == "" {
		return nil, fmt.Errorf("compartment_id is required to list zones")
	}

	client, err := p.getClient()
	if err != nil {
		return nil, err
	}

	var zones []libdns.Zone
	var page *string

	for {
		req := ocidns.ListZonesRequest{
			CompartmentId: common.String(p.CompartmentID),
			Limit:         common.Int64(100),
			Page:          page,
		}
		if err := p.applyListOptions(&req); err != nil {
			return nil, err
		}

		resp, err := client.ListZones(ctx, req)
		if err != nil {
			return nil, err
		}

		for _, zone := range resp.Items {
			if zone.Name == nil || *zone.Name == "" {
				continue
			}
			zones = append(zones, libdns.Zone{Name: normalizeZoneName(*zone.Name)})
		}

		if resp.OpcNextPage == nil || *resp.OpcNextPage == "" {
			break
		}
		page = resp.OpcNextPage
	}

	return zones, nil
}

// getClient returns the OCI client, and creates it on first use. It does not
// remember a failure, so that a later call can succeed once the cause is fixed.
func (p *Provider) getClient() (dnsAPI, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.client != nil {
		return p.client, nil
	}

	configProvider, err := p.configurationProvider()
	if err != nil {
		return nil, err
	}

	client, err := ocidns.NewDnsClientWithConfigurationProvider(configProvider)
	if err != nil {
		return nil, err
	}
	if region := strings.TrimSpace(p.Region); region != "" {
		client.SetRegion(region)
	}

	p.client = sdkDNSClient{client: client}
	return p.client, nil
}

func (p *Provider) configurationProvider() (common.ConfigurationProvider, error) {
	authMode := strings.ToLower(strings.TrimSpace(p.Auth))
	if authMode == "" {
		authMode = "auto"
	}

	switch authMode {
	case "auto":
		if p.hasInlineOrFileCredentials() {
			return p.rawConfigurationProvider()
		}
		if p.hasConfigFileHints() || fileExists(defaultConfigFilePath()) {
			return p.fileConfigurationProvider()
		}
		if p.hasEnvironmentCredentials() {
			return p.environmentConfigurationProvider()
		}
		return nil, fmt.Errorf("no OCI authentication configuration found; set provider fields, OCI_* environment variables, or an OCI config file")
	case "api_key", "user_principal":
		if p.hasInlineOrFileCredentials() {
			return p.rawConfigurationProvider()
		}
		if p.hasEnvironmentCredentials() {
			return p.environmentConfigurationProvider()
		}
		return p.fileConfigurationProvider()
	case "config_file":
		return p.fileConfigurationProvider()
	case "environment":
		return p.environmentConfigurationProvider()
	case "instance_principal":
		return ociauth.InstancePrincipalConfigurationProvider()
	default:
		return nil, fmt.Errorf("unsupported auth mode %q", p.Auth)
	}
}

func (p *Provider) rawConfigurationProvider() (common.ConfigurationProvider, error) {
	privateKey, err := p.privateKeyPEM()
	if err != nil {
		return nil, err
	}

	tenancy := strings.TrimSpace(p.TenancyOCID)
	user := strings.TrimSpace(p.UserOCID)
	fingerprint := strings.TrimSpace(p.Fingerprint)
	region := strings.TrimSpace(p.Region)

	if tenancy == "" || user == "" || fingerprint == "" || region == "" || privateKey == "" {
		return nil, fmt.Errorf("tenancy_ocid, user_ocid, fingerprint, region, and private_key/private_key_path are required for API key authentication")
	}

	var passphrase *string
	if value := strings.TrimSpace(p.PrivateKeyPassphrase); value != "" {
		passphrase = common.String(value)
	}

	return common.NewRawConfigurationProvider(tenancy, user, region, fingerprint, privateKey, passphrase), nil
}

func (p *Provider) fileConfigurationProvider() (common.ConfigurationProvider, error) {
	path := strings.TrimSpace(p.ConfigFile)
	if path == "" {
		path = defaultConfigFilePath()
	}
	path = expandHome(path)

	profile := strings.TrimSpace(p.ConfigProfile)
	if profile == "" {
		profile = envValue(envCLIProfile)
	}
	if profile == "" {
		profile = "DEFAULT"
	}

	if !fileExists(path) {
		return nil, fmt.Errorf("OCI config file not found at %q", path)
	}

	return common.ConfigurationProviderFromFileWithProfile(path, profile, strings.TrimSpace(p.PrivateKeyPassphrase))
}

func (p *Provider) environmentConfigurationProvider() (common.ConfigurationProvider, error) {
	privateKey := strings.TrimSpace(p.PrivateKey)
	if privateKey == "" {
		privateKey = envValue(envCLIKeyContent)
	}
	if privateKey == "" {
		privateKeyPath := envValue(envCLIKeyFile)
		if privateKeyPath == "" {
			return nil, fmt.Errorf("%s or %s is required for environment authentication", envCLIKeyContent, envCLIKeyFile)
		}
		keyBytes, err := os.ReadFile(expandHome(privateKeyPath))
		if err != nil {
			return nil, fmt.Errorf("reading OCI private key from %q: %w", privateKeyPath, err)
		}
		privateKey = string(keyBytes)
	}

	passphrase := strings.TrimSpace(p.PrivateKeyPassphrase)
	if passphrase == "" {
		passphrase = envValue(envCLIPassphrase)
	}

	tenancy := firstNonEmpty(strings.TrimSpace(p.TenancyOCID), envValue(envCLITenancy))
	user := firstNonEmpty(strings.TrimSpace(p.UserOCID), envValue(envCLIUser))
	fingerprint := firstNonEmpty(strings.TrimSpace(p.Fingerprint), envValue(envCLIFingerprint))
	region := firstNonEmpty(strings.TrimSpace(p.Region), envValue(envCLIRegion))

	if tenancy == "" || user == "" || fingerprint == "" || region == "" {
		return nil, fmt.Errorf("%s, %s, %s, and %s are required for environment authentication", envCLITenancy, envCLIUser, envCLIFingerprint, envCLIRegion)
	}

	var passphrasePtr *string
	if passphrase != "" {
		passphrasePtr = common.String(passphrase)
	}

	return common.NewRawConfigurationProvider(tenancy, user, region, fingerprint, privateKey, passphrasePtr), nil
}

func (p *Provider) privateKeyPEM() (string, error) {
	if key := strings.TrimSpace(p.PrivateKey); key != "" {
		return key, nil
	}
	if path := strings.TrimSpace(p.PrivateKeyPath); path != "" {
		keyBytes, err := os.ReadFile(expandHome(path))
		if err != nil {
			return "", fmt.Errorf("reading private key from %q: %w", path, err)
		}
		return string(keyBytes), nil
	}
	return "", nil
}

// hasInlineOrFileCredentials reports whether any API key field is set. Region is
// not a credential: it can also override the region of any other auth mode.
func (p *Provider) hasInlineOrFileCredentials() bool {
	return strings.TrimSpace(p.TenancyOCID) != "" ||
		strings.TrimSpace(p.UserOCID) != "" ||
		strings.TrimSpace(p.Fingerprint) != "" ||
		strings.TrimSpace(p.PrivateKey) != "" ||
		strings.TrimSpace(p.PrivateKeyPath) != ""
}

func (p *Provider) hasConfigFileHints() bool {
	return strings.TrimSpace(p.ConfigFile) != "" ||
		strings.TrimSpace(p.ConfigProfile) != ""
}

func (p *Provider) hasEnvironmentCredentials() bool {
	return envValue(envCLITenancy) != "" ||
		envValue(envCLIUser) != "" ||
		envValue(envCLIFingerprint) != "" ||
		envValue(envCLIRegion) != "" ||
		envValue(envCLIKeyFile) != "" ||
		envValue(envCLIKeyContent) != ""
}

func (p *Provider) resolveZone(ctx context.Context, client dnsAPI, zone string) (zoneRef, error) {
	if strings.TrimSpace(zone) == "" {
		return zoneRef{}, fmt.Errorf("zone is required")
	}

	if !isOCID(zone) {
		normalized := normalizeZoneName(zone)
		return zoneRef{
			name:      normalized,
			reference: strings.TrimSuffix(normalized, "."),
		}, nil
	}

	req := ocidns.GetZoneRequest{
		ZoneNameOrId: common.String(zone),
	}
	if err := p.applyGetZoneOptions(&req); err != nil {
		return zoneRef{}, err
	}

	resp, err := client.GetZone(ctx, req)
	if err != nil {
		return zoneRef{}, err
	}
	if resp.Name == nil || *resp.Name == "" {
		return zoneRef{}, fmt.Errorf("OCI zone %q did not include a zone name in the response", zone)
	}

	return zoneRef{
		name:      normalizeZoneName(*resp.Name),
		reference: zone,
	}, nil
}

// matchedRecord is a record as OCI returned it, with its libdns equivalent.
type matchedRecord struct {
	original  ocidns.Record
	converted libdns.Record
}

// recordLookup reads the records at a name, and optionally of one type. It
// reads each combination once.
type recordLookup struct {
	provider *Provider
	client   dnsAPI
	ref      zoneRef
	cache    map[string][]matchedRecord
}

func (p *Provider) newRecordLookup(client dnsAPI, ref zoneRef) *recordLookup {
	return &recordLookup{provider: p, client: client, ref: ref, cache: make(map[string][]matchedRecord)}
}

func (l *recordLookup) get(ctx context.Context, rr libdns.RR) ([]matchedRecord, error) {
	domain := absoluteDomainForAPI(rr.Name, l.ref.name)
	rtype := strings.ToUpper(rr.Type)
	key := strings.ToLower(domain) + "\x00" + rtype
	if found, ok := l.cache[key]; ok {
		return found, nil
	}

	records, err := l.provider.getZoneRecords(ctx, l.client, l.ref.reference, domain, rtype)
	if err != nil {
		return nil, err
	}
	found := make([]matchedRecord, 0, len(records))
	for _, record := range records {
		converted, err := toLibdnsRecord(record, l.ref.name)
		if err != nil {
			return nil, err
		}
		found = append(found, matchedRecord{original: record, converted: converted})
	}
	l.cache[key] = found
	return found, nil
}

// findRecords returns the records in the zone that match any of the criteria.
// Each record is returned once.
func (p *Provider) findRecords(ctx context.Context, client dnsAPI, ref zoneRef, criteria []libdns.Record) ([]matchedRecord, error) {
	lookup := p.newRecordLookup(client, ref)
	seen := make(map[string]struct{})
	var matched []matchedRecord
	for _, criterion := range criteria {
		rr := criterion.RR()
		if strings.TrimSpace(rr.Name) == "" {
			return nil, fmt.Errorf("record name is required for delete operations")
		}
		candidates, err := lookup.get(ctx, rr)
		if err != nil {
			return nil, err
		}
		for _, candidate := range candidates {
			if !matchesDeleteCriterion(candidate.converted.RR(), rr) {
				continue
			}
			key := recordKey(candidate.original)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			matched = append(matched, candidate)
		}
	}
	return matched, nil
}

func recordKey(record ocidns.Record) string {
	return strings.ToLower(valueOrEmpty(record.Domain)) + "\x00" +
		strings.ToUpper(valueOrEmpty(record.Rtype)) + "\x00" +
		valueOrEmpty(record.Rdata)
}

// getZoneRecords reads the records in a zone. An empty domain or rtype matches
// every name or type.
func (p *Provider) getZoneRecords(ctx context.Context, client dnsAPI, zone, domain, rtype string) ([]ocidns.Record, error) {
	var records []ocidns.Record
	var page *string

	for {
		req := ocidns.GetZoneRecordsRequest{
			ZoneNameOrId: common.String(zone),
			Limit:        common.Int64(100),
			Page:         page,
		}
		if domain != "" {
			req.Domain = common.String(domain)
		}
		if rtype != "" {
			req.Rtype = common.String(rtype)
		}
		if err := p.applyGetRecordsOptions(&req); err != nil {
			return nil, err
		}

		resp, err := client.GetZoneRecords(ctx, req)
		if err != nil {
			return nil, err
		}
		records = append(records, resp.Items...)

		if resp.OpcNextPage == nil || *resp.OpcNextPage == "" {
			break
		}
		page = resp.OpcNextPage
	}

	return records, nil
}

func (p *Provider) toLibdnsRecords(records []ocidns.Record, zone string) ([]libdns.Record, error) {
	converted := make([]libdns.Record, 0, len(records))
	for _, record := range records {
		item, err := toLibdnsRecord(record, zone)
		if err != nil {
			return nil, err
		}
		converted = append(converted, item)
	}
	return converted, nil
}

func (p *Provider) applyGetZoneOptions(req *ocidns.GetZoneRequest) error {
	scope, err := p.getZoneScope()
	if err != nil {
		return err
	}
	req.Scope = scope
	if viewID := strings.TrimSpace(p.ViewID); viewID != "" {
		req.ViewId = common.String(viewID)
	}
	return nil
}

func (p *Provider) applyGetRecordsOptions(req *ocidns.GetZoneRecordsRequest) error {
	scope, err := p.getZoneRecordsScope()
	if err != nil {
		return err
	}
	req.Scope = scope
	if viewID := strings.TrimSpace(p.ViewID); viewID != "" {
		req.ViewId = common.String(viewID)
	}
	return nil
}

func (p *Provider) applyPatchOptions(req *ocidns.PatchZoneRecordsRequest) error {
	scope, err := p.patchZoneRecordsScope()
	if err != nil {
		return err
	}
	req.Scope = scope
	if viewID := strings.TrimSpace(p.ViewID); viewID != "" {
		req.ViewId = common.String(viewID)
	}
	return nil
}

func (p *Provider) applyUpdateOptions(req *ocidns.UpdateRRSetRequest) error {
	scope, err := p.updateRRSetScope()
	if err != nil {
		return err
	}
	req.Scope = scope
	if viewID := strings.TrimSpace(p.ViewID); viewID != "" {
		req.ViewId = common.String(viewID)
	}
	return nil
}

func (p *Provider) applyListOptions(req *ocidns.ListZonesRequest) error {
	scope, err := p.listZonesScope()
	if err != nil {
		return err
	}
	req.Scope = scope
	if viewID := strings.TrimSpace(p.ViewID); viewID != "" {
		req.ViewId = common.String(viewID)
	}
	return nil
}

func (p *Provider) scopeValue() (string, error) {
	scope := strings.ToUpper(strings.TrimSpace(p.Scope))
	switch scope {
	case "", "GLOBAL", "PRIVATE":
		return scope, nil
	default:
		return "", fmt.Errorf("unsupported scope %q; expected GLOBAL or PRIVATE", p.Scope)
	}
}

func (p *Provider) getZoneScope() (ocidns.GetZoneScopeEnum, error) {
	scope, err := p.scopeValue()
	if err != nil {
		return "", err
	}
	switch scope {
	case "":
		return "", nil
	case "GLOBAL":
		return ocidns.GetZoneScopeGlobal, nil
	default:
		return ocidns.GetZoneScopePrivate, nil
	}
}

func (p *Provider) getZoneRecordsScope() (ocidns.GetZoneRecordsScopeEnum, error) {
	scope, err := p.scopeValue()
	if err != nil {
		return "", err
	}
	switch scope {
	case "":
		return "", nil
	case "GLOBAL":
		return ocidns.GetZoneRecordsScopeGlobal, nil
	default:
		return ocidns.GetZoneRecordsScopePrivate, nil
	}
}

func (p *Provider) patchZoneRecordsScope() (ocidns.PatchZoneRecordsScopeEnum, error) {
	scope, err := p.scopeValue()
	if err != nil {
		return "", err
	}
	switch scope {
	case "":
		return "", nil
	case "GLOBAL":
		return ocidns.PatchZoneRecordsScopeGlobal, nil
	default:
		return ocidns.PatchZoneRecordsScopePrivate, nil
	}
}

func (p *Provider) updateRRSetScope() (ocidns.UpdateRRSetScopeEnum, error) {
	scope, err := p.scopeValue()
	if err != nil {
		return "", err
	}
	switch scope {
	case "":
		return "", nil
	case "GLOBAL":
		return ocidns.UpdateRRSetScopeGlobal, nil
	default:
		return ocidns.UpdateRRSetScopePrivate, nil
	}
}

func (p *Provider) listZonesScope() (ocidns.ListZonesScopeEnum, error) {
	scope, err := p.scopeValue()
	if err != nil {
		return "", err
	}
	switch scope {
	case "":
		return "", nil
	case "GLOBAL":
		return ocidns.ListZonesScopeGlobal, nil
	default:
		return ocidns.ListZonesScopePrivate, nil
	}
}

func recordToDetails(record libdns.Record, zone string) (ocidns.RecordDetails, error) {
	rr := record.RR()
	if strings.TrimSpace(rr.Name) == "" {
		return ocidns.RecordDetails{}, fmt.Errorf("record name is required")
	}
	if strings.TrimSpace(rr.Type) == "" {
		return ocidns.RecordDetails{}, fmt.Errorf("record type is required for %q", rr.Name)
	}
	if strings.TrimSpace(rr.Data) == "" {
		return ocidns.RecordDetails{}, fmt.Errorf("record data is required for %q %s", rr.Name, rr.Type)
	}

	rdata, err := recordRData(record)
	if err != nil {
		return ocidns.RecordDetails{}, err
	}

	return ocidns.RecordDetails{
		Domain: common.String(absoluteDomainForAPI(rr.Name, zone)),
		Rdata:  common.String(rdata),
		Rtype:  common.String(strings.ToUpper(rr.Type)),
		Ttl:    common.Int(ttlSeconds(rr.TTL)),
	}, nil
}

func recordToOperation(record libdns.Record, zone string, operation ocidns.RecordOperationOperationEnum) (ocidns.RecordOperation, error) {
	details, err := recordToDetails(record, zone)
	if err != nil {
		return ocidns.RecordOperation{}, err
	}

	return ocidns.RecordOperation{
		Domain:    details.Domain,
		Rdata:     details.Rdata,
		Rtype:     details.Rtype,
		Ttl:       details.Ttl,
		Operation: operation,
	}, nil
}

func toLibdnsRecord(record ocidns.Record, zone string) (libdns.Record, error) {
	if record.Domain == nil || record.Rtype == nil || record.Ttl == nil {
		return nil, fmt.Errorf("OCI record is missing one of domain, rtype, or ttl")
	}

	recordType := strings.ToUpper(*record.Rtype)
	if recordType == "TXT" {
		text, err := txtrdata.Parse(valueOrEmpty(record.Rdata))
		if err != nil {
			// One malformed record must not make the whole zone unusable.
			text = valueOrEmpty(record.Rdata)
		}
		txt := libdns.TXT{
			Name: libdns.RelativeName(*record.Domain, zone),
			TTL:  time.Duration(*record.Ttl) * time.Second,
			Text: text,
		}
		txt.ProviderData = providerDataFromOCIRecord(record)
		return txt, nil
	}

	rr := libdns.RR{
		Name: libdns.RelativeName(*record.Domain, zone),
		TTL:  time.Duration(*record.Ttl) * time.Second,
		Type: recordType,
	}
	if record.Rdata != nil {
		rr.Data = *record.Rdata
	}

	parsed, err := rr.Parse()
	if err != nil {
		// Keep the original data. The value returned with an error is blank.
		return rr, nil
	}
	providerData := providerDataFromOCIRecord(record)

	switch value := parsed.(type) {
	case libdns.Address:
		value.ProviderData = providerData
		return value, nil
	case libdns.CAA:
		value.ProviderData = providerData
		return value, nil
	case libdns.CNAME:
		value.ProviderData = providerData
		return value, nil
	case libdns.MX:
		value.ProviderData = providerData
		return value, nil
	case libdns.NS:
		value.ProviderData = providerData
		return value, nil
	case libdns.SRV:
		value.ProviderData = providerData
		return value, nil
	case libdns.ServiceBinding:
		value.ProviderData = providerData
		return value, nil
	case libdns.TXT:
		value.ProviderData = providerData
		return value, nil
	default:
		return parsed, nil
	}
}

func groupRecordsByRRSet(records []libdns.Record) (map[string][]libdns.Record, error) {
	grouped := make(map[string][]libdns.Record, len(records))
	for _, record := range records {
		rr := record.RR()
		if strings.TrimSpace(rr.Name) == "" {
			return nil, fmt.Errorf("record name is required")
		}
		if strings.TrimSpace(rr.Type) == "" {
			return nil, fmt.Errorf("record type is required for %q", rr.Name)
		}

		key := rrSetKey(rr)
		grouped[key] = append(grouped[key], record)
	}
	return grouped, nil
}

func matchesDeleteCriterion(existing, criterion libdns.RR) bool {
	if strings.TrimSpace(criterion.Name) == "" {
		return false
	}
	if !strings.EqualFold(existing.Name, criterion.Name) {
		return false
	}
	if criterion.Type != "" && !strings.EqualFold(existing.Type, criterion.Type) {
		return false
	}
	if criterion.TTL != 0 && ttlSeconds(existing.TTL) != ttlSeconds(criterion.TTL) {
		return false
	}
	return criterion.Data == "" || sameData(existing, criterion)
}

// typedRecord converts a record to the libdns struct for its type, if there is
// one that can hold its data.
func typedRecord(rr libdns.RR) libdns.Record {
	rr.Type = strings.ToUpper(rr.Type)
	parsed, err := rr.Parse()
	if err != nil {
		return rr
	}
	return parsed
}

// sameData reports whether two records of one type hold the same data. OCI
// normalises RDATA, so the text it returns can differ from the text it was sent.
func sameData(a, b libdns.RR) bool {
	return comparableData(a) == comparableData(b)
}

func comparableData(rr libdns.RR) string {
	data := typedRecord(rr).RR().Data
	switch strings.ToUpper(rr.Type) {
	case "TXT":
		return data
	case "ALIAS", "CNAME", "DNAME", "MX", "NS", "PTR", "SRV":
		data = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(data), "."))
	}
	return strings.Join(strings.Fields(data), " ")
}

func rrSetKey(rr libdns.RR) string {
	return strings.ToLower(rr.Name) + "\x00" + strings.ToUpper(rr.Type)
}

func ttlSeconds(ttl time.Duration) int {
	return int(ttl / time.Second)
}

func absoluteDomainForAPI(name, zone string) string {
	return strings.TrimSuffix(libdns.AbsoluteName(name, zone), ".")
}

func normalizeZoneName(zone string) string {
	zone = strings.TrimSpace(zone)
	if zone == "" {
		return ""
	}
	if strings.HasSuffix(zone, ".") {
		return zone
	}
	return zone + "."
}

func defaultConfigFilePath() string {
	if value := strings.TrimSpace(os.Getenv(envCLIConfigFile)); value != "" {
		return expandHome(value)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home + "/.oci/config"
}

func expandHome(path string) string {
	if path == "" || path[0] != '~' {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return path
	}
	if path == "~" {
		return home
	}
	if strings.HasPrefix(path, "~/") {
		return home + path[1:]
	}
	return path
}

func fileExists(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func envValue(names ...string) string {
	for _, name := range names {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return value
		}
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func isOCID(value string) bool {
	return strings.HasPrefix(strings.TrimSpace(value), "ocid1.")
}

func recordRData(record libdns.Record) (string, error) {
	rr := record.RR()
	if strings.TrimSpace(rr.Data) == "" {
		return "", fmt.Errorf("record data is required for %q %s", rr.Name, rr.Type)
	}

	// libdns passes TXT data as a plain value, without quotes or escapes.
	if strings.EqualFold(rr.Type, "TXT") {
		return txtrdata.Format(rr.Data), nil
	}

	return rr.Data, nil
}

func providerDataFromOCIRecord(record ocidns.Record) providerRecordData {
	providerData := providerRecordData{}
	if record.RecordHash != nil {
		providerData.RecordHash = *record.RecordHash
	}
	if record.RrsetVersion != nil {
		providerData.RRSetVersion = *record.RrsetVersion
	}
	if record.Domain != nil {
		providerData.Domain = *record.Domain
	}
	if record.IsProtected != nil {
		providerData.IsProtected = *record.IsProtected
	}
	return providerData
}

func valueOrEmpty(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

type zoneRef struct {
	name      string
	reference string
}

type providerRecordData struct {
	RecordHash   string `json:"record_hash,omitempty"`
	RRSetVersion string `json:"rrset_version,omitempty"`
	Domain       string `json:"domain,omitempty"`
	IsProtected  bool   `json:"is_protected,omitempty"`
}

type dnsAPI interface {
	GetZone(context.Context, ocidns.GetZoneRequest) (ocidns.GetZoneResponse, error)
	GetZoneRecords(context.Context, ocidns.GetZoneRecordsRequest) (ocidns.GetZoneRecordsResponse, error)
	PatchZoneRecords(context.Context, ocidns.PatchZoneRecordsRequest) (ocidns.PatchZoneRecordsResponse, error)
	UpdateRRSet(context.Context, ocidns.UpdateRRSetRequest) (ocidns.UpdateRRSetResponse, error)
	ListZones(context.Context, ocidns.ListZonesRequest) (ocidns.ListZonesResponse, error)
}

type sdkDNSClient struct {
	client ocidns.DnsClient
}

func (c sdkDNSClient) GetZone(ctx context.Context, req ocidns.GetZoneRequest) (ocidns.GetZoneResponse, error) {
	return c.client.GetZone(ctx, req)
}

func (c sdkDNSClient) GetZoneRecords(ctx context.Context, req ocidns.GetZoneRecordsRequest) (ocidns.GetZoneRecordsResponse, error) {
	return c.client.GetZoneRecords(ctx, req)
}

func (c sdkDNSClient) PatchZoneRecords(ctx context.Context, req ocidns.PatchZoneRecordsRequest) (ocidns.PatchZoneRecordsResponse, error) {
	return c.client.PatchZoneRecords(ctx, req)
}

func (c sdkDNSClient) UpdateRRSet(ctx context.Context, req ocidns.UpdateRRSetRequest) (ocidns.UpdateRRSetResponse, error) {
	return c.client.UpdateRRSet(ctx, req)
}

func (c sdkDNSClient) ListZones(ctx context.Context, req ocidns.ListZonesRequest) (ocidns.ListZonesResponse, error) {
	return c.client.ListZones(ctx, req)
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)
