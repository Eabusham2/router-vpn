package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"router-vpn/internal/enrollment"
)

func copyEnrollmentRevisions(source map[string]uint64) map[string]uint64 {
	result := map[string]uint64{}
	for family, revision := range source {
		result[family] = revision
	}
	return result
}

// Native family generations are independent of the public enrollment/lease
// epoch. Certificate renewal must not invalidate an issued client identity.
func enrollmentNativeRevision(record enrollmentRecord, family string) uint64 {
	return record.Access.Revision + record.NativeRevisions[family]
}

func enrollmentTLSFile(path string, secret bool) ([]byte, error) {
	if err := validateEnrollmentParents(path); err != nil {
		return nil, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	uid, links, valid := enrollmentFileOwner(before)
	if !valid || uid != uint64(os.Geteuid()) || links != 1 || !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 || secret && before.Mode().Perm()&0077 != 0 || before.Size() < 1 || before.Size() > 2<<20 {
		return nil, errors.New("canonical public TLS material has unsafe ownership or permissions")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.New("canonical TLS material changed during open")
	}
	body, err := io.ReadAll(io.LimitReader(file, (2<<20)+1))
	after, statErr := os.Lstat(path)
	if err != nil || statErr != nil || !os.SameFile(opened, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || len(body) > 2<<20 {
		return nil, errors.New("canonical TLS material changed during read")
	}
	return body, validateEnrollmentParents(path)
}

func enrollmentTLSLeaf(certificate, key []byte, hostname string, now time.Time) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, errors.New("canonical public TLS certificate/private key do not form a valid pair")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(hostname) != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("canonical public TLS certificate does not cover the issued hostname and current validity period")
	}
	return leaf, nil
}

func (m *enrollmentManager) canonicalEnrollmentTLS(compiled enrollmentCompiled) ([]byte, []byte, string, error) {
	hostname := compiled.TLSName
	for _, job := range compiled.Families["ss-v2ray"] {
		if job.Engine == "v2ray-plugin" {
			if hostname != "" && hostname != job.Options.TLSName {
				return nil, nil, "", errors.New("issued TLS hostname changed")
			}
			hostname = job.Options.TLSName
		}
	}
	if hostname == "" || strings.ContainsAny(hostname, "/\\\x00\r\n") {
		return nil, nil, "", errors.New("issued public TLS hostname is unavailable")
	}
	path := compiled.TLSCertificateSource
	if path != "" {
		if filepath.IsAbs(path) || filepath.Clean(path) != path || !strings.HasPrefix(filepath.ToSlash(path), "caddy-data/caddy/certificates/") || !strings.HasSuffix(filepath.ToSlash(path), "/"+hostname+"/"+hostname+".crt") {
			return nil, nil, "", errors.New("issued TLS certificate source path is invalid")
		}
		path = filepath.Join(m.base, path)
	} else {
		root := filepath.Join(m.base, "caddy-data/caddy/certificates")
		if err := validateEnrollmentParents(filepath.Join(root, "probe")); err != nil {
			return nil, nil, "", err
		}
		matches := []string{}
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return errors.New("canonical TLS storage contains a symlink")
			}
			if !entry.IsDir() && entry.Name() == hostname+".crt" && filepath.Base(filepath.Dir(path)) == hostname {
				matches = append(matches, path)
			}
			return nil
		})
		if err != nil || len(matches) != 1 {
			return nil, nil, "", errors.New("issued public TLS certificate source is unavailable or ambiguous")
		}
		path = matches[0]
	}
	certificate, err := enrollmentTLSFile(path, false)
	if err != nil {
		return nil, nil, "", err
	}
	key, err := enrollmentTLSFile(strings.TrimSuffix(path, ".crt")+".key", true)
	if err != nil {
		return nil, nil, "", err
	}
	if _, err := enrollmentTLSLeaf(certificate, key, hostname, time.Now()); err != nil {
		return nil, nil, "", err
	}
	return certificate, key, hostname, nil
}

func (m *enrollmentManager) commitTLSRefresh(record *enrollmentRecord) error {
	if record.NativeRefreshKind != "" {
		return errors.New("prepared wrapped refresh requires its reserved network owner")
	}
	return m.commitNativeRefresh(record)
}

func (m *enrollmentManager) commitNativeRefresh(record *enrollmentRecord) error {
	if record.TLSRefreshSHA256 == "" {
		return nil
	}
	if record.Retired {
		return errors.New("retired enrollment cannot refresh TLS")
	}
	if record.NativeRefreshKind == enrollmentWrappedRefresh && m.registry.Version != 2 {
		return errors.New("prepared wrapped refresh requires the durable private schema")
	}
	path := filepath.Join(m.state, "private/devices", record.Access.ID, "tls-refresh.json")
	body, err := enrollmentRead(path, 32<<20)
	if err != nil {
		return errors.New("prepared TLS refresh source is unavailable")
	}
	sum := sha256.Sum256(body)
	var compiled enrollmentCompiled
	if hex.EncodeToString(sum[:]) != record.TLSRefreshSHA256 || json.Unmarshal(body, &compiled) != nil || compiled.ID != record.Access.ID || compiled.BundleSHA256 != record.BundleSHA256 {
		return errors.New("prepared TLS refresh source does not match its committed hash")
	}
	if err := enrollmentWrite(filepath.Join(m.state, "private/devices", record.Access.ID, "compiled.json"), compiled); err != nil {
		return err
	}
	record.CompiledSHA256, record.NativeRevisions = record.TLSRefreshSHA256, copyEnrollmentRevisions(record.TLSRefreshRevisions)
	if record.NativeRefreshKind == enrollmentWrappedRefresh {
		record.WrappedQUICApplied = true
	}
	record.NativeRefreshKind = ""
	record.TLSRefreshSHA256, record.TLSRefreshRevisions = "", nil
	if err := enrollmentWrite(filepath.Join(m.state, "private/registry.json"), m.registry); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// Only the managed Caddy and SIP003 TLS receiver files change. Client bundles,
// raw-source hashes, credentials and the separate pinned HY2 trust stay fixed.
func (m *enrollmentManager) refreshPublicTLS(record *enrollmentRecord) (bool, error) {
	if record.Access.Revoked || record.Retired {
		return false, nil
	}
	if record.TLSRefreshSHA256 != "" {
		if err := m.commitTLSRefresh(record); err != nil {
			return false, err
		}
		return true, nil
	}
	compiled, err := m.compiled(record.Access.ID)
	if err != nil {
		return false, err
	}
	certificate, key, hostname, err := m.canonicalEnrollmentTLS(compiled)
	if err != nil {
		return false, err
	}
	newLeaf, err := enrollmentTLSLeaf(certificate, key, hostname, time.Now())
	if err != nil {
		return false, err
	}
	changed := false
	revisions := copyEnrollmentRevisions(record.NativeRevisions)
	for _, family := range []string{"naive", "ss-v2ray"} {
		familyChanged := false
		for index, job := range compiled.Families[family] {
			oldCert, certErr := base64.StdEncoding.Strict().DecodeString(job.Files["cert.pem"])
			oldKey, keyErr := base64.StdEncoding.Strict().DecodeString(job.Files["key.pem"])
			if certErr != nil || keyErr != nil || len(oldCert) == 0 || len(oldKey) == 0 {
				return false, errors.New("issued TLS job has no paired certificate material")
			}
			oldPair, pairErr := tls.X509KeyPair(oldCert, oldKey)
			if pairErr != nil || len(oldPair.Certificate) == 0 {
				return false, errors.New("issued TLS snapshot is invalid")
			}
			oldLeaf, parseErr := x509.ParseCertificate(oldPair.Certificate[0])
			if parseErr != nil || oldLeaf.VerifyHostname(hostname) != nil || newLeaf.NotAfter.Before(oldLeaf.NotAfter) {
				return false, errors.New("canonical public TLS certificate would change hostname or shorten issued validity")
			}
			if bytes.Equal(oldCert, certificate) && bytes.Equal(oldKey, key) {
				continue
			}
			job.Files["cert.pem"], job.Files["key.pem"] = base64.StdEncoding.EncodeToString(certificate), base64.StdEncoding.EncodeToString(key)
			job.SourceSHA256 = enrollment.DigestJob(job)
			compiled.Families[family][index] = job
			familyChanged = true
		}
		if familyChanged {
			revisions[family]++
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	path := filepath.Join(m.state, "private/devices", record.Access.ID, "tls-refresh.json")
	if err := enrollmentWrite(path, compiled); err != nil {
		return false, err
	}
	body, err := enrollmentRead(path, 32<<20)
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(body)
	record.TLSRefreshSHA256, record.TLSRefreshRevisions = hex.EncodeToString(sum[:]), revisions
	if err := enrollmentWrite(filepath.Join(m.state, "private/registry.json"), m.registry); err != nil {
		return false, err
	}
	if err := m.commitTLSRefresh(record); err != nil {
		return false, err
	}
	return true, nil
}
