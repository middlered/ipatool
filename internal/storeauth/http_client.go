//nolint:wsl // Trust setup follows certificate validation order.
package storeauth

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	appleRootURL  = "https://www.apple.com/appleca/AppleIncRootCertificate.cer"
	rootSizeLimit = 64 << 10
)

// NewHTTPClient returns the isolated client used for Apple authentication.
func NewHTTPClient(jar http.CookieJar) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}

	return &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func isUnknownAuthority(err error) bool {
	var unknown x509.UnknownAuthorityError

	return errors.As(err, &unknown)
}

func installAppleRoot(ctx context.Context, client *http.Client) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, appleRootURL, nil)
	if err != nil {
		return fmt.Errorf("create Apple root request: %w", err)
	}

	downloader := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
		Timeout:   15 * time.Second,
		CheckRedirect: func(request *http.Request, _ []*http.Request) error {
			if request.URL.Scheme != "https" || request.URL.Hostname() != "www.apple.com" {
				return errors.New("apple root redirect is not trusted")
			}

			return nil
		},
	}

	response, err := downloader.Do(request)
	if err != nil {
		return fmt.Errorf("download Apple root: %w", err)
	}
	var certificate *x509.Certificate
	if response.StatusCode == http.StatusForbidden {
		response.Body.Close()
		certificate, err = downloadPublishedRoot(ctx, downloader)
	} else {
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("download Apple root: HTTP %d", response.StatusCode)
		}
		certificate, err = readAppleRoot(response.Body)
	}
	if err != nil {
		return err
	}

	roots, _ := x509.SystemCertPool()
	if roots == nil {
		roots = x509.NewCertPool()
	}
	roots.AddCert(certificate)

	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		return errors.New("apple authentication transport is unsupported")
	}
	updated := transport.Clone()
	updated.TLSClientConfig = transport.TLSClientConfig.Clone()
	updated.TLSClientConfig.RootCAs = roots
	updated.TLSClientConfig.MinVersion = tls.VersionTLS12
	transport.CloseIdleConnections()
	client.Transport = updated

	return nil
}

func validAppleRoot(certificate *x509.Certificate, now time.Time) bool {
	if certificate == nil || !certificate.IsCA || !certificate.BasicConstraintsValid ||
		certificate.KeyUsage&x509.KeyUsageCertSign == 0 || certificate.Subject.CommonName != "Apple Root CA" ||
		!bytes.Equal(certificate.RawSubject, certificate.RawIssuer) || now.Before(certificate.NotBefore) || now.After(certificate.NotAfter) {
		return false
	}

	for _, organization := range certificate.Subject.Organization {
		if organization == "Apple Inc." {
			return true
		}
	}

	return false
}

// downloadPublishedRoot reads Apple's published root set when the PKI URL returns 403.
func downloadPublishedRoot(ctx context.Context, client *http.Client) (*x509.Certificate, error) {
	const url = "https://codeload.github.com/apple-oss-distributions/security_certificates/tar.gz/refs/heads/main"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("download Apple root set: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download Apple root set: HTTP %d", res.StatusCode)
	}
	gz, err := gzip.NewReader(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	archive := tar.NewReader(io.LimitReader(gz, 128<<20))
	for {
		h, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("Apple Root CA absent from published root set")
		}
		if err != nil {
			return nil, fmt.Errorf("read Apple root set: %w", err)
		}
		dir, file, ok := strings.Cut(h.Name, "/certificates/roots/")
		if !ok || dir != "security_certificates-main" || strings.Contains(file, "/") || !strings.HasSuffix(file, ".cer") || h.Typeflag != tar.TypeReg || h.Size > rootSizeLimit {
			continue
		}
		if cert, err := readAppleRoot(archive); err == nil {
			return cert, nil
		}
	}
}

func readAppleRoot(r io.Reader) (*x509.Certificate, error) {
	data, err := io.ReadAll(io.LimitReader(r, rootSizeLimit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > rootSizeLimit {
		return nil, errors.New("Apple root exceeds size limit")
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, fmt.Errorf("parse Apple root: %w", err)
	}
	if !validAppleRoot(cert, time.Now()) {
		return nil, errors.New("downloaded Apple root is invalid")
	}
	return cert, nil
}
