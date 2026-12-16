package upgrade

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func buildTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typeflag := e.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0o755,
			Size:     int64(len(e.body)),
			Typeflag: typeflag,
			Linkname: e.linkname,
		}
		if typeflag == tar.TypeDir {
			hdr.Mode = 0o755
			hdr.Size = 0
		}
		if typeflag == tar.TypeSymlink || typeflag == tar.TypeLink {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar WriteHeader(%s): %v", e.name, err)
		}
		if typeflag == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("tar Write(%s): %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip Close: %v", err)
	}
	return buf.Bytes()
}

type tarEntry struct {
	name     string
	body     []byte
	typeflag byte
	linkname string
}

func buildZip(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
		}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		} else {
			hdr.SetMode(0o755)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip CreateHeader(%s): %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := w.Write(e.body); err != nil {
				t.Fatalf("zip Write(%s): %v", e.name, err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip Close: %v", err)
	}
	return buf.Bytes()
}

type zipEntry struct {
	name string
	body []byte
	mode os.FileMode
}

func handlerTransport(h http.Handler) http.RoundTripper {
	return roundTripFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		resp := rec.Result()
		resp.Request = r
		return resp, nil
	})
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestArchiveNameMatrix(t *testing.T) {
	cases := []struct {
		tag, goos, goarch string
		want              string
		wantErr           bool
	}{
		{"v0.1.0", "darwin", "arm64", "opskit_0.1.0_darwin_arm64.tar.gz", false},
		{"v0.1.0", "darwin", "amd64", "opskit_0.1.0_darwin_amd64.tar.gz", false},
		{"v0.1.0-rc1", "linux", "amd64", "opskit_0.1.0-rc1_linux_amd64.tar.gz", false},
		{"0.2.3", "linux", "arm64", "opskit_0.2.3_linux_arm64.tar.gz", false},
		{"v0.1.0", "windows", "amd64", "opskit_0.1.0_windows_amd64.zip", false},
		{"v0.1.0", "windows", "arm64", "", true},
		{"v0.1.0", "freebsd", "amd64", "", true},
		{"../../evil", "linux", "amd64", "", true},
		{"v0.1.0/../../evil", "linux", "amd64", "", true},
		{`v0.1.0\evil`, "linux", "amd64", "", true},
		{"v0.1.0\x00", "linux", "amd64", "", true},
		{"v0.1.0\n", "linux", "amd64", "", true},
		{"..", "linux", "amd64", "", true},
	}
	for _, tc := range cases {
		got, err := ArchiveName(tc.tag, tc.goos, tc.goarch)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ArchiveName(%q,%q,%q) expected error, got %q", tc.tag, tc.goos, tc.goarch, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ArchiveName(%q,%q,%q) unexpected error: %v", tc.tag, tc.goos, tc.goarch, err)
		}
		if got != tc.want {
			t.Fatalf("ArchiveName(%q,%q,%q) = %q, want %q", tc.tag, tc.goos, tc.goarch, got, tc.want)
		}
	}
}

func TestSemverParseAndCompare(t *testing.T) {
	v1, ok := ParseSemver("v0.1.0")
	if !ok {
		t.Fatal("expected v0.1.0 to parse")
	}
	v1NoV, ok := ParseSemver("0.1.0")
	if !ok || CompareSemver(v1, v1NoV) != 0 {
		t.Fatal("expected v0.1.0 == 0.1.0")
	}
	rc2, ok := ParseSemver("v0.1.0-rc.2")
	if !ok {
		t.Fatal("expected v0.1.0-rc.2 to parse")
	}
	rc10, ok := ParseSemver("v0.1.0-rc.10")
	if !ok {
		t.Fatal("expected v0.1.0-rc.10 to parse")
	}
	if CompareSemver(rc2, rc10) >= 0 {
		t.Fatalf("expected rc.2 < rc.10")
	}
	if CompareSemver(rc10, v1) >= 0 {
		t.Fatalf("expected v0.1.0-rc.10 < v0.1.0")
	}
	for _, devVer := range []string{
		"dev", "none", "abc1234", "",
		"v0.1.0-dirty", "v0.1.0-rc1-dirty",
		"v0.1.0-3-g952dee7", "v0.1.0-rc1-3-g952dee7",
		"v01.0.0", "v0.1.0-01", "v0.1.0-rc.01",
		"v0.1.0+bad$meta", "v0.1.0-rc_1",
	} {
		if _, ok := ParseSemver(devVer); ok {
			t.Fatalf("expected %q to be treated as non-semver dev version", devVer)
		}
		if IsNewerSemver(devVer, "v0.2.0") {
			t.Fatalf("expected IsNewerSemver(%q, v0.2.0) = false", devVer)
		}
	}
	if !IsNewerSemver("v0.1.0", "v0.2.0") || IsNewerSemver("v0.2.0", "v0.1.0") {
		t.Fatal("expected IsNewerSemver(v0.1.0, v0.2.0)=true and reverse=false")
	}
}

func TestHostPinningAndRedirectRejection(t *testing.T) {
	ctx := context.Background()

	// 1. Reject untrusted initial API host.
	_, err := Check(ctx, Options{
		CurrentVersion: "v0.1.0",
		GOOS:           "linux",
		GOARCH:         "amd64",
		Location:       &InstallLocation{TargetPath: "/tmp/opskit"},
		apiBaseURL:     "https://evil.example.com",
	})
	if !errors.Is(err, ErrUntrustedHost) {
		t.Fatalf("expected ErrUntrustedHost for evil host, got %v", err)
	}

	// 2. Reject non-HTTPS scheme in production mode.
	_, err = Check(ctx, Options{
		CurrentVersion: "v0.1.0",
		GOOS:           "linux",
		GOARCH:         "amd64",
		Location:       &InstallLocation{TargetPath: "/tmp/opskit"},
		apiBaseURL:     "http://api.github.com",
	})
	if !errors.Is(err, ErrUntrustedHost) {
		t.Fatalf("expected ErrUntrustedHost for http scheme, got %v", err)
	}

	// 2b. Reject explicit non-default port in production mode.
	_, err = Check(ctx, Options{
		CurrentVersion: "v0.1.0",
		GOOS:           "linux",
		GOARCH:         "amd64",
		Location:       &InstallLocation{TargetPath: "/tmp/opskit"},
		apiBaseURL:     "https://api.github.com:8443",
	})
	if !errors.Is(err, ErrUntrustedHost) {
		t.Fatalf("expected ErrUntrustedHost for explicit :8443 port, got %v", err)
	}
	if err := ValidatePinnedHostURL("https://api.github.com:8443/repos/hive-controls/ops-kit/releases/latest", defaultAllowedHosts, false); !errors.Is(err, ErrUntrustedHost) {
		t.Fatalf("expected ValidatePinnedHostURL ErrUntrustedHost for :8443, got %v", err)
	}

	// 3. Reject redirect to unpinned host or explicit port.
	for _, badTarget := range []string{
		"https://evil.example.com/payload",
		"https://objects.githubusercontent.com:8443/payload",
		"https://release-assets.githubusercontent.com:8443/payload",
	} {
		badRedirectTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "api.github.com" {
				return &http.Response{
					StatusCode: http.StatusFound,
					Header:     http.Header{"Location": []string{badTarget}},
					Body:       io.NopCloser(strings.NewReader("")),
					Request:    r,
				}, nil
			}
			return nil, fmt.Errorf("unexpected request to unpinned host %s", r.URL.Host)
		})
		_, err = Check(ctx, Options{
			CurrentVersion: "v0.1.0",
			GOOS:           "linux",
			GOARCH:         "amd64",
			Location:       &InstallLocation{TargetPath: "/tmp/opskit"},
			transport:      badRedirectTransport,
		})
		if !errors.Is(err, ErrUntrustedHost) {
			t.Fatalf("expected ErrUntrustedHost on redirect to %q, got %v", badTarget, err)
		}
	}

	// 4. Allow redirect from api.github.com -> objects.githubusercontent.com and strip Authorization.
	var sawAuthOnAPI, sawAuthOnObjects bool
	archiveBytes := buildTarGz(t, []tarEntry{{name: "opskit", body: []byte("newbin")}})
	archiveName := "opskit_0.2.0_linux_amd64.tar.gz"
	checksumsTxt := fmt.Sprintf("%s  %s\n", sha256Hex(archiveBytes), archiveName)
	relJSON, _ := json.Marshal(Release{
		TagName: "v0.2.0",
		Body:    "Release notes",
		Assets: []ReleaseAsset{
			{
				Name:               "checksums.txt",
				URL:                "https://api.github.com/repos/hive-controls/ops-kit/releases/assets/1",
				BrowserDownloadURL: "https://github.com/hive-controls/ops-kit/releases/download/v0.2.0/checksums.txt",
			},
			{
				Name:               archiveName,
				URL:                "https://api.github.com/repos/hive-controls/ops-kit/releases/assets/2",
				BrowserDownloadURL: "https://github.com/hive-controls/ops-kit/releases/download/v0.2.0/" + archiveName,
			},
		},
	})

	goodTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "api.github.com" && strings.HasSuffix(r.URL.Path, "/releases/latest"):
			sawAuthOnAPI = r.Header.Get("Authorization") != ""
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(relJSON)),
				Request:    r,
			}, nil
		case r.URL.Host == "api.github.com" && strings.HasSuffix(r.URL.Path, "/assets/1"):
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(checksumsTxt)),
				Request:    r,
			}, nil
		case r.URL.Host == "api.github.com" && strings.HasSuffix(r.URL.Path, "/assets/2"):
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://objects.githubusercontent.com/signed-archive"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		case r.URL.Host == "objects.githubusercontent.com":
			sawAuthOnObjects = r.Header.Get("Authorization") != ""
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(archiveBytes)),
				Request:    r,
			}, nil
		default:
			return nil, fmt.Errorf("unexpected URL %s", r.URL.String())
		}
	})

	tmpBin := filepath.Join(t.TempDir(), "opskit")
	if err := os.WriteFile(tmpBin, []byte("oldbin"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := Apply(ctx, Options{
		CurrentVersion: "v0.1.0",
		Token:          "test-placeholder-token",
		GOOS:           "linux",
		GOARCH:         "amd64",
		Location:       &InstallLocation{TargetPath: tmpBin},
		transport:      goodTransport,
		swapFn:         func(staged, target string) error { return os.Rename(staged, target) },
		execChild:      func(_ context.Context, _ string, _ string, _ ...string) ([]byte, error) { return []byte("ok"), nil },
	})
	if err != nil {
		t.Fatalf("Apply with pinned redirect failed: %v", err)
	}
	if !res.Applied || !sawAuthOnAPI || sawAuthOnObjects {
		t.Fatalf("unexpected auth/apply state: applied=%t sawAuthOnAPI=%t sawAuthOnObjects=%t", res.Applied, sawAuthOnAPI, sawAuthOnObjects)
	}

	// 5. Allow redirect from api.github.com -> release-assets.githubusercontent.com and strip Authorization.
	var sawAuthOnAPI2, sawAuthOnReleaseAssets bool
	releaseAssetsTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.URL.Host == "api.github.com" && strings.HasSuffix(r.URL.Path, "/releases/latest"):
			sawAuthOnAPI2 = r.Header.Get("Authorization") != ""
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(relJSON)),
				Request:    r,
			}, nil
		case r.URL.Host == "api.github.com" && strings.HasSuffix(r.URL.Path, "/assets/1"):
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://release-assets.githubusercontent.com/checksums.txt"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		case r.URL.Host == "api.github.com" && strings.HasSuffix(r.URL.Path, "/assets/2"):
			return &http.Response{
				StatusCode: http.StatusFound,
				Header:     http.Header{"Location": []string{"https://release-assets.githubusercontent.com/github-production-release-asset/signed-archive"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Request:    r,
			}, nil
		case r.URL.Host == "release-assets.githubusercontent.com":
			if r.Header.Get("Authorization") != "" {
				sawAuthOnReleaseAssets = true
			}
			body := archiveBytes
			if strings.HasSuffix(r.URL.Path, "/checksums.txt") {
				body = []byte(checksumsTxt)
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(body)),
				Request:    r,
			}, nil
		default:
			return nil, fmt.Errorf("unexpected URL %s", r.URL.String())
		}
	})

	tmpBin2 := filepath.Join(t.TempDir(), "opskit")
	if err := os.WriteFile(tmpBin2, []byte("oldbin"), 0o755); err != nil {
		t.Fatal(err)
	}
	res2, err := Apply(ctx, Options{
		CurrentVersion: "v0.1.0",
		Token:          "test-placeholder-token",
		GOOS:           "linux",
		GOARCH:         "amd64",
		Location:       &InstallLocation{TargetPath: tmpBin2},
		transport:      releaseAssetsTransport,
		swapFn:         func(staged, target string) error { return os.Rename(staged, target) },
		execChild:      func(_ context.Context, _ string, _ string, _ ...string) ([]byte, error) { return []byte("ok"), nil },
	})
	if err != nil {
		t.Fatalf("Apply with release-assets.githubusercontent.com redirect failed: %v", err)
	}
	if !res2.Applied || !sawAuthOnAPI2 || sawAuthOnReleaseAssets {
		t.Fatalf("unexpected auth/apply state for release-assets: applied=%t sawAuthOnAPI=%t sawAuthOnReleaseAssets=%t", res2.Applied, sawAuthOnAPI2, sawAuthOnReleaseAssets)
	}
}

func TestBadChecksumRejectedBeforeExtraction(t *testing.T) {
	archiveName := "opskit_0.2.0_linux_amd64.tar.gz"
	// Deliberately invalid gzip/tar bytes: if extractor ran, it would return gzip error instead of ErrChecksumMismatch.
	corruptPayload := []byte("not-a-valid-gzip-archive-should-never-reach-extractor")
	wrongDigest := strings.Repeat("a", 64)
	checksumsTxt := fmt.Sprintf("%s  %s\n", wrongDigest, archiveName)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/hive-controls/ops-kit/releases/latest":
			_ = json.NewEncoder(w).Encode(Release{
				TagName: "v0.2.0",
				Assets: []ReleaseAsset{
					{Name: "checksums.txt", BrowserDownloadURL: "https://github.com/dl/checksums.txt"},
					{Name: archiveName, BrowserDownloadURL: "https://github.com/dl/" + archiveName},
				},
			})
		case "/dl/checksums.txt":
			_, _ = io.WriteString(w, checksumsTxt)
		case "/dl/" + archiveName:
			_, _ = w.Write(corruptPayload)
		default:
			http.NotFound(w, r)
		}
	})

	tmpBin := filepath.Join(t.TempDir(), "opskit")
	if err := os.WriteFile(tmpBin, []byte("original-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := Apply(context.Background(), Options{
		CurrentVersion: "v0.1.0",
		GOOS:           "linux",
		GOARCH:         "amd64",
		Location:       &InstallLocation{TargetPath: tmpBin},
		transport:      handlerTransport(handler),
	})
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("expected ErrChecksumMismatch before extraction, got %v", err)
	}
	got, _ := os.ReadFile(tmpBin)
	if string(got) != "original-binary" {
		t.Fatalf("target binary mutated after checksum failure: %q", string(got))
	}
}

func TestExtractHardeningTarAndZip(t *testing.T) {
	stageDir := t.TempDir()

	// 1. Valid tar.gz with foreign files, directories, and foreign symlink -> extracts ONLY opskit.
	tarData := buildTarGz(t, []tarEntry{
		{name: "docs/", typeflag: tar.TypeDir},
		{name: "README.md", body: []byte("readme")},
		{name: "LICENSE", body: []byte("mit")},
		{name: "evil-link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
		{name: "opskit", body: []byte("valid-unix-binary")},
	})
	tarFile := filepath.Join(t.TempDir(), "opskit_0.1.0_linux_amd64.tar.gz")
	if err := os.WriteFile(tarFile, tarData, 0o600); err != nil {
		t.Fatal(err)
	}
	staged, err := ExtractBinaryFromArchive(tarFile, stageDir, "linux", DefaultMaxBinaryBytes)
	if err != nil {
		t.Fatalf("ExtractBinaryFromArchive tar.gz: %v", err)
	}
	defer func() { _ = os.Remove(staged) }()
	b, _ := os.ReadFile(staged)
	if string(b) != "valid-unix-binary" {
		t.Fatalf("unexpected extracted binary: %q", string(b))
	}

	// 2. Zip-Slip traversal entry rejected.
	slipTar := buildTarGz(t, []tarEntry{
		{name: "../../opskit", body: []byte("pwned")},
	})
	slipFile := filepath.Join(t.TempDir(), "slip.tar.gz")
	_ = os.WriteFile(slipFile, slipTar, 0o600)
	if _, err := ExtractBinaryFromArchive(slipFile, stageDir, "linux", DefaultMaxBinaryBytes); !errors.Is(err, ErrUnsafeArchivePath) {
		t.Fatalf("expected ErrUnsafeArchivePath for tar traversal, got %v", err)
	}

	// 3. Symlink and hardlink named opskit rejected.
	symTar := buildTarGz(t, []tarEntry{
		{name: "opskit", typeflag: tar.TypeSymlink, linkname: "/bin/sh"},
	})
	symFile := filepath.Join(t.TempDir(), "sym.tar.gz")
	_ = os.WriteFile(symFile, symTar, 0o600)
	if _, err := ExtractBinaryFromArchive(symFile, stageDir, "linux", DefaultMaxBinaryBytes); !errors.Is(err, ErrNonRegularBinary) {
		t.Fatalf("expected ErrNonRegularBinary for symlink binary, got %v", err)
	}

	hardlinkTar := buildTarGz(t, []tarEntry{
		{name: "opskit", typeflag: tar.TypeLink, linkname: "/bin/sh"},
	})
	hardlinkFile := filepath.Join(t.TempDir(), "hardlink.tar.gz")
	_ = os.WriteFile(hardlinkFile, hardlinkTar, 0o600)
	if _, err := ExtractBinaryFromArchive(hardlinkFile, stageDir, "linux", DefaultMaxBinaryBytes); !errors.Is(err, ErrNonRegularBinary) {
		t.Fatalf("expected ErrNonRegularBinary for tar.TypeLink hardlink binary, got %v", err)
	}

	// 3b. Duplicate opskit entry in tar.gz rejected.
	dupTar := buildTarGz(t, []tarEntry{
		{name: "opskit", body: []byte("first")},
		{name: "./opskit", body: []byte("second")},
	})
	dupTarFile := filepath.Join(t.TempDir(), "dup.tar.gz")
	_ = os.WriteFile(dupTarFile, dupTar, 0o600)
	if _, err := ExtractBinaryFromArchive(dupTarFile, stageDir, "linux", DefaultMaxBinaryBytes); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate entry error for tar.gz, got %v", err)
	}

	// 4. Size cap enforced via io.LimitReader.
	bigTar := buildTarGz(t, []tarEntry{
		{name: "opskit", body: bytes.Repeat([]byte("A"), 256)},
	})
	bigFile := filepath.Join(t.TempDir(), "big.tar.gz")
	_ = os.WriteFile(bigFile, bigTar, 0o600)
	if _, err := ExtractBinaryFromArchive(bigFile, stageDir, "linux", 100); !errors.Is(err, ErrBinaryTooLarge) {
		t.Fatalf("expected ErrBinaryTooLarge, got %v", err)
	}

	// 5. Windows .zip extraction: valid + Zip-Slip + symlink rejection.
	zipData := buildZip(t, []zipEntry{
		{name: "README.md", body: []byte("docs")},
		{name: "opskit.exe", body: []byte("valid-win-exe")},
	})
	zipFile := filepath.Join(t.TempDir(), "opskit_0.1.0_windows_amd64.zip")
	_ = os.WriteFile(zipFile, zipData, 0o600)
	winStaged, err := ExtractBinaryFromArchive(zipFile, stageDir, "windows", DefaultMaxBinaryBytes)
	if err != nil {
		t.Fatalf("ExtractBinaryFromArchive zip: %v", err)
	}
	defer func() { _ = os.Remove(winStaged) }()
	wb, _ := os.ReadFile(winStaged)
	if string(wb) != "valid-win-exe" {
		t.Fatalf("unexpected windows binary: %q", string(wb))
	}

	slipZip := buildZip(t, []zipEntry{{name: `..\evil\opskit.exe`, body: []byte("bad")}})
	slipZipFile := filepath.Join(t.TempDir(), "slip.zip")
	_ = os.WriteFile(slipZipFile, slipZip, 0o600)
	if _, err := ExtractBinaryFromArchive(slipZipFile, stageDir, "windows", DefaultMaxBinaryBytes); !errors.Is(err, ErrUnsafeArchivePath) {
		t.Fatalf("expected ErrUnsafeArchivePath for zip traversal, got %v", err)
	}

	symZip := buildZip(t, []zipEntry{{name: "opskit.exe", body: []byte("target"), mode: os.ModeSymlink | 0o777}})
	symZipFile := filepath.Join(t.TempDir(), "sym.zip")
	_ = os.WriteFile(symZipFile, symZip, 0o600)
	if _, err := ExtractBinaryFromArchive(symZipFile, stageDir, "windows", DefaultMaxBinaryBytes); !errors.Is(err, ErrNonRegularBinary) {
		t.Fatalf("expected ErrNonRegularBinary for zip symlink, got %v", err)
	}

	// 6. Windows drive-qualified zip entry and duplicate zip entry rejected.
	for _, driveEntry := range []string{`C:\opskit.exe`, `C:opskit.exe`} {
		driveZip := buildZip(t, []zipEntry{{name: driveEntry, body: []byte("bad")}})
		driveZipFile := filepath.Join(t.TempDir(), "drive.zip")
		_ = os.WriteFile(driveZipFile, driveZip, 0o600)
		if _, err := ExtractBinaryFromArchive(driveZipFile, stageDir, "windows", DefaultMaxBinaryBytes); !errors.Is(err, ErrUnsafeArchivePath) {
			t.Fatalf("expected ErrUnsafeArchivePath for drive-qualified zip entry %q, got %v", driveEntry, err)
		}
	}

	dupZip := buildZip(t, []zipEntry{
		{name: "opskit.exe", body: []byte("first")},
		{name: "./opskit.exe", body: []byte("second")},
	})
	dupZipFile := filepath.Join(t.TempDir(), "dup.zip")
	_ = os.WriteFile(dupZipFile, dupZip, 0o600)
	if _, err := ExtractBinaryFromArchive(dupZipFile, stageDir, "windows", DefaultMaxBinaryBytes); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected duplicate entry error for zip, got %v", err)
	}
}

func TestPackageManagerGuard(t *testing.T) {
	// Unresolved Homebrew path.
	loc, err := InspectInstallLocation(LocationOptions{
		Args0:        "/opt/homebrew/bin/opskit",
		Executable:   func() (string, error) { return "/opt/homebrew/bin/opskit", nil },
		EvalSymlinks: func(p string) (string, error) { return p, nil },
	})
	if err != nil || loc.ManagedBy != PkgMgrHomebrew || loc.Advice != "brew upgrade opskit" {
		t.Fatalf("expected homebrew detection on unresolved path, got %+v err=%v", loc, err)
	}

	// Symlink-resolved Homebrew Cellar path when invoked via generic /usr/local/bin/opskit.
	loc, err = InspectInstallLocation(LocationOptions{
		Args0:      "opskit",
		LookPath:   func(string) (string, error) { return "/usr/local/bin/opskit", nil },
		Executable: func() (string, error) { return "/usr/local/bin/opskit", nil },
		EvalSymlinks: func(p string) (string, error) {
			return "/usr/local/Cellar/opskit/0.1.0/bin/opskit", nil
		},
	})
	if err != nil || loc.ManagedBy != PkgMgrHomebrew {
		t.Fatalf("expected homebrew detection via EvalSymlinks, got %+v err=%v", loc, err)
	}

	// Linuxbrew path.
	if mgr, _ := DetectPackageManagerForPaths("/home/example/.linuxbrew/bin/opskit"); mgr != PkgMgrHomebrew {
		t.Fatalf("expected linuxbrew detection, got %q", mgr)
	}

	// Scoop path (Windows backslash and slash).
	loc, err = InspectInstallLocation(LocationOptions{
		Args0:        `C:\Users\example\scoop\shims\opskit.exe`,
		Executable:   func() (string, error) { return `C:\Users\example\scoop\apps\opskit\current\opskit.exe`, nil },
		EvalSymlinks: func(p string) (string, error) { return p, nil },
	})
	if err != nil || loc.ManagedBy != PkgMgrScoop || loc.Advice != "scoop update opskit" {
		t.Fatalf("expected scoop detection, got %+v err=%v", loc, err)
	}

	// Apply refuses self-overwrite for managed install without network access.
	_, err = Apply(context.Background(), Options{
		CurrentVersion: "v0.1.0",
		Location:       &loc,
	})
	if !errors.Is(err, ErrPackageManagerManaged) {
		t.Fatalf("expected ErrPackageManagerManaged, got %v", err)
	}
}

func TestDowngradePrereleaseAndDevGuards(t *testing.T) {
	var releaseList []Release
	latestRelease := Release{TagName: "v0.1.0"}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/hive-controls/ops-kit/releases/latest":
			_ = json.NewEncoder(w).Encode(latestRelease)
		case "/repos/hive-controls/ops-kit/releases":
			_ = json.NewEncoder(w).Encode(releaseList)
		case "/repos/hive-controls/ops-kit/releases/tags/v0.1.0":
			_ = json.NewEncoder(w).Encode(Release{TagName: "v0.1.0"})
		default:
			http.NotFound(w, r)
		}
	})

	baseOpts := Options{
		GOOS:      "linux",
		GOARCH:    "amd64",
		Location:  &InstallLocation{TargetPath: filepath.Join(t.TempDir(), "opskit")},
		transport: handlerTransport(handler),
	}

	// 1. Silent downgrade refused.
	opts := baseOpts
	opts.CurrentVersion = "v0.2.0"
	chk, err := Check(context.Background(), opts)
	if err != nil || chk.UpdateAvailable || !chk.DowngradeBlocked {
		t.Fatalf("expected DowngradeBlocked in Check, got %+v err=%v", chk, err)
	}
	if _, err := Apply(context.Background(), opts); !errors.Is(err, ErrDowngradeRefused) {
		t.Fatalf("expected ErrDowngradeRefused in Apply, got %v", err)
	}

	// 2. Implicit prerelease refused.
	latestRelease = Release{TagName: "v0.2.0-rc1", Prerelease: true}
	opts.CurrentVersion = "v0.1.0"
	chkPre, err := Check(context.Background(), opts)
	if !errors.Is(err, ErrPrereleaseRefused) || !chkPre.PrereleaseBlocked {
		t.Fatalf("expected ErrPrereleaseRefused with PrereleaseBlocked=true, got chk=%+v err=%v", chkPre, err)
	}

	// 3. --pre picks highest prerelease.
	releaseList = []Release{
		{TagName: "v0.1.0"},
		{TagName: "v0.2.0-rc1", Prerelease: true},
		{TagName: "v0.2.0-rc2", Prerelease: true},
	}
	opts.IncludePre = true
	chk, err = Check(context.Background(), opts)
	if err != nil || !chk.UpdateAvailable || chk.TargetVersion != "v0.2.0-rc2" || !chk.IsPrerelease {
		t.Fatalf("expected v0.2.0-rc2 with --pre, got %+v err=%v", chk, err)
	}

	// 4. "dev", "-dirty", and git-describe current versions report CurrentIsDev=true.
	latestRelease = Release{TagName: "v0.1.0"}
	opts.IncludePre = false
	for _, devCur := range []string{"dev", "v0.1.0-dirty", "v0.1.0-3-g952dee7"} {
		opts.CurrentVersion = devCur
		chk, err = Check(context.Background(), opts)
		if err != nil || !chk.CurrentIsDev || !chk.UpdateAvailable {
			t.Fatalf("expected CurrentIsDev=true UpdateAvailable=true for %q, got %+v err=%v", devCur, chk, err)
		}
	}
}

func TestApplyWithCheckSingleGitHubAPICall(t *testing.T) {
	dir := t.TempDir()
	targetBin := filepath.Join(dir, "opskit")
	if err := os.WriteFile(targetBin, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	archiveName := "opskit_0.2.0_linux_amd64.tar.gz"
	archiveBytes := buildTarGz(t, []tarEntry{{name: "opskit", body: []byte("new-binary-v0.2.0")}})
	checksumsTxt := fmt.Sprintf("%s  %s\n", sha256Hex(archiveBytes), archiveName)

	var releaseAPICalls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/hive-controls/ops-kit/releases/latest":
			releaseAPICalls.Add(1)
			_ = json.NewEncoder(w).Encode(Release{
				TagName: "v0.2.0",
				Assets: []ReleaseAsset{
					{Name: "checksums.txt", BrowserDownloadURL: "https://github.com/dl/checksums.txt"},
					{Name: archiveName, BrowserDownloadURL: "https://github.com/dl/" + archiveName},
				},
			})
		case "/dl/checksums.txt":
			_, _ = io.WriteString(w, checksumsTxt)
		case "/dl/" + archiveName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	})

	opts := Options{
		CurrentVersion: "v0.1.0",
		GOOS:           "linux",
		GOARCH:         "amd64",
		WorkDir:        dir,
		Location:       &InstallLocation{TargetPath: targetBin},
		transport:      handlerTransport(handler),
		swapFn:         func(staged, target string) error { return os.Rename(staged, target) },
		execChild:      func(_ context.Context, _ string, _ string, _ ...string) ([]byte, error) { return []byte("ok"), nil },
	}
	chk, err := Check(context.Background(), opts)
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	res, err := ApplyWithCheck(context.Background(), opts, chk)
	if err != nil || !res.Applied {
		t.Fatalf("ApplyWithCheck failed: res=%+v err=%v", res, err)
	}
	if got := releaseAPICalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 GitHub Releases API call across Check+ApplyWithCheck, got %d", got)
	}
}

func TestAtomicSwapAndPostUpgradeExec(t *testing.T) {
	dir := t.TempDir()
	targetBin := filepath.Join(dir, "opskit")
	if err := os.WriteFile(targetBin, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	archiveName := "opskit_0.2.0_linux_amd64.tar.gz"
	archiveBytes := buildTarGz(t, []tarEntry{{name: "opskit", body: []byte("new-binary-v0.2.0")}})
	checksumsTxt := fmt.Sprintf("%s  %s\n", sha256Hex(archiveBytes), archiveName)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/hive-controls/ops-kit/releases/latest":
			_ = json.NewEncoder(w).Encode(Release{
				TagName: "v0.2.0",
				Body:    "Added upgrade command",
				Assets: []ReleaseAsset{
					{Name: "checksums.txt", BrowserDownloadURL: "https://github.com/dl/checksums.txt"},
					{Name: archiveName, BrowserDownloadURL: "https://github.com/dl/" + archiveName},
				},
			})
		case "/dl/checksums.txt":
			_, _ = io.WriteString(w, checksumsTxt)
		case "/dl/" + archiveName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	})

	var calls []string
	res, err := Apply(context.Background(), Options{
		CurrentVersion: "v0.1.0",
		GOOS:           "linux",
		GOARCH:         "amd64",
		WorkDir:        dir,
		Location:       &InstallLocation{TargetPath: targetBin},
		transport:      handlerTransport(handler),
		swapFn:         func(staged, target string) error { return os.Rename(staged, target) },
		execChild: func(_ context.Context, workDir, bin string, args ...string) ([]byte, error) {
			if bin != targetBin || workDir != dir {
				return nil, fmt.Errorf("unexpected child exec bin=%s workDir=%s", bin, workDir)
			}
			calls = append(calls, strings.Join(args, " "))
			if args[0] == "daemon" {
				return []byte("Restarted daemon service"), nil
			}
			return []byte("sync complete"), nil
		},
	})
	if err != nil {
		t.Fatalf("Apply failed: %v", err)
	}
	if !res.Applied || !res.DaemonRestarted {
		t.Fatalf("expected Applied=true and DaemonRestarted=true, got %+v", res)
	}
	gotBin, _ := os.ReadFile(targetBin)
	if string(gotBin) != "new-binary-v0.2.0" {
		t.Fatalf("unexpected target binary content: %q", string(gotBin))
	}
	if strings.Join(calls, "|") != "daemon restart --if-installed|sync" {
		t.Fatalf("unexpected post-upgrade child exec sequence: %v", calls)
	}
}

func TestWindowsSwapDanceAndRollback(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "opskit.exe")
	staged := filepath.Join(dir, ".opskit-upgrade-1")
	if err := os.WriteFile(target, []byte("old-exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("new-exe"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Failure on second rename triggers rollback to target.
	renameCount := 0
	err := swapBinaryWindowsDance(staged, target, func(src, dst string) error {
		renameCount++
		if renameCount == 2 {
			return errors.New("simulated second rename failure")
		}
		return os.Rename(src, dst)
	})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected rollback error, got %v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old-exe" {
		t.Fatalf("expected rolled-back old-exe, got %q", string(got))
	}

	// Successful swap replaces target and removes .old.
	if err := swapBinaryWindowsDance(staged, target, os.Rename); err != nil {
		t.Fatalf("swapBinaryWindowsDance failed: %v", err)
	}
	got, _ = os.ReadFile(target)
	if string(got) != "new-exe" {
		t.Fatalf("expected new-exe, got %q", string(got))
	}
	if _, err := os.Stat(target + ".old"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected .old to be removed, stat err=%v", err)
	}
}

func TestLatest404ReturnsActionablePrereleaseHint(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/hive-controls/ops-kit/releases/latest":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Not Found"}`)
		case "/repos/hive-controls/ops-kit/releases":
			_ = json.NewEncoder(w).Encode([]Release{
				{TagName: "v0.1.0-rc1", Prerelease: true},
			})
		case "/repos/hive-controls/ops-kit/releases/tags/v0.1.0-rc1":
			_ = json.NewEncoder(w).Encode(Release{
				TagName:    "v0.1.0-rc1",
				Prerelease: true,
			})
		default:
			http.NotFound(w, r)
		}
	})

	baseOpts := Options{
		CurrentVersion: "dev",
		GOOS:           "linux",
		GOARCH:         "amd64",
		Location:       &InstallLocation{TargetPath: filepath.Join(t.TempDir(), "opskit")},
		transport:      handlerTransport(handler),
	}

	// 1. /releases/latest 404 + /releases?per_page=1 200 -> ErrNoReleaseFound with actionable --pre / --version hint.
	_, err := Check(context.Background(), baseOpts)
	if !errors.Is(err, ErrNoReleaseFound) {
		t.Fatalf("expected ErrNoReleaseFound on /releases/latest 404 + /releases 200, got %v", err)
	}
	if !strings.Contains(err.Error(), "--pre") || !strings.Contains(err.Error(), "--version") {
		t.Fatalf("expected actionable --pre/--version hint, got %q", err.Error())
	}

	// 2. /releases/latest 404 + /releases?per_page=1 404 (private/inaccessible repo) -> NOT ErrNoReleaseFound, hints GITHUB_TOKEN/GH_TOKEN.
	private404Handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"Not Found"}`)
	})
	for _, tok := range []string{"", "test-token"} {
		privOpts := baseOpts
		privOpts.Token = tok
		privOpts.transport = handlerTransport(private404Handler)
		_, err = Check(context.Background(), privOpts)
		if err == nil || errors.Is(err, ErrNoReleaseFound) {
			t.Fatalf("token=%q: expected non-ErrNoReleaseFound error on double 404, got %v", tok, err)
		}
		if !strings.Contains(err.Error(), "GITHUB_TOKEN") || !strings.Contains(err.Error(), "GH_TOKEN") {
			t.Fatalf("token=%q: expected GITHUB_TOKEN/GH_TOKEN hint on private-repo 404, got %q", tok, err.Error())
		}
	}

	// 3. /releases/latest 404 + /releases?per_page=1 403 -> surfaces HTTP 403 honestly, not ErrNoReleaseFound.
	probe403Handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/hive-controls/ops-kit/releases/latest" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"message":"Not Found"}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"message":"rate limit exceeded"}`)
	})
	probe403Opts := baseOpts
	probe403Opts.transport = handlerTransport(probe403Handler)
	_, err = Check(context.Background(), probe403Opts)
	if err == nil || errors.Is(err, ErrNoReleaseFound) || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("expected HTTP 403 from probe without ErrNoReleaseFound, got %v", err)
	}

	// 4. --pre still resolves the prerelease cleanly.
	preOpts := baseOpts
	preOpts.IncludePre = true
	chkPre, err := Check(context.Background(), preOpts)
	if err != nil || chkPre.TargetVersion != "v0.1.0-rc1" || !chkPre.IsPrerelease {
		t.Fatalf("expected --pre to resolve v0.1.0-rc1, got chk=%+v err=%v", chkPre, err)
	}

	// 5. Explicit --version still resolves the prerelease tag cleanly.
	verOpts := baseOpts
	verOpts.TargetVersion = "v0.1.0-rc1"
	chkVer, err := Check(context.Background(), verOpts)
	if err != nil || chkVer.TargetVersion != "v0.1.0-rc1" || !chkVer.IsPrerelease {
		t.Fatalf("expected --version to resolve v0.1.0-rc1, got chk=%+v err=%v", chkVer, err)
	}

	// 6. Non-404 status on /releases/latest still returns the raw HTTP error, not ErrNoReleaseFound.
	err500Opts := baseOpts
	err500Opts.transport = handlerTransport(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"message":"boom"}`)
	}))
	_, err = Check(context.Background(), err500Opts)
	if err == nil || errors.Is(err, ErrNoReleaseFound) || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("expected HTTP 500 error without ErrNoReleaseFound, got %v", err)
	}
}

func TestIsReleaseBuild(t *testing.T) {
	for v, want := range map[string]bool{
		"v0.1.0": true, "0.1.0": true, "v0.1.0-rc1": true, "v1.2.3-rc.1+meta": true,
		"": false, "dev": false, "none": false, "283bfbd": false,
		"v0.1.0-rc1-4-g283bfbd": false, "v0.1.0-4-g283bfbd": false, "v0.1.0-dirty": false, "v0.1.0-rc1-dirty": false,
		// GoReleaser snapshot stamps (.goreleaser.yaml snapshot.version_template).
		"0.1.0-rc1-SNAPSHOT-283bfbd": false, "0.1.1-SNAPSHOT-283bfbd": false, "0.0.0-SNAPSHOT-none": false,
		"v0.1.0-rc.SNAPSHOT.1": false, "v0.1.0-rc1-SNAPSHOTS": true,
	} {
		if got := IsReleaseBuild(v); got != want {
			t.Errorf("IsReleaseBuild(%q) = %t, want %t", v, got, want)
		}
	}
}
