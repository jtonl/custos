package fingerprint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFingerprintNeverExposesValues(t *testing.T) {
	dir := t.TempDir()
	secretVal := "Sup3r$ecret(With;Bash!Chars)"

	t.Run("systemd env file with bash-hostile characters", func(t *testing.T) {
		p := filepath.Join(dir, "service.env")
		content := "# comment\nAPI_KEY=alpha123\nACCOUNT_PASSWORD=" + secretVal + "\n"
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		entries, err := File(p)
		if err != nil {
			t.Fatalf("File: %v", err)
		}
		if len(entries) != 2 {
			t.Fatalf("expected 2 entries, got %d", len(entries))
		}
		if entries[0].Key != "ACCOUNT_PASSWORD" || entries[1].Key != "API_KEY" {
			t.Fatalf("unexpected keys: %+v", entries)
		}
		if entries[0].Length != len(secretVal) || len(entries[0].SHA256) != 12 {
			t.Fatalf("unexpected fingerprint entry: %+v", entries[0])
		}
		for _, e := range entries {
			if strings.Contains(e.SHA256, secretVal) || strings.Contains(e.Key, secretVal) {
				t.Fatalf("secret leaked in entry: %+v", e)
			}
		}
	})

	t.Run("json credentials file matches env hash for same secret", func(t *testing.T) {
		envPath := filepath.Join(dir, "a.env")
		jsonPath := filepath.Join(dir, "b.json")
		_ = os.WriteFile(envPath, []byte("PASSWORD="+secretVal+"\n"), 0o600)
		_ = os.WriteFile(jsonPath, []byte(`{"PASSWORD":"`+secretVal+`"}`), 0o600)

		e1, err := File(envPath)
		if err != nil {
			t.Fatal(err)
		}
		e2, err := File(jsonPath)
		if err != nil {
			t.Fatal(err)
		}
		if e1[0].SHA256 != e2[0].SHA256 {
			t.Fatalf("expected matching hashes across formats: %s vs %s", e1[0].SHA256, e2[0].SHA256)
		}
	})

	t.Run("invalid JSON error never echoes secret content", func(t *testing.T) {
		p := filepath.Join(dir, "broken.json")
		_ = os.WriteFile(p, []byte(`{"PASSWORD": "`+secretVal), 0o600)
		_, err := File(p)
		if err == nil {
			t.Fatal("expected error for broken JSON")
		}
		if strings.Contains(err.Error(), secretVal) {
			t.Fatalf("error message leaked secret: %v", err)
		}
	})
}
