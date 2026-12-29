package preprocess

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFindGitRepo(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	join := func(parts ...string) string { return filepath.Join(append([]string{base}, parts...)...) }
	for _, d := range []string{
		"repo/.git", "repo/sub", "repo/inner", "plain", "loop/sub",
		"bare/objects", "bare/refs", "locked/sub",
	} {
		if err := os.MkdirAll(join(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"repo/inner/.git", "repo/file", "bare/HEAD"} {
		if err := os.WriteFile(join(f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"link": join("repo", "sub"), "loop/.git": ".git"} {
		if err := os.Symlink(target, join(link)); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name, dir string
		bare      bool
		want      string
		wantErr   bool
	}{
		{"root", join("repo"), false, join("repo"), false},
		{"subdirectory", join("repo", "sub"), false, join("repo"), false},
		{".git file", join("repo", "inner"), false, join("repo", "inner"), false},
		{"directories not created yet", join("repo", "a", "b"), false, join("repo"), false},
		{"below a file", join("repo", "file", "x"), false, join("repo"), false},
		{"through a symlink", join("link"), false, join("repo"), false},
		{"none", join("plain", "a"), false, "", false},
		{"stat error", join("loop", "sub"), false, "", true},
		{"bare, wanted", join("bare", "refs"), true, join("bare"), false},
		{"bare, not wanted", join("bare"), false, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := findGitRepo(tc.dir, tc.bare)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("got %q, %v; want %q, error %v", got, err, tc.want, tc.wantErr)
			}
		})
	}

	t.Run("unreadable parent", func(t *testing.T) {
		if err := os.Chmod(join("locked"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(join("locked"), 0o755) })
		if _, err := os.Stat(join("locked", "sub")); err == nil {
			t.Skip("this user ignores directory permissions, as root does; the stat error case covers the same path")
		}
		if got, err := findGitRepo(join("locked", "sub"), false); err == nil {
			t.Errorf("got %q without an error", got)
		}
	})
}
