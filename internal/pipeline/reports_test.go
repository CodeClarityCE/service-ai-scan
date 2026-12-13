package pipeline

import "testing"

func TestLocalPath(t *testing.T) {
	for file, want := range map[string]bool{
		"src/routes/orders.ts":            true,
		"README.md":                       true,
		"":                                false,
		"/etc/passwd":                     false,
		"../../other/repo/blob/main/x.md": false,
		"src/../../x.ts":                  false,
		"src/a`b.ts":                      false,
		"src\\a.ts":                       false,
		"src/a.ts\nmore":                  false,
	} {
		if got := localPath(file); got != want {
			t.Errorf("localPath(%q) = %v, want %v", file, got, want)
		}
	}
}

func TestCheckLocationsNamesEachOutsidePath(t *testing.T) {
	var errs []string
	checkLocations([]Location{
		{File: "src/a.ts", Line: 1},
		{File: "../b.ts", Line: 2},
	}, "sourceToSink", &errs)
	if len(errs) != 1 || errs[0] != "sourceToSink[1].file must be a path inside the repository" {
		t.Fatalf("errors = %q", errs)
	}
}
