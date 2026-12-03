package autosms

import (
	"embed"
	"io/fs"
)

//go:embed web/dashboard.html
var dashboardFS embed.FS

func readDashboardAsset() ([]byte, error) {
	return fs.ReadFile(dashboardFS, "web/dashboard.html")
}
