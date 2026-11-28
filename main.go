package main

import (
	"embed"
	"io/fs"
	"log"
	"os"

	"github.com/adedayo/trawl/config/signals"
	"github.com/adedayo/trawl/pkg/event"
	"github.com/adedayo/trawl/pkg/store"
	"github.com/adedayo/trawl/pkg/version"

	// The desktop build is file-backed by definition, so the SQLite backend is
	// linked in to register itself with the store factory. It is imported for
	// that effect alone; the constructor is never named here.
	_ "github.com/adedayo/trawl/pkg/store/sqlite"

	"github.com/wailsapp/wails/v3/pkg/application"
)

//go:embed all:app/dist/trawl-app/browser
var assets embed.FS

func main() {
	// A desktop user cannot read a --version flag, and a support request that
	// begins "the latest one" is not a version. Recording it at startup means
	// the log a user is asked to attach already answers the question.
	build := version.Get()
	log.Printf("Trawl %s (%s)", build.Version, build.Platform)

	// Initialize the store
	//
	// An empty DSN selects the default backend at its default location, which
	// is what a desktop install wants. TRAWL_DB_DSN is honoured so that the
	// desktop app can be pointed at a shared database without a separate
	// build.
	s, err := store.Open(os.Getenv("TRAWL_DB_DSN"))
	if err != nil {
		log.Fatalf("failed to open the store: %v", err)
	}
	defer s.Close()

	// Initialize Event Bus
	eventBus := event.NewMemoryBus()

	// Create application service
	appService, err := NewApp(s, eventBus, signals.RegistryJSON())
	if err != nil {
		log.Fatalf("failed to initialize the application: %v", err)
	}

	distFS, err := fs.Sub(assets, "app/dist/trawl-app/browser")
	if err != nil {
		log.Fatalf("failed to locate embedded frontend assets: %v", err)
	}

	app := application.New(application.Options{
		Name:        "Trawl",
		Description: "Continuous external attack surface monitoring and continuous external control validation.",
		Services: []application.Service{
			application.NewService(appService),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(distFS),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})

	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "Trawl " + build.Version,
		Width:            1280,
		Height:           800,
		BackgroundColour: application.NewRGBA(27, 38, 54, 255),
		URL:              "/",
		Mac: application.MacWindow{
			Backdrop: application.MacBackdropTranslucent,
			TitleBar: application.MacTitleBarDefault,
		},
	})

	if err := app.Run(); err != nil {
		log.Fatal("wails run failed:", err)
	}
}
