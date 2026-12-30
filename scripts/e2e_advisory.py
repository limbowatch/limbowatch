"""The Go module the e2e scripts scan: at BAD, affected by one advisory in limbo; at GOOD, fixed.

When GitHub reviews GHSA, Limbowatch rightly stops reporting it and the scripts fail (as with brotli's
GHSA-c9gr-gmg4-2vqv, FINDINGS F-278). Then pick another from https://limbo.watch/tracker/ (a Go module with one advisory
in limbo, a released fix, and nothing in OSV at either version) and change it here, in
integrations/gitlab/tests/go-sample/go.mod and in the go.mod of the private repo limbowatch/limbowatch-e2e.
"""

MODULE = "github.com/gofiber/storage/etcd/v2"
GHSA = "GHSA-84pv-h72c-jqgx"  # low; published 2026-12-16, in limbo on 2026-12-30 (F-279)
BAD, GOOD = "v2.3.4", "v2.3.5"
GO_MOD = f"module example.com/e2e\n\ngo 1.22\n\nrequire {MODULE} {{v}}\n"
