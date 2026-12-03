package smoke

import (
	"os"
	"testing"

	. "github.com/onsi/ginkgo/v2"
)

func TestSmoke(t *testing.T) { RunSpecs(t, "UX-01 live smoke") }

var attempts int

var _ = Describe("synthetic report", func() {
	It("records the configured result", func() {
		attempts++
		switch os.Getenv("SMOKE_CASE") {
		case "plain":
		case "recovery":
			if attempts == 1 {
				Fail("synthetic first-attempt failure")
			}
		case "rerun":
			if os.Getenv("GITHUB_RUN_ATTEMPT") == "1" {
				Fail("synthetic failure in the first workflow attempt")
			}
		default:
			Fail("unknown smoke case")
		}
	})
})
