# UX-01 downstream smoke

This PR intentionally fails the `rerun` lane in workflow attempt 1. Re-run all jobs to verify attempt 2 passes without an in-job retry. The separate `recovery` lane reports one Ginkgo retry in each attempt; `plain` passes without a recorded retry. The only workflow in this branch runs these three small tests and does not create clusters or post comments.
