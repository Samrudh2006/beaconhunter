# The one workflow step the guard profile is waiting for

**Status: not applied.** `scripts/check_all.py --profile ci` exists and is tested; nothing in
CI invokes it yet, so the push workflows still cover 12 of the 38 guards this repository
defines. The reason is mechanical, not a decision: the deploy token this lane pushes with can
write the repository but not workflows, and GitHub rejects any push that touches
`.github/workflows/` with *"refusing to allow a Personal Access Token to create or update
workflow .github/workflows/tests.yml without workflow scope"*.

**Where it goes.** `.github/workflows/tests.yml`, in the `guards` job, immediately after the
step named `the numbers on the page match the committed results`:

```yaml
      - name: the whole guard suite, with the four this runner cannot run named and counted
        # Every guard the repository defines, not the handful listed above. The ci profile
        # names each guard that cannot run here - a Chrome binary, the fetched corpus, a
        # network budget - with the route that runs it instead, prints it, and counts it in
        # the verdict line, so this job's green covers the suite rather than a third of it.
        run: python scripts/check_all.py --profile ci
```

**What changes when it lands.** CI invokes 34 of the 38 guards and names the four it cannot
run, each with the route that does:

| Guard | Why not in the build | Runs in |
|---|---|---|
| `scripts/check_route.py` | needs a Chrome binary | post-deploy by hand, `--url` against the deployed demo |
| `scripts/check_declared_console.py` | needs a Chrome binary | post-deploy by hand, beside `check_route.py` |
| `scripts/check_detection_canary.py` | needs the fetched corpus | `nightly.yml`, which caches `/tmp/bh-captures` |
| `scripts/check_readme_render.py` | makes HEAD requests to cited URLs | `nightly.yml`, which runs with network |

The runner refuses an exclusion that names a guard which does not exist - an exemption that
outlives its guard is a hole nobody is checking - and the `ci` profile fails if fewer guards
ran than it has to run, so a silently dropped guard cannot pass as a green.

**Remove this file when the step is applied.** It exists so the step is not re-derived from a
transcript; once the workflow runs it, the file is a record of a past state and should go.
