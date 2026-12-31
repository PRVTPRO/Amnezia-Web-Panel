# Publishing standalone binaries

[README](../README.md) · [Installation](DEPLOYMENT.md#standalone-binaries) · [Build Binaries](../.github/workflows/build.yml) · [Tests](../.github/workflows/test.yml)

## What runs when

| Event | Output |
| --- | --- |
| Push to `main` | The three binaries are Actions artifacts. Docker images are published separately. The `release-tests`, `release-rkn-tests` and `release` jobs are **skipped by design**. |
| Push a version tag such as `vX.Y.Z` | Builds the binaries and runs the full Tests and RKN workflows. Docker publication requires all three jobs to succeed. GitHub Release publication also requires Docker to succeed. |
| Manual run from a branch | Does not attach binaries to a release. It can publish images; it is not a dry run. |

An Actions artifact is not a release asset. A release created manually on GitHub can have a description and source archives but no executable files.

## Release checklist

1. Update `CURRENT_VERSION` in `app.py` to match the intended tag. Merge the reviewed changes and confirm the checks on the exact commit to be released. If branch protection lists obsolete checks by name, update the required checks to match the current workflows.
2. Push a **new** version tag pointing at that commit. Use a semantic version starting with `v`. The workflow runs from the tagged revision, not the latest `main`.
3. In **Actions → Build Binaries**, select the run for that **tag**, not a nearby branch push. Verify Linux, macOS and Windows builds, both test workflows and both Docker variants before checking `release`.
4. **Verify published binaries** reads the release back from GitHub and checks each file's name, upload status and byte count against the build artifacts. Expect `Amnezia-Web-Panel-Linux`, `Amnezia-Web-Panel-macOS` and `Amnezia-Web-Panel-Windows.exe`. To inspect them yourself, run `gh release view <tag> --json tagName,assets --jq '.tagName, (.assets[] | [.name, .size, .state])'` (replace `<tag>` with the actual tag).

## If the assets are missing

- If a job failed, inspect the first failure and any cancelled matrix entries. For transient runner failures, retry the original tag run while its artifacts are available. If artifacts have expired, rerun all jobs for the same tag.
- If a fix requires code, test or workflow changes, rerunning the old tag still uses the old revision. Publish a new patch release instead. Do not move a public tag or attach binaries built from a different commit to it.
- If all prerequisites passed but the upload failed, check the `Publish Release` step, repository Actions permissions and any release immutability rules. Only the release job needs `contents: write`.

## Local verification

Use Python 3.13 in a clean checkout with the [source installation dependencies](DEPLOYMENT.md#from-source). Install Chromium with `python -m playwright install chromium` and run `python -m unittest discover -s tests -v`. Use Node.js for the JavaScript checks. The privileged Linux, Docker and network namespace checks still need the corresponding CI runners.

For a local bundle, install PyInstaller in the same environment, use the matching platform command from the build workflow, then run `python scripts/check_pyinstaller_archive.py dist/<binary-name>`. A successful local build verifies only its own platform.
