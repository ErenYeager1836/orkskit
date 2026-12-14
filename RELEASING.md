# Releasing

Releases go to PyPI through [Trusted Publishing](https://docs.pypi.org/trusted-publishers/), so the repository holds no PyPI token.

## One-time setup

1. On PyPI, open **Your account → Publishing → Add a new pending publisher** and enter:
   - PyPI project name: `orkskit`
   - Owner: `ErenYeager1836`
   - Repository name: `orkskit`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
2. In this repository, open **Settings → Environments → New environment**, name it `pypi`, and optionally add yourself as a required reviewer.

## Each release

1. Set `__version__` in `src/orkskit/__init__.py` and move the `[Unreleased]` notes in `CHANGELOG.md` under the new version.
2. Push to `main` and wait for CI to pass.
3. On GitHub, open **Releases → Draft a new release**, create the tag `vX.Y.Z` on `main`, and publish it.

The `Release` workflow checks that the tag matches `__version__`, builds and smoke-tests the wheel, publishes to PyPI, and attaches the files to the GitHub release.
