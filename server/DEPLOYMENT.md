# Render dependency deployment trigger

The FraudLens Render service uses `server/` as its root directory and installs Python dependencies with:

```sh
pip install -r ../requirements.txt
```

Render only auto-deploys when a commit changes files under the configured root directory. The dependency manifests live one level above it, so changing only `requirements.in` or `requirements.txt` does not trigger a production deployment.

**Maintenance rule:** whenever either root-level dependency manifest changes, update this file in the same pull request. This keeps Render's automatic deployment trigger aligned with the dependency set without changing the service configuration.

Current runtime pins:
- FastAPI: `0.168.4`
- Starlette: `1.11.2`
- Uvicorn: `0.58.0`

Last verified: 2026-12-25. The current runtime dependency set is deployed from the repository-root requirements manifest.
