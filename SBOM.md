# Software Bill of Materials (SBOM)

- `GET /api/sbom?format=cyclonedx` or `?format=spdx`: the Python packages of the running API.
- `GET /api/sbom/engagements/{id}`: the tools used in an engagement. Versions are those the plugins declare, not read from the installed tools.
- For each push to `main`, CI makes a CycloneDX SBOM of the API image, checks it with Grype, signs the image with cosign and attaches the SBOM to it.

Check a published image:

```bash
cosign verify ghcr.io/dalt0n0/drift:latest \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/dalt0n0/drift/'
```

The UI and tools images are built locally and are neither signed nor covered by an SBOM.
