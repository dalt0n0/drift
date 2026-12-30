# Software bill of materials (SBOM)

- `GET /api/sbom?format=cyclonedx` or `?format=spdx`: the Python packages of the running API.
- `GET /api/sbom/engagements/{id}`: the same list, marked with the engagement's id. It does not contain the scanners.
- For each push to `main`, CI makes a CycloneDX SBOM of the API image, checks it with Grype, signs the image with cosign and attaches the SBOM to it.

Check a published image with [cosign](https://docs.sigstore.dev/):

```bash
cosign verify ghcr.io/dalt0n0/drift:latest \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/dalt0n0/drift/'
```

The UI and tools images are built locally and are neither signed nor covered by an SBOM.
