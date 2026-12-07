# WIF PoC

Proof that a CI job can get a cidaas machine token with **no client secret**, using the
jwt-bearer grant (`urn:ietf:params:oauth:grant-type:jwt-bearer`) and a federated binding.

Same `main.go` for GitHub Actions and GitLab CI.

## How allow / deny works

The job always runs the same exchange. `EXPECT` says what must happen:

| Branch | `EXPECT` | Passes when |
|---|---|---|
| `master` / `main` | `allow` | token issued; `sub=ANONYMOUS`, `external_iss`, `external_sub` present |
| any other branch | `deny` | exchange returns `unauthorized_client` |

Green means federation behaved as designed. Red means a bug (too open, too closed, wrong error).

## One-time cidaas setup

Tenant needs the `workload_federation` feature flag.

### 1. Trusted issuer

**GitHub Actions**

```http
POST /apps-srv/trusted-issuers
{
  "kind": "oidc",
  "issuer": "https://token.actions.githubusercontent.com"
}
```

**GitLab** (replace with your instance URL)

```http
POST /apps-srv/trusted-issuers
{
  "kind": "oidc",
  "issuer": "https://gitlab.widas.de"
}
```

No uploaded keys needed: both platforms are reachable for OIDC discovery.

### 2. App

Create a NON_INTERACTIVE app that lists the jwt-bearer grant and the scopes the list-apps call
needs. Prefer `token_endpoint_auth_method: none` so the PoC never holds a secret.

### 3. Federated bindings

Per [wiki decision 36 / #3890](https://gitlab.widas.de/cidaas-v2/auth/issues/-/work_items/3890),
bindings are written on the app (create / `PUT` / `PATCH`). The old
`/federated-bindings` routes are gone.

GitHub (pin repo + default branch) — `PATCH /apps-srv/clients/:client_id`:

```json
{
  "federatedBindings": [
    {
      "name": "github-master",
      "issuer": "https://token.actions.githubusercontent.com",
      "claims": [
        { "claim": "repository", "match": "exact", "values": ["<org>/<repo>"] },
        { "claim": "ref", "match": "exact", "values": ["refs/heads/master"] }
      ],
      "claimPassthrough": ["repository", "ref", "run_id"]
    }
  ]
}
```

Prefer `repository_id` over `repository` if you have it: a renamed repo can hand its name to
someone else. Clear bindings only with `PATCH` and `"federatedBindings": null`.

GitLab (pin project + default branch):

```json
{
  "federatedBindings": [
    {
      "name": "gitlab-master",
      "issuer": "https://gitlab.widas.de",
      "claims": [
        { "claim": "project_path", "match": "exact", "values": ["<group>/<project>"] },
        { "claim": "ref", "match": "exact", "values": ["master"] }
      ],
      "claimPassthrough": ["project_path", "ref", "pipeline_id"]
    }
  ]
}
```

One app can carry both bindings if the same client is used from both platforms.

## CI variables

| Name | Example |
|---|---|
| `CIDAAS_TENANT_URL` | `https://kube-nightlybuild-dev.cidaas.de` |
| `CIDAAS_TOKEN_URL` | `https://kube-nightlybuild-dev.cidaas.de/token-srv/token` |
| `POC_CLIENT_ID` | the app's `client_id` |

GitHub: repository **Variables** (Settings → Secrets and variables → Actions → Variables).  
GitLab: project/group **CI/CD Variables**.

### Current GitHub PoC wiring

Repo: https://github.com/chinmay-widas/wif-poc

On `kube-nightlybuild-dev.cidaas.de`:

- Trusted issuer registered: `https://token.actions.githubusercontent.com` (`kind: oidc`)
- App `wif-poc-github` client_id: `6da49a65-8aad-4f33-891d-68eacad4cf71` (Actions vars already set)

Blocked until WIF (#3890 writable bindings + jwt-bearer grant) is on kubenightly:

- `urn:ietf:params:oauth:grant-type:jwt-bearer` is not in the allowed grant types yet (`APP10015`)
- `PATCH` with `federatedBindings` returns 200 but the field is still dropped (not writable yet)
- `/federated-bindings` routes correctly 404 (removed by design)

## Run

- Push to `master` / `main` → expect allow.
- Push to a feature branch → expect deny.
- Delete the binding and push to `master` → should go **red** (`invalid_client` / no match).

## Local smoke (synthetic)

```bash
export ASSERTION="<platform-jwt>"
export CLIENT_ID="..."
export TOKEN_URL="https://<tenant>/token-srv/token"
export BASE_URL="https://<tenant>"
export EXPECT=allow   # or deny
go run .
```

`main.go` does the exchange itself. The workflow only fetches the platform JWT and sets `EXPECT`.
