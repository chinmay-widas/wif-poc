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

**GitLab.com** (preferred for public JWKS — self-hosted GitLab can fail SSRF / egress)

```http
POST /apps-srv/trusted-issuers
{
  "kind": "oidc",
  "issuer": "https://gitlab.com"
}
```

**Self-hosted GitLab** (only if token-srv can reach its JWKS; `gitlab.widas.de` currently fails SSRF)

```http
POST /apps-srv/trusted-issuers
{
  "kind": "oidc",
  "issuer": "https://gitlab.widas.de"
}
```

No uploaded keys needed when the issuer's OIDC discovery / JWKS URL is reachable from token-srv.

### 2. App + bindings (App V3)

Use `POST /app-srv/apps` (not `/apps-srv/clients`). NON_INTERACTIVE apps still need
`client_credentials` beside jwt-bearer. Bindings go in the same body
([#3890](https://gitlab.widas.de/cidaas-v2/auth/issues/-/work_items/3890)).

```bash
curl -sS -X POST "$DOMAIN/app-srv/apps" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "wif-poc-github",
    "client_display_name": "WIF PoC GitHub",
    "client_type": "NON_INTERACTIVE",
    "owner": "client",
    "grant_types": [
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:jwt-bearer"
    ],
    "response_types": [],
    "scopes": {
      "allowed_scopes": ["openid", "cidaas:apps_read"],
      "default_scopes": ["openid"]
    },
    "client_auth_config": {
      "token_endpoint_auth_method": "none"
    },
    "owner_ship_details": {
      "company_name": "cidaas",
      "company_address": "poc",
      "company_website": "https://example.com"
    },
    "federatedBindings": [
      {
        "name": "github-master",
        "issuer": "https://token.actions.githubusercontent.com",
        "claims": [
          { "claim": "repository", "match": "exact", "values": ["chinmay-widas/wif-poc"] },
          { "claim": "ref", "match": "exact", "values": ["refs/heads/master"] }
        ],
        "claimPassthrough": ["repository", "ref", "run_id"]
      }
    ]
  }'
```

Prefer `repository_id` over `repository` when you have it. Clear bindings with
`PATCH /app-srv/apps/:client_id` and `"federatedBindings": null`.

## CI variables

| Name | Example |
|---|---|
| `CIDAAS_TENANT_URL` | `https://kube-nightlybuild-dev.cidaas.de` |
| `CIDAAS_TOKEN_URL` | `https://kube-nightlybuild-dev.cidaas.de/token-srv/token` |
| `POC_CLIENT_ID` | the app's `client_id` |

GitHub: repository **Variables** (Settings → Secrets and variables → Actions → Variables).  
GitLab: project/group **CI/CD Variables**.

### Current PoC wiring

| Origin | Repo |
|---|---|
| GitHub | https://github.com/chinmay-widas/wif-poc |
| GitLab.com | https://gitlab.com/v-group3284150/wfi-poc |
| GitLab (widas) | https://gitlab.widas.de/chinmay.vernekar/wif-poc *(JWKS SSRF — use GitLab.com)* |

On `kube-nightlybuild-dev.cidaas.de`:

- Trusted issuers: `https://token.actions.githubusercontent.com`, `https://gitlab.com` (`kind: oidc`)
- App V3 client_id: `e5449882-319c-4485-967e-d7ac3b725800`
- Bindings: `github-master` (`repository` → `chinmay-widas/wif-poc`), `gitlab-com-main` (`project_path` → `v-group3284150/wfi-poc`, `ref` → `main`)

CI/CD variables on each origin: `CIDAAS_TENANT_URL`, `CIDAAS_TOKEN_URL`, `POC_CLIENT_ID`.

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
