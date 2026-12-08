// Command wif-poc exchanges a platform OIDC JWT (GitHub Actions / GitLab CI) for a
// cidaas access token via the jwt-bearer grant, then asserts the outcome.
//
// Required env:
//
//	ASSERTION   platform JWT (GitHub id token or GitLab id_tokens value)
//	CLIENT_ID   cidaas app client_id with a federated binding
//	TOKEN_URL   cidaas token endpoint, e.g. https://<tenant>/token-srv/token
//	EXPECT      allow | deny
//
// Optional env:
//
//	BASE_URL             tenant base URL; when set and EXPECT=allow, GET /apps-srv/clients
//	SCOPE                requested scope on the token request (omit for app defaults)
//	GITHUB_STEP_SUMMARY  when set (GitHub Actions), write a markdown result table
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

func main() {
	assertion := os.Getenv("ASSERTION")
	clientID := os.Getenv("CLIENT_ID")
	tokenURL := os.Getenv("TOKEN_URL")
	expect := strings.ToLower(strings.TrimSpace(os.Getenv("EXPECT")))
	baseURL := strings.TrimRight(os.Getenv("BASE_URL"), "/")
	scope := os.Getenv("SCOPE")

	if assertion == "" || clientID == "" || tokenURL == "" || (expect != "allow" && expect != "deny") {
		fmt.Fprintln(os.Stderr, "required env: ASSERTION, CLIENT_ID, TOKEN_URL, EXPECT=allow|deny")
		os.Exit(2)
	}

	status, body, xref, err := exchange(tokenURL, clientID, assertion, scope)
	if err != nil {
		fatalf("token exchange request failed: %v", err)
	}
	if xref != "" {
		fmt.Printf("x-ref-number: %s\n", xref)
	}

	accessToken, oauthErr, errDesc := parseTokenResponse(body)
	result := resultRow{
		Expect:      expect,
		HTTPStatus:  status,
		OAuthError:  oauthErr,
		Description: errDesc,
		XRefNumber:  xref,
	}

	switch expect {
	case "allow":
		if status != http.StatusOK || accessToken == "" {
			result.Actual = "deny"
			result.OK = false
			writeSummary(result)
			fatalf("expected allow, got HTTP %d error=%q desc=%q x-ref-number=%q body=%s", status, oauthErr, errDesc, xref, truncate(body, 500))
		}
		claims, err := decodeJWTPayload(accessToken)
		if err != nil {
			result.Actual = "allow"
			result.OK = false
			writeSummary(result)
			fatalf("decode access token: %v", err)
		}
		result.Actual = "allow"
		result.ClientID = stringClaim(claims, "client_id")
		result.Sub = stringClaim(claims, "sub")
		result.ExternalIss = stringClaim(claims, "external_iss")
		result.ExternalSub = stringClaim(claims, "external_sub")
		result.Scopes = stringClaim(claims, "scopes")
		if result.Scopes == "" {
			result.Scopes = stringClaim(claims, "scope")
		}

		if result.Sub != "ANONYMOUS" {
			result.OK = false
			writeSummary(result)
			fatalf("expected sub=ANONYMOUS, got %q", result.Sub)
		}
		if result.ClientID != "" && result.ClientID != clientID {
			result.OK = false
			writeSummary(result)
			fatalf("expected client_id=%q, got %q", clientID, result.ClientID)
		}
		if result.ExternalIss == "" || result.ExternalSub == "" {
			result.OK = false
			writeSummary(result)
			fatalf("missing external_iss/external_sub on access token")
		}

		if baseURL != "" {
			// Bonus: prove the federated token can call an API. Use App V3 read of this
			// client — bare GET /apps-srv/clients needs appValues or returns APP10024.
			code, getBody, err := getApp(baseURL, accessToken, clientID)
			if err != nil {
				result.OK = false
				writeSummary(result)
				fatalf("get app: %v", err)
			}
			result.ListStatus = code
			fmt.Printf("get app: HTTP %d\n", code)
			if code != http.StatusOK {
				result.OK = false
				writeSummary(result)
				fatalf("get app failed: HTTP %d body=%s", code, truncate(getBody, 500))
			}
		}

		result.OK = true
		writeSummary(result)
		fmt.Println("PASS: allow — token issued")
		printClaims(result)

	case "deny":
		// Binding refusal must be unauthorized_client, not a signature/audience miss.
		if status == http.StatusOK && accessToken != "" {
			result.Actual = "allow"
			result.OK = false
			writeSummary(result)
			fatalf("expected deny, but token exchange succeeded")
		}
		if oauthErr != "unauthorized_client" {
			result.Actual = "deny"
			result.OK = false
			writeSummary(result)
			fatalf("expected unauthorized_client, got HTTP %d error=%q desc=%q x-ref-number=%q body=%s", status, oauthErr, errDesc, xref, truncate(body, 500))
		}
		result.Actual = "deny"
		result.OK = true
		writeSummary(result)
		fmt.Printf("PASS: deny — %s (%s)\n", oauthErr, errDesc)
	}
}

type resultRow struct {
	Expect      string
	Actual      string
	OK          bool
	HTTPStatus  int
	OAuthError  string
	Description string
	XRefNumber  string
	ClientID    string
	Sub         string
	ExternalIss string
	ExternalSub string
	Scopes      string
	ListStatus  int
}

func exchange(tokenURL, clientID, assertion, scope string) (int, []byte, string, error) {
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("client_id", clientID)
	form.Set("assertion", assertion)
	if scope != "" {
		form.Set("scope", scope)
	}

	req, err := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	xref := resp.Header.Get("x-ref-number")
	if xref == "" {
		xref = resp.Header.Get("x_ref_number")
	}
	return resp.StatusCode, body, xref, err
}

func parseTokenResponse(body []byte) (accessToken, oauthErr, errDesc string) {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return "", "", ""
	}
	accessToken, _ = m["access_token"].(string)
	oauthErr, _ = m["error"].(string)
	errDesc, _ = m["error_description"].(string)
	return accessToken, oauthErr, errDesc
}

func getApp(baseURL, accessToken, clientID string) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodGet, baseURL+"/app-srv/apps/"+url.PathEscape(clientID), nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, body, err
}

func decodeJWTPayload(jwt string) (map[string]any, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

func stringClaim(claims map[string]any, name string) string {
	v, ok := claims[name]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func printClaims(r resultRow) {
	fmt.Printf("  sub=%s client_id=%s\n", r.Sub, r.ClientID)
	fmt.Printf("  external_iss=%s\n", r.ExternalIss)
	fmt.Printf("  external_sub=%s\n", r.ExternalSub)
	if r.Scopes != "" {
		fmt.Printf("  scopes=%s\n", r.Scopes)
	}
}

func writeSummary(r resultRow) {
	path := os.Getenv("GITHUB_STEP_SUMMARY")
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()

	status := "FAIL"
	if r.OK {
		status = "PASS"
	}
	_, _ = fmt.Fprintf(f, "## WIF PoC result\n\n")
	_, _ = fmt.Fprintf(f, "| Field | Value |\n|---|---|\n")
	_, _ = fmt.Fprintf(f, "| status | %s |\n", status)
	_, _ = fmt.Fprintf(f, "| expect | %s |\n", r.Expect)
	_, _ = fmt.Fprintf(f, "| actual | %s |\n", r.Actual)
	_, _ = fmt.Fprintf(f, "| http | %d |\n", r.HTTPStatus)
	_, _ = fmt.Fprintf(f, "| error | %s |\n", r.OAuthError)
	_, _ = fmt.Fprintf(f, "| description | %s |\n", r.Description)
	_, _ = fmt.Fprintf(f, "| x-ref-number | %s |\n", r.XRefNumber)
	_, _ = fmt.Fprintf(f, "| sub | %s |\n", r.Sub)
	_, _ = fmt.Fprintf(f, "| client_id | %s |\n", r.ClientID)
	_, _ = fmt.Fprintf(f, "| external_iss | %s |\n", r.ExternalIss)
	_, _ = fmt.Fprintf(f, "| external_sub | %s |\n", r.ExternalSub)
	_, _ = fmt.Fprintf(f, "| scopes | %s |\n", r.Scopes)
	if r.ListStatus != 0 {
		_, _ = fmt.Fprintf(f, "| get app HTTP | %d |\n", r.ListStatus)
	}
}

func truncate(b []byte, n int) string {
	if len(b) <= n {
		return string(b)
	}
	return string(b[:n]) + "…"
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "FAIL: "+format+"\n", args...)
	os.Exit(1)
}
