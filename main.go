// Command wif-poc consumes a cidaas access token issued by the CI exchange job,
// validates its federated claims, and calls the App V3 read API.
//
// Required env:
//
//	CIDAAS_TOKEN  access token returned by the jwt-bearer exchange job
//	CLIENT_ID     expected cidaas app client_id
//	BASE_URL      tenant base URL, e.g. https://<tenant>
//
// Optional env:
//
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
	accessToken := strings.TrimSpace(os.Getenv("CIDAAS_TOKEN"))
	clientID := strings.TrimSpace(os.Getenv("CLIENT_ID"))
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("BASE_URL")), "/")

	if accessToken == "" || clientID == "" || baseURL == "" {
		fmt.Fprintln(os.Stderr, "required env: CIDAAS_TOKEN, CLIENT_ID, BASE_URL")
		os.Exit(2)
	}

	claims, err := decodeJWTPayload(accessToken)
	if err != nil {
		fatalf("decode access token: %v", err)
	}

	result := resultRow{
		ClientID:    stringClaim(claims, "client_id"),
		Sub:         stringClaim(claims, "sub"),
		ExternalIss: stringClaim(claims, "external_iss"),
		ExternalSub: stringClaim(claims, "external_sub"),
		Scopes:      stringClaim(claims, "scopes"),
	}
	if result.Scopes == "" {
		result.Scopes = stringClaim(claims, "scope")
	}

	if result.Sub != "ANONYMOUS" {
		writeSummary(result)
		fatalf("expected sub=ANONYMOUS, got %q", result.Sub)
	}
	if result.ClientID != "" && result.ClientID != clientID {
		writeSummary(result)
		fatalf("expected client_id=%q, got %q", clientID, result.ClientID)
	}
	if result.ExternalIss == "" || result.ExternalSub == "" {
		writeSummary(result)
		fatalf("missing external_iss/external_sub on access token")
	}

	code, body, xref, err := getApp(baseURL, accessToken, clientID)
	if err != nil {
		writeSummary(result)
		fatalf("get app: %v", err)
	}
	result.AppStatus = code
	result.XRefNumber = xref
	if xref != "" {
		fmt.Printf("x-ref-number: %s\n", xref)
	}
	fmt.Printf("GET /app-srv/apps/%s -> HTTP %d\n", clientID, code)
	if code != http.StatusOK {
		writeSummary(result)
		fatalf("get app failed: HTTP %d x-ref-number=%q body=%s", code, xref, truncate(body, 500))
	}

	result.OK = true
	writeSummary(result)
	fmt.Println("PASS: federated token consumed")
	printClaims(result)
}

type resultRow struct {
	OK          bool
	ClientID    string
	Sub         string
	ExternalIss string
	ExternalSub string
	Scopes      string
	AppStatus   int
	XRefNumber  string
}

func getApp(baseURL, accessToken, clientID string) (int, []byte, string, error) {
	req, err := http.NewRequest(http.MethodGet, baseURL+"/app-srv/apps/"+url.PathEscape(clientID), nil)
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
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
	_, _ = fmt.Fprintf(f, "## WIF PoC consume result\n\n")
	_, _ = fmt.Fprintf(f, "| Field | Value |\n|---|---|\n")
	_, _ = fmt.Fprintf(f, "| status | %s |\n", status)
	_, _ = fmt.Fprintf(f, "| sub | %s |\n", r.Sub)
	_, _ = fmt.Fprintf(f, "| client_id | %s |\n", r.ClientID)
	_, _ = fmt.Fprintf(f, "| external_iss | %s |\n", r.ExternalIss)
	_, _ = fmt.Fprintf(f, "| external_sub | %s |\n", r.ExternalSub)
	_, _ = fmt.Fprintf(f, "| scopes | %s |\n", r.Scopes)
	if r.AppStatus != 0 {
		_, _ = fmt.Fprintf(f, "| get app HTTP | %d |\n", r.AppStatus)
	}
	if r.XRefNumber != "" {
		_, _ = fmt.Fprintf(f, "| x-ref-number | %s |\n", r.XRefNumber)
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
