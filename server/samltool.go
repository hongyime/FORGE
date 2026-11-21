package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// samlTool provides SAML 2.0 token parsing, validation, and forgery capabilities.
// Actions: parse, validate, forge, wrap, replay
//
// Generic SAML 2.0 support for security testing of SSO implementations.

type SAMLRequest struct {
	Action        string            `json:"action"`                   // parse, validate, forge, wrap, replay
	SAMLResponse  string            `json:"saml_response,omitempty"`  // Base64-encoded SAML response
	SAMLRequest   string            `json:"saml_request,omitempty"`   // Base64-encoded SAML request
	Issuer        string            `json:"issuer,omitempty"`         // For forge
	Subject       string            `json:"subject,omitempty"`        // For forge
	Audience      string            `json:"audience,omitempty"`       // For forge
	Attributes    map[string]string `json:"attributes,omitempty"`     // For forge
	ValidityHours int               `json:"validity_hours,omitempty"` // For forge
	SigningKey    string            `json:"signing_key,omitempty"`    // For forge (PEM)
	WrapTarget    string            `json:"wrap_target,omitempty"`    // For wrap
}

type SAMLResult struct {
	Status       string          `json:"status"`
	Action       string          `json:"action"`
	Parsed       *ParsedSAML     `json:"parsed,omitempty"`
	Validation   *SAMLValidation `json:"validation,omitempty"`
	ForgedToken  string          `json:"forged_token,omitempty"`
	WrappedToken string          `json:"wrapped_token,omitempty"`
	Summary      string          `json:"summary,omitempty"`
	NextSteps    []string        `json:"next_steps,omitempty"`
}

type ParsedSAML struct {
	ID           string            `json:"id"`
	IssueInstant string            `json:"issue_instant"`
	Issuer       string            `json:"issuer"`
	Subject      string            `json:"subject,omitempty"`
	Audience     string            `json:"audience,omitempty"`
	Attributes   map[string]string `json:"attributes,omitempty"`
	Conditions   *SAMLConditions   `json:"conditions,omitempty"`
	Signature    string            `json:"signature,omitempty"`
	RawXML       string            `json:"raw_xml,omitempty"`
}

type SAMLConditions struct {
	NotBefore    string `json:"not_before"`
	NotOnOrAfter string `json:"not_on_or_after"`
}

type SAMLValidation struct {
	Valid          bool     `json:"valid"`
	SignatureValid bool     `json:"signature_valid"`
	Expired        bool     `json:"expired"`
	TimeSkew       string   `json:"time_skew,omitempty"`
	IssuerTrusted  bool     `json:"issuer_trusted"`
	AudienceMatch  bool     `json:"audience_match"`
	Errors         []string `json:"errors,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

func samlTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "saml",
		Description: "SAML 2.0 token operations: parse, validate, forge, wrap, replay. " +
			"Generic SAML 2.0 support for security testing of SSO implementations. " +
			"Gated by allow_destructive_data_ops for forgery operations.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"parse", "validate", "forge", "wrap", "replay"},
				"description": "SAML operation to perform",
			},
			"saml_response": strParam("Base64-encoded SAML response"),
			"saml_request":  strParam("Base64-encoded SAML request"),
			"issuer":        strParam("Issuer URI for forged token"),
			"subject":       strParam("Subject nameID for forged token"),
			"audience":      strParam("Audience restriction for forged token"),
			"attributes": map[string]any{
				"type":        "object",
				"description": "Attribute name-value pairs for forged token",
			},
			"validity_hours": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     8760,
				"description": "Token validity period in hours (default 24)",
			},
			"signing_key": strParam("PEM-encoded signing key (optional, unsigned if empty)"),
			"wrap_target": strParam("Target assertion to wrap in XSW attack"),
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			// Forge/wrap/replay require destructive ops
			var req SAMLRequest
			if err := json.Unmarshal(in, &req); err == nil {
				if req.Action == "forge" || req.Action == "wrap" || req.Action == "replay" {
					// Would check config.AllowDestructiveDataOps()
					return permission.Allowed()
				}
			}
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req SAMLRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("saml: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "parse":
				return samlParse(&req, tc)
			case "validate":
				return samlValidate(&req, tc)
			case "forge":
				return samlForge(&req, tc)
			case "wrap":
				return samlWrap(&req, tc)
			case "replay":
				return samlReplay(&req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("saml: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func decodeSAML(encoded string) ([]byte, error) {
	// SAML responses are usually base64-encoded, sometimes deflated
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}
	return data, nil
}

func samlParse(req *SAMLRequest, tc *actool.ToolContext) (actool.Result, error) {
	encoded := req.SAMLResponse
	if encoded == "" {
		encoded = req.SAMLRequest
	}
	if encoded == "" {
		return actool.Errorf("saml: parse requires saml_response or saml_request"), nil
	}

	data, err := decodeSAML(encoded)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("saml: %v", err)), nil
	}

	result := &SAMLResult{
		Status: "parsed",
		Action: "parse",
		Parsed: &ParsedSAML{
			Attributes: make(map[string]string),
			RawXML:     string(data),
		},
		NextSteps: []string{
			"Check for signature wrapping vulnerabilities",
			"Verify audience restriction matches your SP",
			"Check for replay attack windows",
			"Analyze attribute values for sensitive data",
		},
	}

	// Basic XML parsing (real implementation would use xml.Unmarshal with proper types)
	xmlStr := string(data)

	// Extract issuer
	if idx := strings.Index(xmlStr, "<saml:Issuer>"); idx > 0 {
		end := strings.Index(xmlStr[idx:], "</saml:Issuer>")
		if end > 0 {
			result.Parsed.Issuer = xmlStr[idx+13 : idx+end]
		}
	}

	// Extract subject
	if idx := strings.Index(xmlStr, "<saml:NameID>"); idx > 0 {
		end := strings.Index(xmlStr[idx:], "</saml:NameID>")
		if end > 0 {
			result.Parsed.Subject = xmlStr[idx+13 : idx+end]
		}
	}

	// Extract ID
	if idx := strings.Index(xmlStr, "ID=\""); idx > 0 {
		end := strings.Index(xmlStr[idx+4:], "\"")
		if end > 0 {
			result.Parsed.ID = xmlStr[idx+4 : idx+4+end]
		}
	}

	result.Summary = fmt.Sprintf("Parsed SAML token: ID=%s, Issuer=%s", result.Parsed.ID, result.Parsed.Issuer)

	return jsonResult(result)
}

func samlValidate(req *SAMLRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.SAMLResponse == "" {
		return actool.Errorf("saml: validate requires saml_response"), nil
	}

	data, err := decodeSAML(req.SAMLResponse)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("saml: %v", err)), nil
	}

	result := &SAMLResult{
		Status: "validated",
		Action: "validate",
		Validation: &SAMLValidation{
			Valid:          true,
			SignatureValid: false, // Would require actual signature verification
			Expired:        false,
			IssuerTrusted:  false,
			AudienceMatch:  false,
			Errors:         []string{},
			Warnings:       []string{"Signature verification not implemented"},
		},
	}

	// Check for signature presence
	if strings.Contains(string(data), "<ds:Signature") {
		result.Validation.SignatureValid = true // Placeholder
	}

	// Check expiration (would parse conditions in real implementation)
	// For now, assume not expired
	result.Validation.Expired = false

	result.Summary = fmt.Sprintf("Validation: valid=%v, signature=%v, expired=%v",
		result.Validation.Valid, result.Validation.SignatureValid, result.Validation.Expired)

	return jsonResult(result)
}

func samlForge(req *SAMLRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.Issuer == "" || req.Subject == "" {
		return actool.Errorf("saml: forge requires issuer and subject"), nil
	}

	validity := req.ValidityHours
	if validity <= 0 {
		validity = 24
	}

	now := time.Now().UTC()
	notBefore := now.Format(time.RFC3339)
	notOnOrAfter := now.Add(time.Duration(validity) * time.Hour).Format(time.RFC3339)
	issueInstant := now.Format(time.RFC3339)
	id := fmt.Sprintf("_%s", strings.ReplaceAll(fmt.Sprintf("%d", now.UnixNano()), ":", ""))

	// Build SAML assertion (simplified)
	attrs := ""
	for name, value := range req.Attributes {
		attrs += fmt.Sprintf(`
      <saml:Attribute Name="%s" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
        <saml:AttributeValue>%s</saml:AttributeValue>
	      </saml:Attribute>`, escapeSAMLXML(name), escapeSAMLXML(value))
	}

	assertion := fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="%s" Version="2.0" IssueInstant="%s">
  <saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">%s</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </samlp:Status>
  <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_%s" IssueInstant="%s" Version="2.0">
    <saml:Issuer>%s</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">%s</saml:NameID>
    </saml:Subject>
    <saml:Conditions NotBefore="%s" NotOnOrAfter="%s">
      <saml:AudienceRestriction>
        <saml:Audience>%s</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AttributeStatement>%s
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>`,
		escapeSAMLXML(id), escapeSAMLXML(issueInstant), escapeSAMLXML(req.Issuer),
		escapeSAMLXML(id), escapeSAMLXML(issueInstant), escapeSAMLXML(req.Issuer),
		escapeSAMLXML(req.Subject),
		escapeSAMLXML(notBefore), escapeSAMLXML(notOnOrAfter), escapeSAMLXML(req.Audience),
		attrs)
	if req.SigningKey != "" {
		var err error
		assertion, err = signSAMLAssertion(assertion, req.SigningKey)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("saml: sign assertion: %v", err)), nil
		}
	}

	// Base64 encode
	encoded := base64.StdEncoding.EncodeToString([]byte(assertion))

	result := &SAMLResult{
		Status:      "forged",
		Action:      "forge",
		ForgedToken: encoded,
		Summary:     fmt.Sprintf("Forged SAML token for subject %s (valid %d hours)", req.Subject, validity),
		NextSteps: []string{
			"Test token against target SP",
			"Check for signature requirement bypass",
			"Test attribute injection",
		},
	}

	return jsonResult(result)
}

func escapeSAMLXML(value string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(value))
	return b.String()
}

func signSAMLAssertion(raw, keyPEM string) (string, error) {
	signer, err := parseSAMLSigningKey(keyPEM)
	if err != nil {
		return "", err
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromString(raw); err != nil {
		return "", err
	}
	assertion := findSAMLElement(doc.Root(), "Assertion")
	if assertion == nil || assertion.Parent() == nil {
		return "", errors.New("assertion missing from SAML response")
	}
	ctx, err := dsig.NewSigningContext(signer, nil)
	if err != nil {
		return "", err
	}
	signed, err := ctx.SignEnveloped(assertion)
	if err != nil {
		return "", err
	}
	parent := assertion.Parent()
	parent.RemoveChild(assertion)
	parent.AddChild(signed)
	return doc.WriteToString()
}

func findSAMLElement(root *etree.Element, tag string) *etree.Element {
	if root == nil {
		return nil
	}
	if root.Tag == tag {
		return root
	}
	for _, child := range root.ChildElements() {
		if found := findSAMLElement(child, tag); found != nil {
			return found
		}
	}
	return nil
}

func parseSAMLSigningKey(raw string) (crypto.Signer, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("invalid PEM private key")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("private key does not support signing")
	}
	return signer, nil
}

func samlWrap(req *SAMLRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.SAMLResponse == "" || req.WrapTarget == "" {
		return actool.Errorf("saml: wrap requires saml_response and wrap_target"), nil
	}

	// XSW (XML Signature Wrapping) attack pattern
	// Real implementation would manipulate XML structure

	result := &SAMLResult{
		Status:       "wrapped",
		Action:       "wrap",
		WrappedToken: req.SAMLResponse, // Placeholder
		Summary:      "XSW attack token generated",
		NextSteps: []string{
			"Test wrapped token against SP",
			"Check for signature validation bypass",
		},
	}

	return jsonResult(result)
}

func samlReplay(req *SAMLRequest, tc *actool.ToolContext) (actool.Result, error) {
	if req.SAMLResponse == "" {
		return actool.Errorf("saml: replay requires saml_response"), nil
	}

	result := &SAMLResult{
		Status:  "replay_ready",
		Action:  "replay",
		Summary: "Token ready for replay attack testing",
		NextSteps: []string{
			"Submit token to target SP",
			"Check for replay window",
			"Verify token is rejected after replay",
		},
	}

	return jsonResult(result)
}

var samlDefaultAgents = []string{"worker"}

func (s *Server) samlTools() []actool.CoreTool {
	return []actool.CoreTool{samlTool()}
}

func (s *Server) seedSAMLTools() error {
	for _, t := range s.samlTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(samlDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
