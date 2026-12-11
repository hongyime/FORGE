package server

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"forge/internal/norma/permission"
	actool "forge/internal/norma/tool"
)

// bloodalchemyTool decrypts BLOODALCHEMY string blobs.
// BLOODALCHEMY is an x86 backdoor using single-byte XOR encryption
// for configuration strings.
//
// Actions: decrypt, analyze
//
// Reference: Elastic Security Labs REF5961

type BloodAlchemyRequest struct {
	Action     string `json:"action"`                // decrypt, analyze
	BlobHex    string `json:"blob_hex,omitempty"`    // Hex-encoded encrypted blob
	BlobBase64 string `json:"blob_base64,omitempty"` // Base64-encoded blob
}

type BloodAlchemyResult struct {
	Status  string              `json:"status"`
	Action  string              `json:"action"`
	Strings []DecryptedString   `json:"strings,omitempty"`
	Config  *BloodAlchemyConfig `json:"config,omitempty"`
	Summary string              `json:"summary,omitempty"`
}

type DecryptedString struct {
	Offset    int    `json:"offset"`
	XORKey    byte   `json:"xor_key"`
	Decrypted string `json:"decrypted"`
	Raw       string `json:"raw,omitempty"`
}

type BloodAlchemyConfig struct {
	C2Servers     []string `json:"c2_servers,omitempty"`
	Mutex         string   `json:"mutex,omitempty"`
	ServiceName   string   `json:"service_name,omitempty"`
	RegistryKey   string   `json:"registry_key,omitempty"`
	ScheduledTask string   `json:"scheduled_task,omitempty"`
	ComInterface  string   `json:"com_interface,omitempty"`
}

func bloodalchemyTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "bloodalchemy",
		Description: "BLOODALCHEMY string blob decryptor. Decrypts configuration " +
			"strings from the BLOODALCHEMY x86 backdoor using single-byte XOR. " +
			"Reference: Elastic Security Labs REF5961.",
		Schema: objSchema(map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        []string{"decrypt", "analyze"},
				"description": "Decryption action to perform",
			},
			"blob_hex":    strParam("Hex-encoded encrypted blob"),
			"blob_base64": strParam("Base64-encoded encrypted blob"),
		}),
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var req BloodAlchemyRequest
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("bloodalchemy: invalid arguments: %v", err)), nil
			}

			switch req.Action {
			case "decrypt":
				return bloodalchemyDecrypt(&req, tc)
			case "analyze":
				return bloodalchemyAnalyze(&req, tc)
			default:
				return actool.Errorf(fmt.Sprintf("bloodalchemy: unknown action: %s", req.Action)), nil
			}
		},
	})
}

func decryptBloodAlchemyBlob(blob []byte) []DecryptedString {
	var results []DecryptedString

	// BLOODALCHEMY format: each string prefixed with 1-byte XOR key
	// Format: [Key][EncryptedString][Key][EncryptedString]...
	// Strings are null-terminated or length-prefixed in some variants

	i := 0
	for i < len(blob) {
		if i+1 >= len(blob) {
			break
		}

		// Read XOR key
		xorKey := blob[i]
		i++

		// Decrypt until null byte or end
		var decrypted []byte
		start := i
		for i < len(blob) && blob[i] != 0 {
			decrypted = append(decrypted, blob[i]^xorKey)
			i++
		}

		if len(decrypted) > 0 {
			// Check if decrypted string is printable ASCII
			printable := true
			for _, b := range decrypted {
				if b < 0x20 || b > 0x7E {
					printable = false
					break
				}
			}

			if printable {
				results = append(results, DecryptedString{
					Offset:    start - 1,
					XORKey:    xorKey,
					Decrypted: string(decrypted),
				})
			}
		}

		// Skip null terminator
		if i < len(blob) && blob[i] == 0 {
			i++
		}
	}

	return results
}

func bloodalchemyDecrypt(req *BloodAlchemyRequest, tc *actool.ToolContext) (actool.Result, error) {
	var blob []byte
	var err error

	if req.BlobHex != "" {
		blob, err = hex.DecodeString(req.BlobHex)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("bloodalchemy: invalid hex: %v", err)), nil
		}
	} else if req.BlobBase64 != "" {
		// Decode base64
		blob, err = base64.StdEncoding.DecodeString(req.BlobBase64)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("bloodalchemy: invalid base64: %v", err)), nil
		}
	} else {
		return actool.Errorf("bloodalchemy: decrypt requires blob_hex or blob_base64"), nil
	}

	strings := decryptBloodAlchemyBlob(blob)

	result := &BloodAlchemyResult{
		Status:  "ok",
		Action:  "decrypt",
		Strings: strings,
		Summary: fmt.Sprintf("Decrypted %d strings from blob", len(strings)),
	}

	return jsonResult(result)
}

func bloodalchemyAnalyze(req *BloodAlchemyRequest, tc *actool.ToolContext) (actool.Result, error) {
	var blob []byte
	var err error

	if req.BlobHex != "" {
		blob, err = hex.DecodeString(req.BlobHex)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("bloodalchemy: invalid hex: %v", err)), nil
		}
	} else if req.BlobBase64 != "" {
		blob, err = base64.StdEncoding.DecodeString(req.BlobBase64)
		if err != nil {
			return actool.Errorf(fmt.Sprintf("bloodalchemy: invalid base64: %v", err)), nil
		}
	} else {
		return actool.Errorf("bloodalchemy: analyze requires blob_hex or blob_base64"), nil
	}

	strings := decryptBloodAlchemyBlob(blob)

	// Analyze strings for known BLOODALCHEMY config markers
	config := &BloodAlchemyConfig{}
	for _, s := range strings {
		// Check for C2 server patterns
		if len(s.Decrypted) > 3 && (s.Decrypted[:4] == "http" || s.Decrypted[:3] == "hxx") {
			config.C2Servers = append(config.C2Servers, s.Decrypted)
		}
		// Check for service names
		if len(s.Decrypted) > 0 && s.Decrypted[len(s.Decrypted)-4:] == ".exe" {
			config.ServiceName = s.Decrypted
		}
		// Check for registry patterns
		if len(s.Decrypted) > 0 && (s.Decrypted[:5] == "HKLM\\" || s.Decrypted[:5] == "HKCU\\") {
			config.RegistryKey = s.Decrypted
		}
	}

	result := &BloodAlchemyResult{
		Status:  "ok",
		Action:  "analyze",
		Strings: strings,
		Config:  config,
		Summary: fmt.Sprintf("Analyzed blob: %d strings, %d C2 servers", len(strings), len(config.C2Servers)),
	}

	return jsonResult(result)
}

var bloodalchemyDefaultAgents = []string{"worker"}

func (s *Server) bloodalchemyTools() []actool.CoreTool {
	return []actool.CoreTool{bloodalchemyTool()}
}

func (s *Server) seedBloodAlchemyTools() error {
	for _, t := range s.bloodalchemyTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal(bloodalchemyDefaultAgents)
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
