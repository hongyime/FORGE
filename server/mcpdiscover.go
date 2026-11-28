package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"forge/db"
	"forge/internal/norma/mcp"
	actool "forge/internal/norma/tool"
	"forge/mcphttp"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP 이 돌려주는 전송 설정 검증 오류 네 가지는 사용자 노출이다 --
// pgRefreshMCP(server_mgmt.go) 가 discoverAndCacheMCP 실패를
// writeErr(502, errMgmtToolDiscoverFail+err.Error()) 로 응답 본문에 그대로 싣는다.
// 다른 호출처(assembly.go 의 에이전트 조립.discoverEmptyMCPsOnStartup 시작 자동 발견.
// sync_scopesentry.go 동기화.pgSaveMCP 추가 직후 발견)는 전부 log.Printf 로만 남기거나
// 버려서 에이전트 두뇌 입력이 아니다. 그래서 영어 기본화한다. 전송 방식 enum
// (stdio/http/sse)과 URL 은 와이어 식별자라 원문을 유지하고, UI mcpPage(전송 방식.명령.
// 원격 URL)와 표기를 맞춘다.
const (
	errMCPStdioNoCommand      = "The stdio transport has no command"
	errMCPHTTPNoURL           = "The http transport has no URL"
	errMCPSSENoURL            = "The sse transport has no URL"
	errMCPUnknownTransportFmt = "Unknown transport: %q"
)

// connectMCP dials one MCP server per its transport. Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, errors.New(errMCPStdioNoCommand)
		}
		return mcp.NewStdioClient(ctx, m.Name, m.Command, jsonStrMap(m.Env), jsonStrSlice(m.Args)...)
	case "http":
		if m.URL == "" {
			return nil, errors.New(errMCPHTTPNoURL)
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	case "sse":
		if m.URL == "" {
			return nil, errors.New(errMCPSSENoURL)
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf(errMCPUnknownTransportFmt, m.Transport)
	}
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection. Every
// outcome is also written to the server row's status fields so the card can show
// "ok" or the actual failure instead of the error only reaching the log.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	if err := s.discoverMCP(ctx, m); err != nil {
		s.recordMCPStatus(m, db.MCPStatusError, err.Error())
		return err
	}
	return nil
}

func (s *Server) discoverMCP(ctx context.Context, m *db.MCPServer) error {
	cl, err := connectMCP(ctx, m)
	if err != nil {
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		return err
	}
	tools := make([]db.MCPTool, 0, len(ts))
	for _, t := range ts {
		tools = append(tools, db.MCPTool{Name: t.Name(), Description: t.Description()})
	}
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	msg := fmt.Sprintf("%d tool(s) discovered", len(tools))
	s.recordMCPStatus(m, db.MCPStatusOK, msg)
	log.Printf("[mcp] cached %d tool(s) discovered from %s", len(tools), m.Name)
	return nil
}

// recordMCPStatus persists one discovery outcome and mirrors it onto the in-memory
// row so the caller can return it without a second read.
func (s *Server) recordMCPStatus(m *db.MCPServer, status, message string) {
	if m == nil || m.ID == 0 || s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.m.pg.SetMCPStatus(m.ID, status, message); err != nil {
		log.Printf("[mcp] could not persist discovery status for %s: %v", m.Name, err)
		return
	}
	now := time.Now()
	m.Status, m.StatusMessage, m.StatusAt = status, message, &now
}

// discoverEmptyMCPsOnStartup fills the tool cache for any enabled MCP that has none
// yet (notably the seeded browser MCP on first run). Runs sequentially in one
// goroutine so we never spawn many stdio servers (npx) at once, and never blocks
// startup. Best-effort: a failure leaves the cache empty to retry next start.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] startup auto-discovery: could not read the server list: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] startup auto-discovery failed for %s: %v", m.Name, err)
		}
		cancel()
	}
}
