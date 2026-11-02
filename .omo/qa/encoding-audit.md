# Encoding audit (all files outside references/, node_modules, dist, .next, out)
files scanned: 1223
## U+FFFD replacement characters: 2
- `.\db\exploration.go:32` ...eplaceAll(s, "\x00", "")\n	}\n	return strings.ToValidUTF8(s, "�")\n}\n\n// jsonbClean makes marshaled JSON safe for a Postgre...
- `.\server\finding_traffic.go:296` ...lse {\n		out.Content = string(bytes.ToValidUTF8(raw, []byte("�")))\n	}\n	return out, nil\n}\n\nfunc (s *Server) getFindingTraf...

## '?' adjacent to CJK (lossy-conversion smell): 0
