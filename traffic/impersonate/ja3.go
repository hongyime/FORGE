package impersonate

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// JA3 parses a TLS ClientHello record and returns its GREASE-free JA3 string
// and MD5 hash. It is intentionally narrow: the recording fixtures pass the
// raw first ClientHello record, not an arbitrary TLS transcript.
func JA3(record []byte) (string, string, error) {
	if len(record) < 9 || record[0] != 22 || record[5] != 1 {
		return "", "", fmt.Errorf("not a TLS ClientHello record")
	}
	n := int(record[3])<<8 | int(record[4])
	if n+5 > len(record) || int(record[6])<<16|int(record[7])<<8|int(record[8])+4 > n {
		return "", "", fmt.Errorf("truncated TLS ClientHello")
	}
	b := record[9 : 5+n]
	if len(b) < 35 {
		return "", "", fmt.Errorf("short TLS ClientHello")
	}
	version := uint16(b[0])<<8 | uint16(b[1])
	off := 34 // legacy version + random
	if off >= len(b) {
		return "", "", fmt.Errorf("short ClientHello session ID")
	}
	off += 1 + int(b[off])
	if off+2 > len(b) {
		return "", "", fmt.Errorf("short ClientHello cipher suites")
	}
	cipherLen := int(b[off])<<8 | int(b[off+1])
	off += 2
	if cipherLen%2 != 0 || off+cipherLen > len(b) {
		return "", "", fmt.Errorf("invalid ClientHello cipher suites")
	}
	ciphers := u16List(b[off : off+cipherLen])
	off += cipherLen
	if off >= len(b) {
		return "", "", fmt.Errorf("short ClientHello compression methods")
	}
	off += 1 + int(b[off])
	if off == len(b) { // TLS 1.2 without extensions.
		return ja3String(version, ciphers, nil, nil, nil), ja3Hash(ja3String(version, ciphers, nil, nil, nil)), nil
	}
	if off+2 > len(b) {
		return "", "", fmt.Errorf("short ClientHello extensions")
	}
	extLen := int(b[off])<<8 | int(b[off+1])
	off += 2
	if off+extLen > len(b) {
		return "", "", fmt.Errorf("invalid ClientHello extensions")
	}
	end := off + extLen
	var extensions, groups, points []uint16
	for off < end {
		if off+4 > end {
			return "", "", fmt.Errorf("short ClientHello extension")
		}
		id := uint16(b[off])<<8 | uint16(b[off+1])
		l := int(b[off+2])<<8 | int(b[off+3])
		off += 4
		if off+l > end {
			return "", "", fmt.Errorf("invalid ClientHello extension")
		}
		data := b[off : off+l]
		off += l
		if !grease(id) {
			extensions = append(extensions, id)
		}
		switch id {
		case 10: // supported_groups
			if len(data) < 2 || int(data[0])<<8|int(data[1])+2 > len(data) {
				return "", "", fmt.Errorf("invalid supported_groups extension")
			}
			groups = append(groups, u16List(data[2:2+(int(data[0])<<8|int(data[1]))])...)
		case 11: // ec_point_formats
			if len(data) < 1 || int(data[0])+1 > len(data) {
				return "", "", fmt.Errorf("invalid ec_point_formats extension")
			}
			for _, point := range data[1 : 1+int(data[0])] {
				points = append(points, uint16(point))
			}
		}
	}
	s := ja3String(version, ciphers, extensions, groups, points)
	return s, ja3Hash(s), nil
}

func u16List(b []byte) []uint16 {
	values := make([]uint16, 0, len(b)/2)
	for len(b) >= 2 {
		v := uint16(b[0])<<8 | uint16(b[1])
		if !grease(v) {
			values = append(values, v)
		}
		b = b[2:]
	}
	return values
}

func grease(v uint16) bool { return v&0x0f0f == 0x0a0a }

func ja3String(version uint16, parts ...[]uint16) string {
	fields := make([]string, 0, len(parts)+1)
	fields = append(fields, strconv.Itoa(int(version)))
	for _, part := range parts {
		values := make([]string, len(part))
		for i, v := range part {
			values[i] = strconv.Itoa(int(v))
		}
		fields = append(fields, strings.Join(values, "-"))
	}
	return strings.Join(fields, ",")
}

func ja3Hash(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}
