package vpn

import (
	"encoding/binary"
	"testing"
)

func TestParseNATPMPResponse(t *testing.T) {
	req := make([]byte, 12)
	req[1] = 1 // UDP mapping
	resp := make([]byte, 16)
	resp[0] = 0
	resp[1] = 0x81
	binary.BigEndian.PutUint16(resp[2:4], 0)
	binary.BigEndian.PutUint32(resp[4:8], 1234)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 40000)
	binary.BigEndian.PutUint32(resp[12:16], 60)

	got, err := parseNATPMPResponse(req, resp)
	if err != nil {
		t.Fatalf("parse valid response: %v", err)
	}
	if got.MappedExternalPort != 40000 || got.Lifetime != 60 {
		t.Errorf("parsed mapping = %+v, want external 40000 lifetime 60", got)
	}

	badOp := append([]byte(nil), resp...)
	badOp[1] = 0x82
	if _, err := parseNATPMPResponse(req, badOp); err == nil {
		t.Error("mismatched opcode accepted")
	}
	badResult := append([]byte(nil), resp...)
	binary.BigEndian.PutUint16(badResult[2:4], 2)
	if _, err := parseNATPMPResponse(req, badResult); err == nil {
		t.Error("non-zero result code accepted")
	}
	if _, err := parseNATPMPResponse(req, resp[:15]); err == nil {
		t.Error("short response accepted")
	}
}
