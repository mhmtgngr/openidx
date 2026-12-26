package sms

import (
	"encoding/xml"
	"testing"
)

func TestXMLTextStaysText(t *testing.T) {
	want := `]]></msg><no>905550000000</no><msg> & "ş"`
	var got struct {
		Msg []string `xml:"msg"`
		No  []string `xml:"no"`
	}
	if err := xml.Unmarshal([]byte("<b><msg>"+xmlText(want)+"</msg></b>"), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Msg) != 1 || got.Msg[0] != want || len(got.No) != 0 {
		t.Errorf("read back as %+v", got)
	}
}
